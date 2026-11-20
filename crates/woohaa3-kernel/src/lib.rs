//! Single-writer runtime state, durable rollout events, and restart recovery.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use woohaa3_protocol::{EventEnvelope, EventEnvelopeV2, ProviderArtifactRef, TurnKind, TurnStatus};

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(#[from] woohaa3_protocol::ProtocolError),
    #[error("writer lock is already held: {0}")]
    WriterBusy(PathBuf),
    #[error("event boot_id `{event_boot_id}` is fenced by current boot_id `{current_boot_id}`")]
    StaleBootId {
        event_boot_id: String,
        current_boot_id: String,
    },
    #[error("runtime kernel is not opened with RuntimeKernel::open")]
    NotOpened,
    #[error("invalid rollout line at line {line}")]
    InvalidRolloutLine { line: usize },
}

pub type Result<T> = std::result::Result<T, KernelError>;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriterLockMetadata {
    pub pid: u32,
    pub boot_id: String,
    pub workspace_key: String,
    pub generation: u64,
    pub started_at: u64,
}

/// An OS-enforced, process-exclusive lock for a state directory.
pub struct WriterLock {
    path: PathBuf,
    file: File,
    metadata: WriterLockMetadata,
}

impl WriterLock {
    pub fn acquire(
        state_dir: impl AsRef<Path>,
        workspace_key: impl Into<String>,
        boot_id: impl Into<String>,
    ) -> Result<Self> {
        let runtime_dir = state_dir.as_ref().join("runtime");
        fs::create_dir_all(&runtime_dir)?;
        let path = runtime_dir.join("writer.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)?;
        loop {
            // SAFETY: the descriptor belongs to `file`, which remains open until Drop.
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // Linux defines EWOULDBLOCK and EAGAIN to the same value.
            if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Err(KernelError::WriterBusy(path));
            }
            return Err(KernelError::Io(error));
        }
        let metadata = WriterLockMetadata {
            // SAFETY: getpid has no preconditions.
            pid: unsafe { libc::getpid() as u32 },
            boot_id: boot_id.into(),
            workspace_key: workspace_key.into(),
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            started_at: now_ms(),
        };
        let encoded = serde_json::to_vec(&metadata)?;
        let mut lock = Self {
            path,
            file,
            metadata,
        };
        lock.file.set_len(0)?;
        lock.file.seek(SeekFrom::Start(0))?;
        lock.file.write_all(&encoded)?;
        lock.file.write_all(b"\n")?;
        lock.file.sync_data()?;
        Ok(lock)
    }

    pub fn try_acquire(
        state_dir: impl AsRef<Path>,
        workspace_key: impl Into<String>,
        boot_id: impl Into<String>,
    ) -> Result<Self> {
        Self::acquire(state_dir, workspace_key, boot_id)
    }

    pub fn metadata(&self) -> &WriterLockMetadata {
        &self.metadata
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // SAFETY: descriptor belongs to this lock file and Drop runs at most once.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTurn {
    pub turn_id: String,
    pub session_id: String,
    pub kind: TurnKind,
    pub status: TurnStatus,
    pub boot_id: String,
    pub last_cursor: u64,
    pub prepared_hash: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaJob {
    pub job_id: String,
    pub turn_id: String,
    pub provider_id: String,
    pub model_id: String,
    pub status: String,
    pub media_state: String,
    pub upstream_operation_json: Option<String>,
    pub storage_key: Option<String>,
    pub artifact_path: Option<String>,
    pub checksum: Option<String>,
    pub media_type: Option<String>,
    pub size_bytes: Option<u64>,
    pub error_json: Option<String>,
    pub updated_at: u64,
}

impl MediaJob {
    /// Build the persisted media reference from the provider wire artifact.
    /// Only metadata is stored here. The artifact bytes remain in external storage.
    pub fn from_artifact(
        job_id: impl Into<String>,
        turn_id: impl Into<String>,
        provider_id: impl Into<String>,
        model_id: impl Into<String>,
        status: impl Into<String>,
        media_state: impl Into<String>,
        artifact: &ProviderArtifactRef,
        storage_key: Option<String>,
        updated_at: u64,
    ) -> Self {
        Self {
            job_id: job_id.into(),
            turn_id: turn_id.into(),
            provider_id: provider_id.into(),
            model_id: model_id.into(),
            status: status.into(),
            media_state: media_state.into(),
            upstream_operation_json: None,
            storage_key,
            artifact_path: Some(artifact.path.clone()),
            checksum: Some(artifact.checksum.clone()),
            media_type: Some(artifact.media_type.clone()),
            size_bytes: Some(artifact.size),
            error_json: None,
            updated_at,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessRecord {
    pub process_id: String,
    pub turn_id: String,
    pub pid: i64,
    pub pgid: i64,
    pub boot_id: String,
    pub started_at: u64,
    pub status: String,
}

struct StateStoreInner {
    conn: Mutex<Connection>,
    rollout_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct StateStore {
    state_dir: PathBuf,
    inner: Arc<StateStoreInner>,
}

impl StateStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Result<Self> {
        Self::open(state_dir)
    }

    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&state_dir)?;
        fs::create_dir_all(state_dir.join("runtime"))?;
        fs::create_dir_all(state_dir.join("rollouts"))?;
        let conn = Connection::open(state_dir.join("state.sqlite"))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             CREATE TABLE IF NOT EXISTS agent_turns (
                 turn_id TEXT PRIMARY KEY, session_id TEXT NOT NULL, kind TEXT NOT NULL,
                 status TEXT NOT NULL, boot_id TEXT NOT NULL, last_cursor INTEGER NOT NULL DEFAULT 0,
                 prepared_hash TEXT, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS media_jobs (
                 job_id TEXT PRIMARY KEY, turn_id TEXT NOT NULL, provider_id TEXT NOT NULL,
                 model_id TEXT NOT NULL, status TEXT NOT NULL, media_state TEXT NOT NULL,
                 upstream_operation_json TEXT, storage_key TEXT, artifact_path TEXT, checksum TEXT,
                 media_type TEXT, size_bytes INTEGER, error_json TEXT, updated_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS processes (
                 process_id TEXT PRIMARY KEY, turn_id TEXT NOT NULL, pid INTEGER NOT NULL,
                 pgid INTEGER NOT NULL, boot_id TEXT NOT NULL, started_at INTEGER NOT NULL, status TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS adoption_leases (
                 turn_id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, lease_until_ms INTEGER NOT NULL
             );",
        )?;
        Ok(Self {
            state_dir,
            inner: Arc::new(StateStoreInner {
                conn: Mutex::new(conn),
                rollout_lock: Mutex::new(()),
            }),
        })
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn upsert_turn(
        &self,
        turn_id: impl Into<String>,
        session_id: impl Into<String>,
        kind: TurnKind,
        status: TurnStatus,
        boot_id: impl Into<String>,
        prepared_hash: Option<&str>,
    ) -> Result<()> {
        let now = now_ms();
        let turn_id = turn_id.into();
        let session_id = session_id.into();
        let boot_id = boot_id.into();
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            "INSERT INTO agent_turns(turn_id,session_id,kind,status,boot_id,last_cursor,prepared_hash,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,0,?6,?7,?7)
             ON CONFLICT(turn_id) DO UPDATE SET session_id=excluded.session_id,kind=excluded.kind,
               status=excluded.status,boot_id=excluded.boot_id,prepared_hash=excluded.prepared_hash,updated_at=excluded.updated_at",
            params![turn_id, session_id, kind.as_str(), status.as_str(), boot_id, prepared_hash, now as i64],
        )?;
        Ok(())
    }

    pub fn turn(&self, turn_id: &str) -> Result<Option<AgentTurn>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.query_row(
            "SELECT turn_id,session_id,kind,status,boot_id,last_cursor,prepared_hash,created_at,updated_at FROM agent_turns WHERE turn_id=?1",
            params![turn_id],
            |row| {
                let kind = row.get::<_, String>(2)?;
                let status = row.get::<_, String>(3)?;
                Ok(AgentTurn {
                    turn_id: row.get(0)?, session_id: row.get(1)?,
                    kind: if kind == "generation" { TurnKind::Generation } else { TurnKind::Agent },
                    status: TurnStatus::from_wire(&status), boot_id: row.get(4)?,
                    last_cursor: row.get::<_, i64>(5)? as u64, prepared_hash: row.get(6)?,
                    created_at: row.get::<_, i64>(7)? as u64, updated_at: row.get::<_, i64>(8)? as u64,
                })
            },
        ).optional().map_err(Into::into)
    }

    pub fn upsert_media_job(&self, job: &MediaJob) -> Result<()> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            "INSERT INTO media_jobs(job_id,turn_id,provider_id,model_id,status,media_state,upstream_operation_json,
              storage_key,artifact_path,checksum,media_type,size_bytes,error_json,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
             ON CONFLICT(job_id) DO UPDATE SET turn_id=excluded.turn_id,provider_id=excluded.provider_id,
              model_id=excluded.model_id,status=excluded.status,media_state=excluded.media_state,
              upstream_operation_json=excluded.upstream_operation_json,storage_key=excluded.storage_key,
              artifact_path=excluded.artifact_path,checksum=excluded.checksum,media_type=excluded.media_type,
              size_bytes=excluded.size_bytes,error_json=excluded.error_json,updated_at=excluded.updated_at",
            params![job.job_id, job.turn_id, job.provider_id, job.model_id, job.status, job.media_state,
                job.upstream_operation_json, job.storage_key, job.artifact_path, job.checksum, job.media_type,
                job.size_bytes.map(|v| v as i64), job.error_json, job.updated_at as i64],
        )?;
        Ok(())
    }

    pub fn media_job(&self, job_id: &str) -> Result<Option<MediaJob>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.query_row(
            "SELECT job_id,turn_id,provider_id,model_id,status,media_state,upstream_operation_json,
                    storage_key,artifact_path,checksum,media_type,size_bytes,error_json,updated_at FROM media_jobs WHERE job_id=?1",
            params![job_id],
            |row| Ok(MediaJob {
                job_id: row.get(0)?, turn_id: row.get(1)?, provider_id: row.get(2)?, model_id: row.get(3)?,
                status: row.get(4)?, media_state: row.get(5)?, upstream_operation_json: row.get(6)?,
                storage_key: row.get(7)?, artifact_path: row.get(8)?, checksum: row.get(9)?, media_type: row.get(10)?,
                size_bytes: row.get::<_, Option<i64>>(11)?.map(|v| v as u64), error_json: row.get(12)?,
                updated_at: row.get::<_, i64>(13)? as u64,
            }),
        ).optional().map_err(Into::into)
    }

    pub fn media_job_by_turn(&self, turn_id: &str) -> Result<Option<MediaJob>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.query_row(
            "SELECT job_id,turn_id,provider_id,model_id,status,media_state,upstream_operation_json,
                    storage_key,artifact_path,checksum,media_type,size_bytes,error_json,updated_at FROM media_jobs WHERE turn_id=?1",
            params![turn_id],
            |row| Ok(MediaJob {
                job_id: row.get(0)?, turn_id: row.get(1)?, provider_id: row.get(2)?, model_id: row.get(3)?,
                status: row.get(4)?, media_state: row.get(5)?, upstream_operation_json: row.get(6)?,
                storage_key: row.get(7)?, artifact_path: row.get(8)?, checksum: row.get(9)?, media_type: row.get(10)?,
                size_bytes: row.get::<_, Option<i64>>(11)?.map(|v| v as u64), error_json: row.get(12)?,
                updated_at: row.get::<_, i64>(13)? as u64,
            }),
        ).optional().map_err(Into::into)
    }

    pub fn upsert_process(&self, process: &ProcessRecord) -> Result<()> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.execute(
            "INSERT INTO processes(process_id,turn_id,pid,pgid,boot_id,started_at,status) VALUES(?1,?2,?3,?4,?5,?6,?7)
             ON CONFLICT(process_id) DO UPDATE SET turn_id=excluded.turn_id,pid=excluded.pid,pgid=excluded.pgid,
               boot_id=excluded.boot_id,started_at=excluded.started_at,status=excluded.status",
            params![process.process_id, process.turn_id, process.pid, process.pgid, process.boot_id, process.started_at as i64, process.status],
        )?;
        Ok(())
    }

    /// Atomic acquire, renewal, or takeover. `ttl_ms` is measured from `now_ms`.
    pub fn acquire_adoption_lease(
        &self,
        turn_id: &str,
        owner_id: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute(
            "INSERT INTO adoption_leases(turn_id,owner_id,lease_until_ms) VALUES(?1,?2,?3)
             ON CONFLICT(turn_id) DO UPDATE SET owner_id=excluded.owner_id,lease_until_ms=excluded.lease_until_ms
             WHERE adoption_leases.owner_id=?2 OR adoption_leases.lease_until_ms<=?4",
            params![turn_id, owner_id, now_ms.saturating_add(ttl_ms) as i64, now_ms as i64],
        )? == 1)
    }

    pub fn renew_adoption_lease(
        &self,
        turn_id: &str,
        owner_id: &str,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute(
            "UPDATE adoption_leases SET lease_until_ms=?3
             WHERE turn_id=?1 AND owner_id=?2 AND lease_until_ms>?4",
            params![
                turn_id,
                owner_id,
                now_ms.saturating_add(ttl_ms) as i64,
                now_ms as i64
            ],
        )? == 1)
    }

    pub fn adoption_lease(&self, turn_id: &str) -> Result<Option<(String, u64)>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.query_row(
            "SELECT owner_id,lease_until_ms FROM adoption_leases WHERE turn_id=?1",
            params![turn_id],
            |row| Ok((row.get(0)?, row.get::<_, i64>(1)? as u64)),
        )
        .optional()
        .map_err(Into::into)
    }
}

struct RolloutLogInner {
    state: StateStore,
    boot_id: String,
}

#[derive(Clone)]
pub struct RolloutLog {
    inner: Arc<RolloutLogInner>,
}

impl RolloutLog {
    pub fn open(state: StateStore, boot_id: impl Into<String>) -> Self {
        Self::new(state, boot_id)
    }

    pub fn new(state: StateStore, boot_id: impl Into<String>) -> Self {
        Self {
            inner: Arc::new(RolloutLogInner {
                state,
                boot_id: boot_id.into(),
            }),
        }
    }

    pub fn path(&self, session_id: &str, turn_id: &str) -> PathBuf {
        self.inner
            .state
            .state_dir()
            .join("rollouts")
            .join(session_id)
            .join(format!("{turn_id}.jsonl"))
    }

    pub fn boot_id(&self) -> &str {
        &self.inner.boot_id
    }

    /// Assign the next cursor, stamp this log's boot id, and append one JSONL record.
    pub fn append_event(&self, mut event: EventEnvelope) -> Result<EventEnvelope> {
        if event.boot_id != self.inner.boot_id {
            return Err(KernelError::StaleBootId {
                event_boot_id: event.boot_id,
                current_boot_id: self.inner.boot_id.clone(),
            });
        }
        let _guard = self
            .inner
            .state
            .inner
            .rollout_lock
            .lock()
            .expect("rollout mutex poisoned");
        let path = self.path(&event.session_id, &event.turn_id);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        self.repair_path(&path)?;
        let file_cursor = last_cursor_in_file(&path)?;
        let mut conn = self
            .inner
            .state
            .inner
            .conn
            .lock()
            .expect("state store mutex poisoned");
        let tx = conn.transaction()?;
        let now = now_ms() as i64;
        tx.execute(
            "INSERT INTO agent_turns(turn_id,session_id,kind,status,boot_id,last_cursor,created_at,updated_at)
             VALUES(?1,?2,'agent','queued',?3,0,?4,?4)
             ON CONFLICT(turn_id) DO UPDATE SET session_id=excluded.session_id,boot_id=excluded.boot_id,updated_at=excluded.updated_at",
            params![event.turn_id, event.session_id, self.inner.boot_id, now],
        )?;
        let db_cursor = tx.query_row(
            "SELECT last_cursor FROM agent_turns WHERE turn_id=?1",
            params![event.turn_id],
            |row| row.get::<_, i64>(0),
        )? as u64;
        event.cursor = db_cursor.max(file_cursor).saturating_add(1);
        event.boot_id = self.inner.boot_id.clone();
        let line = serde_json::to_vec(&event)?;
        let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
        file.write_all(&line)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        tx.execute(
            "UPDATE agent_turns SET last_cursor=?2,updated_at=?3 WHERE turn_id=?1",
            params![event.turn_id, event.cursor as i64, now],
        )?;
        tx.commit()?;
        Ok(event)
    }

    pub fn append_event_v2(&self, event: EventEnvelopeV2) -> Result<EventEnvelope> {
        self.append_event(event.to_legacy_envelope()?)
    }

    pub fn replay_since(
        &self,
        session_id: &str,
        turn_id: &str,
        after_cursor: u64,
    ) -> Result<Vec<EventEnvelope>> {
        let _guard = self
            .inner
            .state
            .inner
            .rollout_lock
            .lock()
            .expect("rollout mutex poisoned");
        let path = self.path(session_id, turn_id);
        self.repair_path(&path)?;
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(path)?;
        let mut events = Vec::new();
        for (line, raw) in content.lines().enumerate() {
            let event = serde_json::from_str::<EventEnvelope>(raw)
                .map_err(|_| KernelError::InvalidRolloutLine { line })?;
            if event.cursor > after_cursor {
                events.push(event);
            }
        }
        Ok(events)
    }

    /// Safely remove incomplete or malformed trailing records from all rollout files.
    pub fn repair_truncated_tail(&self) -> Result<u64> {
        let _guard = self
            .inner
            .state
            .inner
            .rollout_lock
            .lock()
            .expect("rollout mutex poisoned");
        let root = self.inner.state.state_dir().join("rollouts");
        if !root.exists() {
            return Ok(0);
        }
        let mut repaired = 0;
        for session in fs::read_dir(root)? {
            let session = session?.path();
            if !session.is_dir() {
                continue;
            }
            for file in fs::read_dir(session)? {
                let path = file?.path();
                if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl") {
                    repaired += self.repair_path(&path)?;
                }
            }
        }
        Ok(repaired)
    }

    /// Safely repair one known rollout file.
    pub fn repair_truncated_tail_for(&self, session_id: &str, turn_id: &str) -> Result<u64> {
        let _guard = self
            .inner
            .state
            .inner
            .rollout_lock
            .lock()
            .expect("rollout mutex poisoned");
        self.repair_path(&self.path(session_id, turn_id))
    }

    fn repair_path(&self, path: &Path) -> Result<u64> {
        if !path.exists() {
            return Ok(0);
        }
        let mut bytes = Vec::new();
        File::open(path)?.read_to_end(&mut bytes)?;
        let original = bytes.len() as u64;
        let mut valid_end = 0usize;
        let mut offset = 0usize;
        for chunk in bytes.split_inclusive(|b| *b == b'\n') {
            let has_newline = chunk.last() == Some(&b'\n');
            let line = if has_newline {
                &chunk[..chunk.len() - 1]
            } else {
                chunk
            };
            if line.is_empty() {
                valid_end = offset + chunk.len();
                offset += chunk.len();
                continue;
            }
            if serde_json::from_slice::<EventEnvelope>(line).is_err() {
                break;
            }
            valid_end = offset + chunk.len();
            offset += chunk.len();
        }
        if valid_end < bytes.len() {
            let file = OpenOptions::new().write(true).open(path)?;
            file.set_len(valid_end as u64)?;
            file.sync_data()?;
        }
        Ok(original - valid_end as u64)
    }
}

fn last_cursor_in_file(path: &Path) -> Result<u64> {
    if !path.exists() {
        return Ok(0);
    }
    let content = fs::read_to_string(path)?;
    Ok(content
        .lines()
        .filter_map(|line| {
            serde_json::from_str::<EventEnvelope>(line)
                .ok()
                .map(|e| e.cursor)
        })
        .max()
        .unwrap_or(0))
}

pub struct RuntimeKernel {
    pub state_dir: PathBuf,
    pub boot_id: String,
    next_cursor: AtomicU64,
    writer_lock: Option<WriterLock>,
    state_store: Option<StateStore>,
    rollout_log: Option<RolloutLog>,
}

impl RuntimeKernel {
    pub fn open(state_dir: impl AsRef<Path>, workspace_key: impl Into<String>) -> Result<Self> {
        let state_dir = state_dir.as_ref().to_path_buf();
        let boot_id = Uuid::new_v4().to_string();
        let writer_lock = WriterLock::acquire(&state_dir, workspace_key, boot_id.clone())?;
        let state_store = StateStore::open(&state_dir)?;
        let rollout_log = RolloutLog::new(state_store.clone(), boot_id.clone());
        Ok(Self {
            state_dir,
            boot_id,
            next_cursor: AtomicU64::new(1),
            writer_lock: Some(writer_lock),
            state_store: Some(state_store),
            rollout_log: Some(rollout_log),
        })
    }

    /// Compatibility constructor for callers that only need in-memory events.
    pub fn new(state_dir: PathBuf, boot_id: impl Into<String>) -> Self {
        Self {
            state_dir,
            boot_id: boot_id.into(),
            next_cursor: AtomicU64::new(1),
            writer_lock: None,
            state_store: None,
            rollout_log: None,
        }
    }

    pub fn state_store(&self) -> Option<&StateStore> {
        self.state_store.as_ref()
    }
    pub fn rollout_log(&self) -> Option<&RolloutLog> {
        self.rollout_log.as_ref()
    }
    pub fn writer_lock(&self) -> Option<&WriterLock> {
        self.writer_lock.as_ref()
    }

    pub fn next_event(
        &self,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        event_type: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> EventEnvelope {
        let cursor = self.next_cursor.fetch_add(1, Ordering::SeqCst);
        EventEnvelope {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            cursor,
            boot_id: self.boot_id.clone(),
            event_type: event_type.into(),
            payload_json: payload_json.into(),
        }
    }

    pub fn append_event(
        &self,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        event_type: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Result<EventEnvelope> {
        let log = self.rollout_log.as_ref().ok_or(KernelError::NotOpened)?;
        log.append_event(EventEnvelope {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            cursor: 0,
            boot_id: self.boot_id.clone(),
            event_type: event_type.into(),
            payload_json: payload_json.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn event(boot: &str) -> EventEnvelope {
        EventEnvelope::new("s1", "t1", 0, boot, "accepted", "{}")
    }

    #[test]
    fn writer_lock_contention_and_cleanup() {
        let dir = tempdir().unwrap();
        let first = WriterLock::acquire(dir.path(), "workspace", "a").unwrap();
        assert!(matches!(
            WriterLock::acquire(dir.path(), "workspace", "b"),
            Err(KernelError::WriterBusy(_))
        ));
        drop(first);
        WriterLock::acquire(dir.path(), "workspace", "c").unwrap();
    }

    #[test]
    fn monotonic_cursor_and_replay() {
        let dir = tempdir().unwrap();
        let log = RolloutLog::new(StateStore::open(dir.path()).unwrap(), "boot");
        let first = log.append_event(event("boot")).unwrap();
        let second = log
            .append_event(EventEnvelope::new("s1", "t1", 999, "boot", "done", "{}"))
            .unwrap();
        assert_eq!((first.cursor, second.cursor), (1, 2));
        assert_eq!(log.replay_since("s1", "t1", 1).unwrap().len(), 1);
    }

    #[test]
    fn repairs_truncated_tail() {
        let dir = tempdir().unwrap();
        let log = RolloutLog::new(StateStore::open(dir.path()).unwrap(), "boot");
        log.append_event(event("boot")).unwrap();
        let mut file = OpenOptions::new()
            .append(true)
            .open(log.path("s1", "t1"))
            .unwrap();
        file.write_all(br#"{"#).unwrap();
        assert_eq!(log.repair_truncated_tail().unwrap(), 1);
        assert_eq!(log.replay_since("s1", "t1", 0).unwrap().len(), 1);
    }

    #[test]
    fn stale_boot_is_fenced() {
        let dir = tempdir().unwrap();
        let log = RolloutLog::new(StateStore::open(dir.path()).unwrap(), "new");
        assert!(matches!(
            log.append_event(event("old")),
            Err(KernelError::StaleBootId { .. })
        ));
    }

    #[test]
    fn adoption_lease_is_cas() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        assert!(store.acquire_adoption_lease("t", "a", 100, 10).unwrap());
        assert!(!store.acquire_adoption_lease("t", "b", 105, 10).unwrap());
        assert!(store.acquire_adoption_lease("t", "b", 111, 10).unwrap());
    }

    #[test]
    fn concurrent_adoption_lease_has_one_winner() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        let left = store.clone();
        let right = store.clone();
        let a = std::thread::spawn(move || left.acquire_adoption_lease("t", "a", 100, 100));
        let b = std::thread::spawn(move || right.acquire_adoption_lease("t", "b", 100, 100));
        let wins = [a.join().unwrap().unwrap(), b.join().unwrap().unwrap()]
            .into_iter()
            .filter(|won| *won)
            .count();
        assert_eq!(wins, 1);
    }

    #[test]
    fn media_job_survives_restart_without_bytes() {
        let dir = tempdir().unwrap();
        let job = MediaJob {
            job_id: "j".into(),
            turn_id: "t".into(),
            provider_id: "p".into(),
            model_id: "m".into(),
            status: "running".into(),
            media_state: "submitted".into(),
            upstream_operation_json: Some(r#"{"id":"up"}"#.into()),
            storage_key: Some("objects/k".into()),
            artifact_path: None,
            checksum: None,
            media_type: Some("image/png".into()),
            size_bytes: None,
            error_json: None,
            updated_at: 1,
        };
        StateStore::open(dir.path())
            .unwrap()
            .upsert_media_job(&job)
            .unwrap();
        assert_eq!(
            StateStore::open(dir.path())
                .unwrap()
                .media_job("j")
                .unwrap()
                .unwrap(),
            job
        );
    }

    #[test]
    fn compatibility_constructor_allocates_events() {
        let kernel = RuntimeKernel::new(PathBuf::from("/tmp/woohaa3-cli-test"), "boot-test");
        assert_eq!(kernel.next_event("s1", "t1", "accepted", "{}").cursor, 1);
    }
}
