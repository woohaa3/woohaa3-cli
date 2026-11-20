//! Single-writer runtime state, durable rollout events, and restart recovery.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(unix)]
use std::os::fd::AsRawFd;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as SqlValue};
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

/// Current wall-clock timestamp in Unix milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn create_runtime_dir(state_dir: &Path) -> io::Result<PathBuf> {
    let runtime_dir = state_dir.join("runtime");
    #[cfg(unix)]
    {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(&runtime_dir)?;
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&runtime_dir)?;
    }
    Ok(runtime_dir)
}

#[cfg(unix)]
fn lock_file_exclusive(file: &File, path: &Path) -> Result<()> {
    loop {
        // SAFETY: the descriptor belongs to `file`, which remains open until Drop.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        let code = error.raw_os_error();
        if code == Some(libc::EINTR) {
            continue;
        }
        if code == Some(libc::EWOULDBLOCK) || code == Some(libc::EAGAIN) {
            return Err(KernelError::WriterBusy(path.to_path_buf()));
        }
        return Err(KernelError::Io(error));
    }
}

#[cfg(unix)]
fn unlock_file(file: &File) {
    // SAFETY: descriptor belongs to this lock file and Drop runs at most once.
    unsafe {
        libc::flock(file.as_raw_fd(), libc::LOCK_UN);
    }
}

#[cfg(windows)]
mod win_lock {
    use std::ffi::c_void;
    use std::fs::File;
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;

    use crate::{KernelError, Result};

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    const ERROR_LOCK_VIOLATION: i32 = 33;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    pub(crate) fn lock_file_exclusive(file: &File, path: &Path) -> Result<()> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        // SAFETY: handle belongs to `file` and `overlapped` is valid for the duration of the call.
        let ok = unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                1,
                0,
                &mut overlapped,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(ERROR_LOCK_VIOLATION) | Some(ERROR_SHARING_VIOLATION)
        ) {
            return Err(KernelError::WriterBusy(path.to_path_buf()));
        }
        Err(KernelError::Io(error))
    }

    pub(crate) fn unlock_file(file: &File) {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            h_event: std::ptr::null_mut(),
        };
        // SAFETY: handle belongs to `file` and `overlapped` matches the locked byte range.
        unsafe {
            UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut overlapped);
        }
    }
}

#[cfg(windows)]
use win_lock::{lock_file_exclusive, unlock_file};

#[cfg(not(any(unix, windows)))]
fn lock_file_exclusive(_file: &File, _path: &Path) -> Result<()> {
    Err(KernelError::Io(io::Error::new(
        io::ErrorKind::Unsupported,
        "WriterLock is only supported on Unix and Windows",
    )))
}

#[cfg(not(any(unix, windows)))]
fn unlock_file(_file: &File) {}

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
        let runtime_dir = create_runtime_dir(state_dir.as_ref())?;
        let path = runtime_dir.join("writer.lock");
        let mut open_options = OpenOptions::new();
        open_options.create(true).read(true).write(true);
        #[cfg(unix)]
        open_options.mode(0o600);
        let file = open_options.open(&path)?;
        lock_file_exclusive(&file, &path)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let metadata = WriterLockMetadata {
            pid: std::process::id(),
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
        // Release the OS lock and let the file handle close without unlinking `self.path`,
        // avoiding the flock + unlink inode race across concurrent daemon startups.
        unlock_file(&self.file);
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
        create_runtime_dir(&state_dir)?;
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
             CREATE INDEX IF NOT EXISTS idx_agent_turns_session_status ON agent_turns(session_id, status);
             CREATE INDEX IF NOT EXISTS idx_agent_turns_status ON agent_turns(status);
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
             CREATE INDEX IF NOT EXISTS idx_processes_status ON processes(status);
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
            row_to_agent_turn,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn update_turn_status(&self, turn_id: &str, status: TurnStatus) -> Result<bool> {
        let now = now_ms() as i64;
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute(
            "UPDATE agent_turns SET status=?2,updated_at=?3 WHERE turn_id=?1",
            params![turn_id, status.as_str(), now],
        )? == 1)
    }

    pub fn list_turns(
        &self,
        session_id: Option<&str>,
        status: Option<TurnStatus>,
        limit: Option<usize>,
    ) -> Result<Vec<AgentTurn>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        let mut sql = String::from(
            "SELECT turn_id,session_id,kind,status,boot_id,last_cursor,prepared_hash,created_at,updated_at FROM agent_turns",
        );
        let mut clauses = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        if let Some(session_id) = session_id {
            clauses.push(format!("session_id=?{}", values.len() + 1));
            values.push(SqlValue::Text(session_id.to_owned()));
        }
        if let Some(status) = status {
            clauses.push(format!("status=?{}", values.len() + 1));
            values.push(SqlValue::Text(status.as_str().to_owned()));
        }
        if !clauses.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&clauses.join(" AND "));
        }
        sql.push_str(" ORDER BY updated_at DESC, created_at DESC, turn_id ASC");
        if let Some(limit) = limit {
            sql.push_str(&format!(" LIMIT ?{}", values.len() + 1));
            values.push(SqlValue::Integer(limit.min(i64::MAX as usize) as i64));
        }
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(values), row_to_agent_turn)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
    }

    pub fn list_active_turns(&self) -> Result<Vec<AgentTurn>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT turn_id,session_id,kind,status,boot_id,last_cursor,prepared_hash,created_at,updated_at
             FROM agent_turns
             WHERE status IN ('queued','running','materializing')
             ORDER BY updated_at DESC, created_at DESC, turn_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_agent_turn)?;
        rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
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

    pub fn process(&self, process_id: &str) -> Result<Option<ProcessRecord>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        conn.query_row(
            "SELECT process_id,turn_id,pid,pgid,boot_id,started_at,status FROM processes WHERE process_id=?1",
            params![process_id],
            row_to_process_record,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn list_processes(&self, status_filter: Option<&str>) -> Result<Vec<ProcessRecord>> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        if let Some(status) = status_filter {
            let mut stmt = conn.prepare(
                "SELECT process_id,turn_id,pid,pgid,boot_id,started_at,status
                 FROM processes WHERE status=?1 ORDER BY started_at ASC, process_id ASC",
            )?;
            let rows = stmt.query_map(params![status], row_to_process_record)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
        } else {
            let mut stmt = conn.prepare(
                "SELECT process_id,turn_id,pid,pgid,boot_id,started_at,status
                 FROM processes ORDER BY started_at ASC, process_id ASC",
            )?;
            let rows = stmt.query_map([], row_to_process_record)?;
            rows.collect::<rusqlite::Result<Vec<_>>>().map_err(Into::into)
        }
    }

    pub fn update_process_status(&self, process_id: &str, status: &str) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute(
            "UPDATE processes SET status=?2 WHERE process_id=?1",
            params![process_id, status],
        )? == 1)
    }

    pub fn delete_process(&self, process_id: &str) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute("DELETE FROM processes WHERE process_id=?1", params![process_id])? == 1)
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

    pub fn release_adoption_lease(&self, turn_id: &str, owner_id: &str) -> Result<bool> {
        let conn = self.inner.conn.lock().expect("state store mutex poisoned");
        Ok(conn.execute(
            "DELETE FROM adoption_leases WHERE turn_id=?1 AND owner_id=?2",
            params![turn_id, owner_id],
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

fn row_to_agent_turn(row: &rusqlite::Row<'_>) -> rusqlite::Result<AgentTurn> {
    let kind = row.get::<_, String>(2)?;
    let status = row.get::<_, String>(3)?;
    Ok(AgentTurn {
        turn_id: row.get(0)?,
        session_id: row.get(1)?,
        kind: if kind == "generation" {
            TurnKind::Generation
        } else {
            TurnKind::Agent
        },
        status: TurnStatus::from_wire(&status),
        boot_id: row.get(4)?,
        last_cursor: row.get::<_, i64>(5)? as u64,
        prepared_hash: row.get(6)?,
        created_at: row.get::<_, i64>(7)? as u64,
        updated_at: row.get::<_, i64>(8)? as u64,
    })
}

fn row_to_process_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<ProcessRecord> {
    Ok(ProcessRecord {
        process_id: row.get(0)?,
        turn_id: row.get(1)?,
        pid: row.get(2)?,
        pgid: row.get(3)?,
        boot_id: row.get(4)?,
        started_at: row.get::<_, i64>(5)? as u64,
        status: row.get(6)?,
    })
}

struct RolloutLogInner {
    state: StateStore,
    boot_id: String,
    cursors: Mutex<HashMap<(String, String), u64>>,
    repaired: Mutex<HashSet<PathBuf>>,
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
                cursors: Mutex::new(HashMap::new()),
                repaired: Mutex::new(HashSet::new()),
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
        let cached_cursor =
            self.ensure_repaired_and_cached(&event.session_id, &event.turn_id, &path)?;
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
        event.cursor = db_cursor.max(cached_cursor).saturating_add(1);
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
        self.inner
            .cursors
            .lock()
            .expect("rollout cursors mutex poisoned")
            .insert((event.session_id.clone(), event.turn_id.clone()), event.cursor);
        self.inner
            .repaired
            .lock()
            .expect("rollout repaired mutex poisoned")
            .insert(path);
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
        self.ensure_repaired_and_cached(session_id, turn_id, &path)?;
        if !path.exists() {
            return Ok(Vec::new());
        }
        let content = fs::read_to_string(path)?;
        let mut events = Vec::new();
        for (line, raw) in content.lines().enumerate() {
            if raw.is_empty() {
                continue;
            }
            let event = serde_json::from_str::<EventEnvelope>(raw)
                .map_err(|_| KernelError::InvalidRolloutLine { line })?;
            if event.cursor > after_cursor {
                events.push(event);
            }
        }
        Ok(events)
    }

    /// Safely remove incomplete or malformed trailing records from all rollout files
    /// and refresh the in-memory cursor cache.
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
        let mut repaired_bytes = 0;
        for session in fs::read_dir(root)? {
            let session_path = session?.path();
            if !session_path.is_dir() {
                continue;
            }
            let session_id = session_path
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned);
            for file in fs::read_dir(&session_path)? {
                let path = file?.path();
                if path.extension().and_then(|extension| extension.to_str()) == Some("jsonl") {
                    let (bytes, max_cursor) = self.repair_and_scan_path(&path)?;
                    repaired_bytes += bytes;
                    self.inner
                        .repaired
                        .lock()
                        .expect("rollout repaired mutex poisoned")
                        .insert(path.clone());
                    if let (Some(session_id), Some(turn_id)) = (
                        session_id.as_ref(),
                        path.file_stem().and_then(|stem| stem.to_str()),
                    ) {
                        self.inner
                            .cursors
                            .lock()
                            .expect("rollout cursors mutex poisoned")
                            .insert((session_id.clone(), turn_id.to_owned()), max_cursor);
                    }
                }
            }
        }
        Ok(repaired_bytes)
    }

    /// Safely repair one known rollout file and refresh its cached cursor.
    pub fn repair_truncated_tail_for(&self, session_id: &str, turn_id: &str) -> Result<u64> {
        let _guard = self
            .inner
            .state
            .inner
            .rollout_lock
            .lock()
            .expect("rollout mutex poisoned");
        let path = self.path(session_id, turn_id);
        let (repaired_bytes, max_cursor) = self.repair_and_scan_path(&path)?;
        self.inner
            .repaired
            .lock()
            .expect("rollout repaired mutex poisoned")
            .insert(path);
        self.inner
            .cursors
            .lock()
            .expect("rollout cursors mutex poisoned")
            .insert((session_id.to_owned(), turn_id.to_owned()), max_cursor);
        Ok(repaired_bytes)
    }

    fn ensure_repaired_and_cached(
        &self,
        session_id: &str,
        turn_id: &str,
        path: &Path,
    ) -> Result<u64> {
        let is_repaired = self
            .inner
            .repaired
            .lock()
            .expect("rollout repaired mutex poisoned")
            .contains(path);
        if is_repaired
            && let Some(&cursor) = self
                .inner
                .cursors
                .lock()
                .expect("rollout cursors mutex poisoned")
                .get(&(session_id.to_owned(), turn_id.to_owned()))
        {
            return Ok(cursor);
        }
        let (_, max_cursor) = self.repair_and_scan_path(path)?;
        self.inner
            .repaired
            .lock()
            .expect("rollout repaired mutex poisoned")
            .insert(path.to_path_buf());
        self.inner
            .cursors
            .lock()
            .expect("rollout cursors mutex poisoned")
            .insert((session_id.to_owned(), turn_id.to_owned()), max_cursor);
        Ok(max_cursor)
    }

    fn repair_and_scan_path(&self, path: &Path) -> Result<(u64, u64)> {
        if !path.exists() {
            return Ok((0, 0));
        }
        let mut bytes = Vec::new();
        File::open(path)?.read_to_end(&mut bytes)?;
        let original = bytes.len() as u64;
        let mut valid_end = 0usize;
        let mut offset = 0usize;
        let mut max_cursor = 0u64;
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
            let Ok(event) = serde_json::from_slice::<EventEnvelope>(line) else {
                break;
            };
            max_cursor = max_cursor.max(event.cursor);
            valid_end = offset + chunk.len();
            offset += chunk.len();
        }
        if valid_end < bytes.len() {
            let file = OpenOptions::new().write(true).open(path)?;
            file.set_len(valid_end as u64)?;
            file.sync_data()?;
        }
        Ok((original - valid_end as u64, max_cursor))
    }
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
        rollout_log.repair_truncated_tail()?;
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

    #[test]
    fn writer_lock_retains_file_on_drop_and_enforces_permissions() {
        let dir = tempdir().unwrap();
        let first = WriterLock::acquire(dir.path(), "workspace", "boot-1").unwrap();
        let lock_path = first.path().to_path_buf();
        let runtime_dir = dir.path().join("runtime");
        assert_eq!(first.metadata().pid, std::process::id());
        assert!(lock_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_eq!(fs::metadata(&runtime_dir).unwrap().mode() & 0o777, 0o700);
            assert_eq!(fs::metadata(&lock_path).unwrap().mode() & 0o777, 0o600);
        }

        // Concurrent contention must return WriterBusy.
        let dir_path = dir.path().to_path_buf();
        let contended = std::thread::spawn(move || {
            WriterLock::try_acquire(&dir_path, "workspace", "boot-2")
        })
        .join()
        .unwrap();
        assert!(matches!(contended, Err(KernelError::WriterBusy(_))));

        // Dropping the lock must NOT delete the lock file (prevents flock + unlink inode race).
        drop(first);
        assert!(lock_path.exists());

        // Re-acquiring succeeds on the same lock file path.
        let second = WriterLock::acquire(dir.path(), "workspace", "boot-3").unwrap();
        assert_eq!(second.path(), lock_path.as_path());
        assert_eq!(second.metadata().boot_id, "boot-3");
    }

    #[test]
    fn rollout_log_high_volume_append_and_reopen_recovery() {
        let dir = tempdir().unwrap();
        let kernel = RuntimeKernel::open(dir.path(), "ws-perf").unwrap();
        let log = kernel.rollout_log().unwrap().clone();
        let boot_id = kernel.boot_id.clone();

        let started = std::time::Instant::now();
        for expected in 1..=2000_u64 {
            let env = log
                .append_event(EventEnvelope::new(
                    "s-perf",
                    "t-perf",
                    0,
                    &boot_id,
                    "delta",
                    format!(r#"{{"i":{expected}}}"#),
                ))
                .unwrap();
            assert_eq!(env.cursor, expected);
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "2000 rollout appends took too long ({elapsed:?}), O(N^2) regression?"
        );

        let tail = log.replay_since("s-perf", "t-perf", 1995).unwrap();
        assert_eq!(tail.len(), 5);
        assert_eq!(tail.first().unwrap().cursor, 1996);
        assert_eq!(tail.last().unwrap().cursor, 2000);

        // Simulate external truncated tail before reopening kernel.
        let path = log.path("s-perf", "t-perf");
        drop(log);
        drop(kernel);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(br#"{"truncated":true"#).unwrap();
        drop(file);

        // RuntimeKernel::open automatically repairs truncated tail and prewarms cursors.
        let reopened = RuntimeKernel::open(dir.path(), "ws-perf").unwrap();
        let next = reopened
            .append_event("s-perf", "t-perf", "completed", "{}")
            .unwrap();
        assert_eq!(next.cursor, 2001);
        assert_eq!(
            reopened
                .rollout_log()
                .unwrap()
                .replay_since("s-perf", "t-perf", 2000)
                .unwrap()
                .len(),
            1
        );

        // Explicit repair_truncated_tail_for also refreshes cache after external corruption.
        let garbage = br#"{"bad"#;
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(garbage).unwrap();
        drop(file);
        assert_eq!(
            reopened
                .rollout_log()
                .unwrap()
                .repair_truncated_tail_for("s-perf", "t-perf")
                .unwrap(),
            garbage.len() as u64
        );
        let after_repair = reopened
            .append_event("s-perf", "t-perf", "after_repair", "{}")
            .unwrap();
        assert_eq!(after_repair.cursor, 2002);
    }

    #[test]
    fn state_store_processes_crud_and_turn_queries() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();
        assert!(now_ms() > 0);

        // Processes CRUD
        let p1 = ProcessRecord {
            process_id: "proc-1".into(),
            turn_id: "t-1".into(),
            pid: 1001,
            pgid: 1001,
            boot_id: "boot-a".into(),
            started_at: 100,
            status: "running".into(),
        };
        let p2 = ProcessRecord {
            process_id: "proc-2".into(),
            turn_id: "t-2".into(),
            pid: 1002,
            pgid: 1002,
            boot_id: "boot-a".into(),
            started_at: 200,
            status: "stopped".into(),
        };
        store.upsert_process(&p1).unwrap();
        store.upsert_process(&p2).unwrap();

        assert_eq!(store.process("proc-1").unwrap(), Some(p1.clone()));
        assert_eq!(store.process("missing").unwrap(), None);
        assert_eq!(store.list_processes(None).unwrap().len(), 2);
        assert_eq!(store.list_processes(Some("running")).unwrap(), vec![p1.clone()]);
        assert_eq!(store.list_processes(Some("stopped")).unwrap(), vec![p2.clone()]);

        assert!(store.update_process_status("proc-1", "stopped").unwrap());
        assert!(!store.update_process_status("missing", "stopped").unwrap());
        assert_eq!(store.list_processes(Some("running")).unwrap().len(), 0);
        assert_eq!(store.list_processes(Some("stopped")).unwrap().len(), 2);

        assert!(store.delete_process("proc-2").unwrap());
        assert!(!store.delete_process("proc-2").unwrap());
        assert_eq!(store.list_processes(None).unwrap().len(), 1);

        // Turn list / active turns / status updates
        store
            .upsert_turn("t-queued", "s-1", TurnKind::Agent, TurnStatus::Queued, "b1", None)
            .unwrap();
        store
            .upsert_turn(
                "t-running",
                "s-1",
                TurnKind::Agent,
                TurnStatus::Running,
                "b1",
                Some("hash-1"),
            )
            .unwrap();
        store
            .upsert_turn(
                "t-mat",
                "s-2",
                TurnKind::Generation,
                TurnStatus::Materializing,
                "b1",
                None,
            )
            .unwrap();
        store
            .upsert_turn(
                "t-done",
                "s-2",
                TurnKind::Agent,
                TurnStatus::Succeeded,
                "b1",
                None,
            )
            .unwrap();

        assert_eq!(store.list_turns(None, None, None).unwrap().len(), 4);
        assert_eq!(store.list_turns(Some("s-1"), None, None).unwrap().len(), 2);
        assert_eq!(
            store
                .list_turns(Some("s-1"), Some(TurnStatus::Running), None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(store.list_turns(None, None, Some(2)).unwrap().len(), 2);
        assert_eq!(store.list_active_turns().unwrap().len(), 3);

        assert!(store.update_turn_status("t-running", TurnStatus::Succeeded).unwrap());
        assert!(!store.update_turn_status("missing", TurnStatus::Failed).unwrap());
        assert_eq!(store.list_active_turns().unwrap().len(), 2);
        assert_eq!(
            store.turn("t-running").unwrap().unwrap().status,
            TurnStatus::Succeeded
        );
    }

    #[test]
    fn adoption_lease_acquire_renew_takeover_and_release() {
        let dir = tempdir().unwrap();
        let store = StateStore::open(dir.path()).unwrap();

        // Acquire by owner A
        assert!(store.acquire_adoption_lease("t-lease", "owner-a", 1000, 500).unwrap());
        assert_eq!(
            store.adoption_lease("t-lease").unwrap(),
            Some(("owner-a".into(), 1500))
        );

        // Owner B cannot steal before expiry, nor renew, nor release
        assert!(!store.acquire_adoption_lease("t-lease", "owner-b", 1200, 500).unwrap());
        assert!(!store.renew_adoption_lease("t-lease", "owner-b", 1200, 500).unwrap());
        assert!(!store.release_adoption_lease("t-lease", "owner-b").unwrap());

        // Owner A can renew before expiry
        assert!(store.renew_adoption_lease("t-lease", "owner-a", 1400, 500).unwrap());
        assert_eq!(
            store.adoption_lease("t-lease").unwrap(),
            Some(("owner-a".into(), 1900))
        );

        // After expiry, owner B can take over
        assert!(store.acquire_adoption_lease("t-lease", "owner-b", 1900, 500).unwrap());
        assert_eq!(
            store.adoption_lease("t-lease").unwrap(),
            Some(("owner-b".into(), 2400))
        );

        // Owner A can no longer release B's lease, but B can release it
        assert!(!store.release_adoption_lease("t-lease", "owner-a").unwrap());
        assert!(store.release_adoption_lease("t-lease", "owner-b").unwrap());
        assert_eq!(store.adoption_lease("t-lease").unwrap(), None);

        // After release, owner A can acquire immediately
        assert!(store.acquire_adoption_lease("t-lease", "owner-a", 2000, 500).unwrap());
    }
}
