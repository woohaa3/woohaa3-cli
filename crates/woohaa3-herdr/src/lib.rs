//! The in-process herdr-core session adapter used by woohaa3 agents.

use herdr_core::api::{Call, CoreInfo};
use herdr_core::holder_proto as proto;
use herdr_core::paths::{HOLDER_ID, Paths, read_state, write_atomic};
use herdr_core::platform;
use herdr_core::runtime::Core;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// Default grace period used by [`EmbeddedHerdrDriver::cancel_session`] between
/// graceful interrupt / `SIGTERM` and escalating to `kill`.
const DEFAULT_CANCEL_GRACE: Duration = Duration::from_secs(2);

/// Default number of scrollback lines included in [`EmbeddedHerdrDriver::first_paint`].
const DEFAULT_FIRST_PAINT_HISTORY: usize = 500;

/// Upper bound on raw PTY output chunks buffered per terminal for incremental polling.
const MAX_RAW_CHUNKS_PER_TERMINAL: usize = 2048;

/// Upper bound on raw PTY output bytes buffered per terminal for incremental polling.
const MAX_RAW_BYTES_PER_TERMINAL: usize = 4 * 1024 * 1024;

/// Additional bytes appended by `herdr-core` when creating per-holder socket files:
/// `<holder_socket without .sock>.<HOLDER_ID hex chars>.sock`.
const HOLDER_SOCKET_EXTRA_LEN: usize = 1 + HOLDER_ID;

/// The backend selected for agent sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HerdrBackendMode {
    EmbeddedLibrary,
    PrivateSidecar { binary_path: PathBuf },
}

/// A request to start a terminal-backed agent session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSpawnSpec {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub session_name: String,
}

impl SessionSpawnSpec {
    /// Creates a new spawn specification for a terminal-backed session.
    pub fn new(argv: Vec<String>, cwd: PathBuf, session_name: impl Into<String>) -> Self {
        Self {
            argv,
            cwd,
            session_name: session_name.into(),
        }
    }
}

/// The stable identifier returned by herdr-core for a started session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionHandle {
    pub id: String,
}

/// A compact public view of a herdr-core terminal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: String,
    pub name: Option<String>,
    pub state: String,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
}

/// Program status reported via OSC 7501 and tracked by `herdr-core`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HerdrOscStatus {
    pub state: String,
    pub kind: Option<String>,
    pub progress: Option<u8>,
    pub app: String,
    pub title: String,
    pub msg: String,
    pub updated_ms: Option<u64>,
}

/// Detailed live/finished view of a herdr-core terminal for viewer attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetail {
    pub id: String,
    pub name: Option<String>,
    pub state: String,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub cols: u16,
    pub rows: u16,
    pub status: Option<HerdrOscStatus>,
    pub title: String,
    pub created_ms: u64,
    pub finished_ms: Option<u64>,
}

/// Result of a long-poll or first-paint stream attach call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawOutputPoll {
    pub first_paint: Option<Vec<u8>>,
    pub chunks: Vec<(u64, Vec<u8>)>,
    pub next_cursor: u64,
    pub state: String,
    pub status: Option<HerdrOscStatus>,
    pub exit_code: Option<i32>,
}

struct RawOutputBuffer {
    next_seq: u64,
    chunks: VecDeque<(u64, Vec<u8>)>,
    total_bytes: usize,
    notify: Arc<Notify>,
    flush_tx: Option<mpsc::UnboundedSender<oneshot::Sender<()>>>,
}

impl RawOutputBuffer {
    fn new() -> Self {
        Self {
            next_seq: 1,
            chunks: VecDeque::new(),
            total_bytes: 0,
            notify: Arc::new(Notify::new()),
            flush_tx: None,
        }
    }

    fn push(&mut self, bytes: Vec<u8>) {
        if bytes.is_empty() {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(bytes.len());
        self.chunks.push_back((seq, bytes));
        while self.chunks.len() > MAX_RAW_CHUNKS_PER_TERMINAL
            || (self.total_bytes > MAX_RAW_BYTES_PER_TERMINAL && self.chunks.len() > 1)
        {
            if let Some((_, dropped)) = self.chunks.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(dropped.len());
            }
        }
        self.notify.notify_waiters();
    }

    fn latest_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    fn chunks_after(&self, cursor: u64) -> Vec<(u64, Vec<u8>)> {
        self.chunks
            .iter()
            .filter(|(seq, _)| *seq > cursor)
            .cloned()
            .collect()
    }
}

/// Errors returned by the herdr adapter.
#[derive(Debug, Error)]
pub enum HerdrError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("herdr-core RPC error ({kind}): {message}")]
    Rpc { kind: String, message: String },
    #[error("herdr-core executable was not found; set HERDR_CORE_BIN")]
    MissingBinary,
    #[error("herdr-core process failed: {0}")]
    Process(String),
    #[error("herdr-core response was invalid: {0}")]
    Protocol(String),
}

/// A session driver backed by an in-process headless `herdr_core::runtime::Core`.
pub struct EmbeddedHerdrDriver {
    core: Arc<Core>,
    state_dir: PathBuf,
    short_socket_dir: Option<PathBuf>,
    mode: HerdrBackendMode,
    maintenance_stop: watch::Sender<bool>,
    maintenance_started: AtomicBool,
    maintenance_tasks: Mutex<Vec<JoinHandle<()>>>,
    raw_buffers: Arc<Mutex<HashMap<u32, RawOutputBuffer>>>,
    shut_down: AtomicBool,
}

/// Runs the PTY holder entry point used by `woohaa3-cli hold --socket`.
pub fn run_holder(socket: PathBuf) -> Result<(), HerdrError> {
    herdr_core::client::remember_exe();
    herdr_core::holder::run(socket).map_err(HerdrError::Io)
}

impl EmbeddedHerdrDriver {
    /// Creates and starts an in-process headless `herdr-core` rooted below `state_dir`.
    pub fn new(state_dir: PathBuf) -> Result<Self, HerdrError> {
        std::fs::create_dir_all(&state_dir)?;
        let (paths, short_socket_dir) = isolated_paths_with_short_dir(&state_dir);
        paths.create_dirs()?;
        if let Some(parent) = paths.config.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Lock herdr-core's holder launcher to the current executable (`<current_exe> hold --socket`).
        herdr_core::client::remember_exe();

        let info = load_or_create_core_info(&paths.state)?;
        let core = Core::start(paths, info)?;
        let (maintenance_stop, _) = watch::channel(false);

        let driver = Self {
            core,
            state_dir,
            short_socket_dir,
            mode: HerdrBackendMode::EmbeddedLibrary,
            maintenance_stop,
            maintenance_started: AtomicBool::new(false),
            maintenance_tasks: Mutex::new(Vec::new()),
            raw_buffers: Arc::new(Mutex::new(HashMap::new())),
            shut_down: AtomicBool::new(false),
        };
        driver.ensure_maintenance_tasks();
        Ok(driver)
    }

    /// Returns the executable path that `herdr-core` uses when spawning holder processes
    /// (`<current_exe> hold --socket <path>`).
    pub fn holder_executable() -> Result<PathBuf, HerdrError> {
        std::env::current_exe().map_err(HerdrError::Io)
    }

    /// Returns the underlying in-process `herdr-core` runtime.
    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Returns the isolated paths used by this driver.
    pub fn paths(&self) -> &Paths {
        &self.core.paths
    }

    /// Returns the caller-provided root directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Starts a terminal-backed session with default environment inheritance.
    pub async fn start_session(&self, spec: SessionSpawnSpec) -> Result<SessionHandle, HerdrError> {
        self.start_session_with_env(spec, BTreeMap::new()).await
    }

    /// Starts a terminal-backed session with explicit custom environment variables injected
    /// into the spawned PTY process.
    pub async fn start_session_with_env(
        &self,
        spec: SessionSpawnSpec,
        env: BTreeMap<String, String>,
    ) -> Result<SessionHandle, HerdrError> {
        self.start_session_with_options(spec, env, None, None).await
    }

    /// Starts a terminal-backed session with explicit custom environment variables and an
    /// optional initial viewport size (`cols`, `rows`).
    ///
    /// Sensitive overrides in `env` are stripped from `herdr-core`'s persisted `restart_env`
    /// immediately after spawn so secrets never remain on disk in `terminals.json`.
    pub async fn start_session_with_options(
        &self,
        spec: SessionSpawnSpec,
        env: BTreeMap<String, String>,
        cols: Option<u16>,
        rows: Option<u16>,
    ) -> Result<SessionHandle, HerdrError> {
        let mut params = json!({
            "argv": spec.argv,
            "cwd": spec.cwd.to_string_lossy(),
            "no_parent": true,
            "outlive_parent": true,
            "env": env,
        });
        if !spec.session_name.is_empty() {
            params["name"] = Value::String(spec.session_name);
        }
        if cols.is_some() || rows.is_some() {
            let initial_cols = cols.unwrap_or(100).max(1);
            let initial_rows = rows.unwrap_or(32).max(1);
            params["size"] = json!({
                "cols": initial_cols,
                "rows": initial_rows,
            });
        }
        let result = self.call("terminal.run", params).await?;
        let id = result
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| HerdrError::Protocol("terminal.run did not return an address".into()))?
            .to_owned();

        if let Ok(term_id) = self.resolve_terminal_id(&id) {
            // Scrub `restart_env` so ephemeral secrets passed via `env` are not retained in
            // herdr-core's persisted `terminals.json`.
            let needs_flush = {
                let mut st = self.core.lock();
                if let Some(t) = st.reg.terminals.get_mut(&term_id)
                    && !t.restart_env.is_empty()
                {
                    t.restart_env.clear();
                    self.core.save(&st);
                    true
                } else {
                    false
                }
            };
            if needs_flush {
                let _ = self.core.flush_saved().await;
            }
            self.ensure_raw_capture(term_id);
        }

        Ok(SessionHandle { id })
    }

    /// Writes raw bytes (keystrokes, control sequences, or pasted text) directly to the PTY
    /// without appending a carriage return.
    pub fn write_raw(&self, id: &str, bytes: &[u8]) -> Result<(), HerdrError> {
        let term_id = self.resolve_terminal_id(id)?;
        let mut st = self.core.lock();
        let terminal = st
            .reg
            .terminals
            .get(&term_id)
            .ok_or_else(|| HerdrError::Rpc {
                kind: "not_found".into(),
                message: format!("no terminal {id:?}"),
            })?;
        if !terminal.is_live() {
            return Err(HerdrError::Rpc {
                kind: "finished".into(),
                message: format!("{} has finished", terminal.address),
            });
        }
        terminal.check_program().map_err(|error| HerdrError::Rpc {
            kind: error.kind,
            message: error.message,
        })?;
        if bytes.is_empty() {
            return Ok(());
        }
        let gated = st.gates.entry(term_id).or_default().viewer(bytes, true);
        let Some(link) = st.link(term_id) else {
            return Err(HerdrError::Rpc {
                kind: "unavailable".into(),
                message: format!("terminal {id} has no active holder link"),
            });
        };
        link.input(term_id, &gated);
        Ok(())
    }

    /// Resizes both the `ghostty-vt` terminal screen and the underlying PTY in the holder.
    pub fn resize(&self, id: &str, cols: u16, rows: u16) -> Result<(), HerdrError> {
        if cols == 0 || rows == 0 {
            return Err(HerdrError::Rpc {
                kind: "invalid_params".into(),
                message: "cols and rows must be at least 1".into(),
            });
        }
        let term_id = self.resolve_terminal_id(id)?;
        let mut st = self.core.lock();
        let terminal = st
            .reg
            .terminals
            .get(&term_id)
            .ok_or_else(|| HerdrError::Rpc {
                kind: "not_found".into(),
                message: format!("no terminal {id:?}"),
            })?;
        if !terminal.is_live() {
            return Err(HerdrError::Rpc {
                kind: "finished".into(),
                message: format!("{} has finished", terminal.address),
            });
        }
        if (terminal.cols, terminal.rows) == (cols, rows) {
            return Ok(());
        }
        if let Some(screen) = st.screens.get_mut(&term_id) {
            screen.resize(cols, rows);
        }
        if let Some(rec) = st.reg.terminals.get_mut(&term_id) {
            rec.cols = cols;
            rec.rows = rows;
        }
        if let Some(link) = st.link(term_id) {
            link.send(&proto::json_frame(
                proto::RESIZE,
                term_id,
                &proto::Size { cols, rows },
            ));
        }
        self.core.save_soon();
        self.core
            .emit(&mut st, "size", term_id, json!({"cols": cols, "rows": rows}));
        Ok(())
    }

    /// Produces a replayable ANSI first-paint byte sequence from `ghostty-vt` so an attaching
    /// viewer (e.g. xterm.js) restores the full screen, cursor, modes, title, and OSC 7501 state.
    pub fn first_paint(&self, id: &str) -> Result<Vec<u8>, HerdrError> {
        self.first_paint_with_history(id, DEFAULT_FIRST_PAINT_HISTORY)
    }

    /// Like [`Self::first_paint`], specifying how many main-screen scrollback lines to include.
    pub fn first_paint_with_history(
        &self,
        id: &str,
        history: usize,
    ) -> Result<Vec<u8>, HerdrError> {
        let term_id = self.resolve_terminal_id(id)?;
        let st = self.core.lock();
        self.build_first_paint(&st, term_id, history)
    }

    /// Returns detailed terminal state, viewport size, and latest OSC 7501 status.
    pub fn get_session_detail(&self, id: &str) -> Result<SessionDetail, HerdrError> {
        let term_id = self.resolve_terminal_id(id)?;
        let st = self.core.lock();
        session_detail_from_state(&st, term_id)
    }

    /// Lists detailed terminal views directly from the in-process `herdr-core` registry.
    pub fn list_session_details(&self, include_finished: bool) -> Vec<SessionDetail> {
        let st = self.core.lock();
        st.reg
            .terminals
            .values()
            .filter(|terminal| include_finished || terminal.is_live())
            .map(session_detail_from_terminal)
            .collect()
    }

    /// Synchronously polls buffered raw PTY output chunks with `seq > *cursor`.
    pub fn poll_raw_output(
        &self,
        id: &str,
        cursor: &mut u64,
    ) -> Result<Vec<(u64, Vec<u8>)>, HerdrError> {
        self.ensure_maintenance_tasks();
        let term_id = self.resolve_terminal_id(id)?;
        self.ensure_raw_capture(term_id);
        let chunks = {
            let buffers = self
                .raw_buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buffers
                .get(&term_id)
                .map(|buf| buf.chunks_after(*cursor))
                .unwrap_or_default()
        };
        if let Some((last_seq, _)) = chunks.last() {
            *cursor = *last_seq;
        }
        Ok(chunks)
    }

    /// Event-driven long-poll for incremental raw PTY output chunks, OSC 7501 status changes,
    /// or process exit.
    pub async fn wait_raw_output(
        &self,
        id: &str,
        cursor: u64,
        wait_ms: u64,
    ) -> Result<RawOutputPoll, HerdrError> {
        self.poll_stream(id, cursor, false, wait_ms).await
    }

    /// Combined stream-attach primitive supporting optional `first_paint` snapshot alignment and
    /// long-polling for incremental raw PTY chunks + state/status/exit updates.
    pub async fn poll_stream(
        &self,
        id: &str,
        cursor: u64,
        include_first_paint: bool,
        wait_ms: u64,
    ) -> Result<RawOutputPoll, HerdrError> {
        self.ensure_maintenance_tasks();
        let term_id = self.resolve_terminal_id(id)?;
        self.ensure_raw_capture(term_id);

        if include_first_paint {
            let (paint, detail) = {
                let st = self.core.lock();
                let paint = self.build_first_paint(&st, term_id, DEFAULT_FIRST_PAINT_HISTORY)?;
                let detail = session_detail_from_state(&st, term_id)?;
                (paint, detail)
            };
            self.flush_raw_capture(term_id).await;
            let next_cursor = {
                let buffers = self
                    .raw_buffers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                buffers
                    .get(&term_id)
                    .map(RawOutputBuffer::latest_seq)
                    .unwrap_or(0)
            };
            return Ok(RawOutputPoll {
                first_paint: Some(paint),
                chunks: Vec::new(),
                next_cursor,
                state: detail.state,
                status: detail.status,
                exit_code: detail.exit_code,
            });
        }

        let initial_detail = {
            let st = self.core.lock();
            session_detail_from_state(&st, term_id)?
        };
        self.flush_raw_capture(term_id).await;

        let notify = {
            let mut buffers = self
                .raw_buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let buf = buffers.entry(term_id).or_insert_with(RawOutputBuffer::new);
            let chunks = buf.chunks_after(cursor);
            if !chunks.is_empty() || wait_ms == 0 || initial_detail.state != "live" {
                let next_cursor = chunks
                    .last()
                    .map(|(seq, _)| *seq)
                    .unwrap_or(cursor);
                return Ok(RawOutputPoll {
                    first_paint: None,
                    chunks,
                    next_cursor,
                    state: initial_detail.state,
                    status: initial_detail.status,
                    exit_code: initial_detail.exit_code,
                });
            }
            Arc::clone(&buf.notify)
        };

        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        loop {
            let raw_notified = notify.notified();
            tokio::pin!(raw_notified);
            raw_notified.as_mut().enable();

            let core_changed = self.core.changed.notified();
            tokio::pin!(core_changed);
            core_changed.as_mut().enable();

            let chunks = {
                let buffers = self
                    .raw_buffers
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                buffers
                    .get(&term_id)
                    .map(|buf| buf.chunks_after(cursor))
                    .unwrap_or_default()
            };
            let current_detail = {
                let st = self.core.lock();
                session_detail_from_state(&st, term_id)?
            };
            let state_or_status_changed = current_detail.state != initial_detail.state
                || current_detail.status != initial_detail.status
                || current_detail.exit_code != initial_detail.exit_code;

            if !chunks.is_empty() || state_or_status_changed || Instant::now() >= deadline {
                if state_or_status_changed && chunks.is_empty() {
                    self.flush_raw_capture(term_id).await;
                    let final_chunks = {
                        let buffers = self
                            .raw_buffers
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        buffers
                            .get(&term_id)
                            .map(|buf| buf.chunks_after(cursor))
                            .unwrap_or_default()
                    };
                    let next_cursor = final_chunks
                        .last()
                        .map(|(seq, _)| *seq)
                        .unwrap_or(cursor);
                    return Ok(RawOutputPoll {
                        first_paint: None,
                        chunks: final_chunks,
                        next_cursor,
                        state: current_detail.state,
                        status: current_detail.status,
                        exit_code: current_detail.exit_code,
                    });
                }
                let next_cursor = chunks
                    .last()
                    .map(|(seq, _)| *seq)
                    .unwrap_or(cursor);
                return Ok(RawOutputPoll {
                    first_paint: None,
                    chunks,
                    next_cursor,
                    state: current_detail.state,
                    status: current_detail.status,
                    exit_code: current_detail.exit_code,
                });
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            tokio::select! {
                _ = &mut raw_notified => {}
                _ = &mut core_changed => {}
                _ = tokio::time::sleep(remaining) => {}
            }
        }
    }

    pub async fn send_input(&self, id: &str, text: &str) -> Result<(), HerdrError> {
        self.call(
            "terminal.send",
            json!({"terminal": id, "text": text, "force": true}),
        )
        .await?;
        Ok(())
    }

    pub async fn read_screen(&self, id: &str, lines: Option<u32>) -> Result<String, HerdrError> {
        let result = self
            .call(
                "terminal.read",
                json!({"terminal": id, "lines": lines.unwrap_or(0)}),
            )
            .await?;
        result
            .get("text")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| HerdrError::Protocol("terminal.read did not return text".into()))
    }

    pub async fn interrupt(&self, id: &str) -> Result<(), HerdrError> {
        self.call("terminal.interrupt", json!({"terminal": id}))
            .await?;
        Ok(())
    }

    pub async fn kill(&self, id: &str) -> Result<(), HerdrError> {
        self.call("terminal.kill", json!({"terminal": id})).await?;
        Ok(())
    }

    /// Gracefully cancels a session: sends an interrupt, then `SIGTERM` with a grace period,
    /// and finally escalates to `kill` if the process is still alive.
    pub async fn cancel_session(&self, id: &str) -> Result<(), HerdrError> {
        self.cancel_session_with_grace(id, DEFAULT_CANCEL_GRACE).await
    }

    /// Like [`Self::cancel_session`], with a caller-specified grace window before escalating
    /// to forceful termination.
    pub async fn cancel_session_with_grace(
        &self,
        id: &str,
        grace: Duration,
    ) -> Result<(), HerdrError> {
        self.ensure_maintenance_tasks();
        let term_id = self.resolve_terminal_id(id)?;
        if !self.is_terminal_live(term_id) {
            return Ok(());
        }

        let interrupt_timeout = (grace / 2).max(Duration::from_millis(50));
        let has_screen = self.core.lock().screens.contains_key(&term_id);
        if has_screen {
            match self
                .call(
                    "terminal.interrupt",
                    json!({
                        "terminal": id,
                        "timeout": interrupt_timeout.as_secs_f64(),
                    }),
                )
                .await
            {
                Ok(_) => {}
                Err(HerdrError::Rpc { kind, .. }) if kind == "finished" => return Ok(()),
                Err(_) => {}
            }
        }

        if !self.is_terminal_live(term_id) {
            return Ok(());
        }

        {
            let st = self.core.lock();
            self.core.signal(&st, term_id, platform::signal::TERM);
        }

        let term_grace = grace.saturating_sub(interrupt_timeout).max(Duration::from_millis(50));
        let exited = self
            .core
            .wait_for(term_grace, |st| {
                !st.reg
                    .terminals
                    .get(&term_id)
                    .is_some_and(|terminal| terminal.is_live())
            })
            .await;
        if exited || !self.is_terminal_live(term_id) {
            return Ok(());
        }

        match self.kill(id).await {
            Ok(()) => Ok(()),
            Err(HerdrError::Rpc { kind, .. }) if kind == "not_found" => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Subscribes to live raw PTY output byte chunks for session `id`.
    ///
    /// The returned receiver yields raw PTY output chunks as they arrive and closes (`None`)
    /// once the terminal finishes (after draining buffered chunks) or when the driver shuts down.
    pub fn subscribe_output(
        &self,
        id: &str,
    ) -> Result<mpsc::UnboundedReceiver<Vec<u8>>, HerdrError> {
        self.ensure_maintenance_tasks();
        let term_id = self.resolve_terminal_id(id)?;
        let (tx, rx) = mpsc::unbounded_channel();

        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let (raw_tx, mut raw_rx) = mpsc::unbounded_channel();
            {
                let mut st = self.core.lock();
                let is_live = st
                    .reg
                    .terminals
                    .get(&term_id)
                    .is_some_and(|terminal| terminal.is_live());
                if !is_live {
                    return Ok(rx);
                }
                st.output_watch
                    .entry(term_id)
                    .or_default()
                    .push(raw_tx.clone());
            }

            let core = Arc::clone(&self.core);
            let mut stop_rx = self.maintenance_stop.subscribe();
            handle.spawn(async move {
                let _guard = OutputWatchGuard {
                    core: Arc::clone(&core),
                    term_id,
                    sender: raw_tx,
                };
                loop {
                    let changed = core.changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();

                    let is_live = core
                        .lock()
                        .reg
                        .terminals
                        .get(&term_id)
                        .is_some_and(|terminal| terminal.is_live());
                    if !is_live {
                        while let Ok(bytes) = raw_rx.try_recv() {
                            if tx.send(bytes).is_err() {
                                break;
                            }
                        }
                        break;
                    }

                    tokio::select! {
                        biased;
                        maybe_bytes = raw_rx.recv() => {
                            match maybe_bytes {
                                Some(bytes) => {
                                    if tx.send(bytes).is_err() {
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                        _ = tx.closed() => break,
                        _ = stop_rx.changed() => {
                            while let Ok(bytes) = raw_rx.try_recv() {
                                if tx.send(bytes).is_err() {
                                    break;
                                }
                            }
                            break;
                        }
                        _ = changed => {}
                    }
                }
            });
            return Ok(rx);
        }

        // Synchronous fallback when called outside a Tokio runtime: register directly on
        // `output_watch` so bytes are still delivered without requiring a background task.
        let mut st = self.core.lock();
        if st
            .reg
            .terminals
            .get(&term_id)
            .is_some_and(|terminal| terminal.is_live())
        {
            st.output_watch.entry(term_id).or_default().push(tx);
        }
        Ok(rx)
    }

    /// Incrementally polls for updated plain-text screen output since `*cursor`.
    ///
    /// Returns `Ok(Some(text))` and updates `*cursor` when new output has arrived since the
    /// previous call, or `Ok(None)` when no new output has been produced.
    pub fn poll_output(&self, id: &str, cursor: &mut u64) -> Result<Option<String>, HerdrError> {
        let term_id = self.resolve_terminal_id(id)?;
        let st = self.core.lock();
        let seq = st.output_seq.get(&term_id).copied().unwrap_or(0);
        if seq <= *cursor {
            return Ok(None);
        }
        *cursor = seq;
        Ok(self.core.screen_text(&st, term_id))
    }

    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>, HerdrError> {
        let result = self.call("terminal.list", json!({"all": true})).await?;
        let terminals = result
            .get("terminals")
            .and_then(Value::as_array)
            .ok_or_else(|| HerdrError::Protocol("terminal.list did not return terminals".into()))?;
        terminals.iter().map(parse_summary).collect()
    }

    /// Gracefully stops all live sessions, disconnects holders, flushes state, and stops
    /// background maintenance tasks.
    pub async fn shutdown(&self) -> Result<(), HerdrError> {
        if self.shut_down.swap(true, Ordering::SeqCst) {
            return Ok(());
        }

        let shutdown_result = self.core.shutdown().await.map_err(|error| HerdrError::Rpc {
            kind: error.kind,
            message: error.message,
        });

        self.core.stop.notify_waiters();
        let _ = self.maintenance_stop.send(true);

        let tasks: Vec<JoinHandle<()>> = self
            .maintenance_tasks
            .lock()
            .map(|mut guard| guard.drain(..).collect())
            .unwrap_or_default();
        for mut task in tasks {
            tokio::select! {
                _ = &mut task => {}
                _ = tokio::time::sleep(Duration::from_millis(500)) => {
                    task.abort();
                    let _ = task.await;
                }
            }
        }

        platform::remove_endpoint(&self.core.paths.socket);
        if let Some(dir) = &self.short_socket_dir {
            let _ = std::fs::remove_dir(dir);
        }

        shutdown_result
    }

    /// Dispatches a JSON-RPC method directly against the in-process `Core`.
    async fn call(&self, method: &str, params: Value) -> Result<Value, HerdrError> {
        self.ensure_maintenance_tasks();
        let call = Call {
            core: &self.core,
            conn: None,
            plain: None,
        };
        herdr_core::api::dispatch(&call, method, params)
            .await
            .map_err(|error| HerdrError::Rpc {
                kind: error.kind,
                message: error.message,
            })
    }

    fn resolve_terminal_id(&self, id: &str) -> Result<u32, HerdrError> {
        let local = herdr_core::addr::local(id, &self.core.info.id, &self.core.info.name)
            .map_err(|error| HerdrError::Rpc {
                kind: error.kind,
                message: error.message,
            })?;
        self.core
            .lock()
            .reg
            .resolve(local)
            .map_err(|error| HerdrError::Rpc {
                kind: error.kind,
                message: error.message,
            })
    }

    fn is_terminal_live(&self, term_id: u32) -> bool {
        self.core
            .lock()
            .reg
            .terminals
            .get(&term_id)
            .is_some_and(|terminal| terminal.is_live())
    }

    fn build_first_paint(
        &self,
        st: &herdr_core::runtime::State,
        term_id: u32,
        history: usize,
    ) -> Result<Vec<u8>, HerdrError> {
        let terminal = st
            .reg
            .terminals
            .get(&term_id)
            .ok_or_else(|| HerdrError::Rpc {
                kind: "not_found".into(),
                message: format!("no terminal id {term_id}"),
            })?;
        if let Some(screen) = st.screens.get(&term_id) {
            let mut paint = vec![0x18];
            paint.extend(screen.paint(history));
            paint.extend(if terminal.win32_input {
                b"\x1b[?9001h".as_slice()
            } else {
                b"\x1b[?9001l".as_slice()
            });
            let root = terminal.status.iter().map(|s| ("", s));
            for (rid, status) in root.chain(terminal.records.iter().map(|(k, s)| (k.as_str(), s))) {
                paint.extend(status.encode(rid).as_bytes());
            }
            if let Some(continuation) = screen.continuation() {
                paint.extend(continuation);
            }
            return Ok(paint);
        }
        // Finished terminal fallback: replay saved plain text with CRLF line endings.
        let text = self.core.screen_text(st, term_id).unwrap_or_default();
        let mut paint = b"\x1b[!p\x1b[H\x1b[2J".to_vec();
        for (idx, line) in text.split('\n').enumerate() {
            if idx > 0 {
                paint.extend_from_slice(b"\r\n");
            }
            paint.extend_from_slice(line.as_bytes());
        }
        Ok(paint)
    }

    fn ensure_raw_capture(&self, term_id: u32) {
        if self.shut_down.load(Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };

        let needs_spawn = {
            let buffers = self
                .raw_buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buffers
                .get(&term_id)
                .and_then(|buf| buf.flush_tx.as_ref())
                .is_none_or(|tx| tx.is_closed())
        };
        if !needs_spawn {
            return;
        }

        let (raw_tx, mut raw_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        {
            let mut st = self.core.lock();
            let is_live = st
                .reg
                .terminals
                .get(&term_id)
                .is_some_and(|terminal| terminal.is_live());
            if !is_live {
                return;
            }
            st.output_watch
                .entry(term_id)
                .or_default()
                .push(raw_tx.clone());
        }

        let (flush_tx, mut flush_rx) = mpsc::unbounded_channel::<oneshot::Sender<()>>();
        {
            let mut buffers = self
                .raw_buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let entry = buffers.entry(term_id).or_insert_with(RawOutputBuffer::new);
            if entry
                .flush_tx
                .as_ref()
                .is_some_and(|existing| !existing.is_closed())
            {
                drop(buffers);
                let mut st = self.core.lock();
                if let Some(watchers) = st.output_watch.get_mut(&term_id) {
                    watchers.retain(|w| !w.same_channel(&raw_tx));
                    if watchers.is_empty() {
                        st.output_watch.remove(&term_id);
                    }
                }
                return;
            }
            entry.flush_tx = Some(flush_tx);
        }

        let core = Arc::clone(&self.core);
        let buffers = Arc::clone(&self.raw_buffers);
        let mut stop_rx = self.maintenance_stop.subscribe();
        let task = handle.spawn(async move {
            let _guard = OutputWatchGuard {
                core: Arc::clone(&core),
                term_id,
                sender: raw_tx,
            };
            let drain_pending = |raw_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>| {
                let mut drained = Vec::new();
                while let Ok(bytes) = raw_rx.try_recv() {
                    if !bytes.is_empty() {
                        drained.push(bytes);
                    }
                }
                if !drained.is_empty() {
                    let mut guard = buffers
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                    let buf = guard.entry(term_id).or_insert_with(RawOutputBuffer::new);
                    for chunk in drained {
                        buf.push(chunk);
                    }
                }
            };

            loop {
                let changed = core.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();

                let is_live = core
                    .lock()
                    .reg
                    .terminals
                    .get(&term_id)
                    .is_some_and(|terminal| terminal.is_live());
                if !is_live {
                    drain_pending(&mut raw_rx);
                    while let Ok(ack) = flush_rx.try_recv() {
                        let _ = ack.send(());
                    }
                    break;
                }

                tokio::select! {
                    biased;
                    maybe_bytes = raw_rx.recv() => {
                        match maybe_bytes {
                            Some(bytes) => {
                                if !bytes.is_empty() {
                                    let mut guard = buffers
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    let buf = guard.entry(term_id).or_insert_with(RawOutputBuffer::new);
                                    buf.push(bytes);
                                }
                                drain_pending(&mut raw_rx);
                            }
                            None => break,
                        }
                    }
                    maybe_ack = flush_rx.recv() => {
                        drain_pending(&mut raw_rx);
                        if let Some(ack) = maybe_ack {
                            let _ = ack.send(());
                        }
                    }
                    _ = stop_rx.changed() => {
                        drain_pending(&mut raw_rx);
                        while let Ok(ack) = flush_rx.try_recv() {
                            let _ = ack.send(());
                        }
                        break;
                    }
                    _ = changed => {}
                }
            }

            let mut guard = buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(buf) = guard.get_mut(&term_id) {
                buf.flush_tx = None;
                buf.notify.notify_waiters();
            }
        });

        if let Ok(mut guard) = self.maintenance_tasks.lock() {
            guard.push(task);
        }
    }

    async fn flush_raw_capture(&self, term_id: u32) {
        let flush_tx = {
            let buffers = self
                .raw_buffers
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            buffers
                .get(&term_id)
                .and_then(|buf| buf.flush_tx.clone())
        };
        if let Some(tx) = flush_tx {
            let (ack_tx, ack_rx) = oneshot::channel();
            if tx.send(ack_tx).is_ok() {
                let _ = tokio::time::timeout(Duration::from_millis(200), ack_rx).await;
            }
        }
    }

    fn ensure_maintenance_tasks(&self) {
        if self.shut_down.load(Ordering::SeqCst) {
            return;
        }
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        if self
            .maintenance_started
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }

        let mut spawned = Vec::with_capacity(4);

        if let Some(jobs) = self
            .core
            .jobs_rx
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let core = Arc::clone(&self.core);
            let mut stop_rx = self.maintenance_stop.subscribe();
            spawned.push(handle.spawn(async move {
                tokio::select! {
                    _ = stop_rx.changed() => {}
                    _ = core.run_jobs(jobs) => {}
                }
            }));
        }

        {
            let core = Arc::clone(&self.core);
            let mut stop_rx = self.maintenance_stop.subscribe();
            spawned.push(handle.spawn(async move {
                tokio::select! {
                    _ = stop_rx.changed() => {}
                    _ = core.save_when_due() => {}
                }
            }));
        }

        {
            let core = Arc::clone(&self.core);
            let mut stop_rx = self.maintenance_stop.subscribe();
            spawned.push(handle.spawn(async move {
                tokio::select! {
                    _ = stop_rx.changed() => {}
                    _ = core.watch_foreground() => {}
                }
            }));
        }

        {
            let core = Arc::clone(&self.core);
            let mut stop_rx = self.maintenance_stop.subscribe();
            spawned.push(handle.spawn(async move {
                tokio::select! {
                    _ = stop_rx.changed() => {}
                    _ = core.expire_image_answers() => {}
                }
            }));
        }

        if let Ok(mut guard) = self.maintenance_tasks.lock() {
            guard.extend(spawned);
        }
    }
}

struct OutputWatchGuard {
    core: Arc<Core>,
    term_id: u32,
    sender: mpsc::UnboundedSender<Vec<u8>>,
}

impl Drop for OutputWatchGuard {
    fn drop(&mut self) {
        let mut st = self.core.lock();
        if let Some(watchers) = st.output_watch.get_mut(&self.term_id) {
            watchers.retain(|watcher| !watcher.same_channel(&self.sender));
            if watchers.is_empty() {
                st.output_watch.remove(&self.term_id);
            }
        }
    }
}

impl Drop for EmbeddedHerdrDriver {
    fn drop(&mut self) {
        let _ = self.maintenance_stop.send(true);
        self.core.stop.notify_waiters();
        if let Ok(mut tasks) = self.maintenance_tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }

        if !self.shut_down.swap(true, Ordering::SeqCst) {
            let needs_shutdown = {
                let mut st = self.core.lock();
                let active = !st.holders.is_empty()
                    || st.reg.terminals.values().any(|terminal| terminal.is_live());
                if !active {
                    st.stopping = true;
                }
                active
            };
            if needs_shutdown {
                let core = Arc::clone(&self.core);
                let _ = std::thread::Builder::new()
                    .name("woohaa3-herdr-drop-shutdown".into())
                    .spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            rt.block_on(async move {
                                let _ = core.shutdown().await;
                            });
                        }
                    })
                    .and_then(|handle| {
                        handle
                            .join()
                            .map_err(|_| std::io::Error::other("shutdown thread panicked"))
                    });
            }
            platform::remove_endpoint(&self.core.paths.socket);
            if let Some(dir) = &self.short_socket_dir {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

impl AgentSessionDriver for EmbeddedHerdrDriver {
    fn backend_mode(&self) -> &HerdrBackendMode {
        &self.mode
    }

    fn describe(&self) -> String {
        format!(
            "embedded herdr-core session at {}",
            self.state_dir.display()
        )
    }
}

/// The common session-driver boundary used by the rest of woohaa3.
pub trait AgentSessionDriver {
    fn backend_mode(&self) -> &HerdrBackendMode;
    fn describe(&self) -> String;
}

#[cfg(test)]
fn isolated_paths(state_dir: &Path) -> Paths {
    isolated_paths_with_short_dir(state_dir).0
}

fn isolated_paths_with_short_dir(state_dir: &Path) -> (Paths, Option<PathBuf>) {
    let abs_state_dir = if state_dir.is_absolute() {
        state_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(state_dir))
            .unwrap_or_else(|_| state_dir.to_path_buf())
    };
    let state = abs_state_dir.join("herdr-core").join("embedded");
    let config = abs_state_dir
        .join("config-home")
        .join("herdr-core")
        .join("config.toml");

    let direct_socket = abs_state_dir.join("c.sock");
    let direct_holder = abs_state_dir.join("h.sock");
    if fits_socket_limit(&direct_socket, &direct_holder) {
        (
            Paths {
                socket: direct_socket,
                holder_socket: direct_holder,
                state,
                config,
            },
            None,
        )
    } else {
        let hash = fnv1a_64(abs_state_dir.as_os_str().as_encoded_bytes());
        let short_dir = short_socket_base_dir().join(format!("w3-{hash:016x}"));
        let socket = short_dir.join("c.sock");
        let holder_socket = short_dir.join("h.sock");
        (
            Paths {
                socket,
                holder_socket,
                state,
                config,
            },
            Some(short_dir),
        )
    }
}

fn fits_socket_limit(socket: &Path, holder_socket: &Path) -> bool {
    let longest_holder = holder_socket.as_os_str().len() + HOLDER_SOCKET_EXTRA_LEN;
    socket.as_os_str().len().max(longest_holder) <= platform::MAX_SOCKET_PATH
}

fn short_socket_base_dir() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/tmp")
    }
    #[cfg(not(unix))]
    {
        std::env::temp_dir()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf29ce484222325u64;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn load_or_create_core_info(state: &Path) -> std::io::Result<CoreInfo> {
    let path = state.join("core.json");
    let existing: Option<CoreInfo> = read_state(&path)?;
    if let Some(info) = existing {
        return Ok(info);
    }
    let raw_host = platform::hostname();
    let short_host = raw_host.split('.').next().unwrap_or_default();
    let name = herdr_core::addr::clean_name(short_host);
    let info = CoreInfo {
        id: platform::random_hex(),
        name,
    };
    let bytes = serde_json::to_vec_pretty(&info).map_err(std::io::Error::other)?;
    write_atomic(&path, &bytes)?;
    Ok(info)
}

fn session_detail_from_state(
    st: &herdr_core::runtime::State,
    term_id: u32,
) -> Result<SessionDetail, HerdrError> {
    let terminal = st
        .reg
        .terminals
        .get(&term_id)
        .ok_or_else(|| HerdrError::Rpc {
            kind: "not_found".into(),
            message: format!("no terminal id {term_id}"),
        })?;
    Ok(session_detail_from_terminal(terminal))
}

fn session_detail_from_terminal(terminal: &herdr_core::terminals::Terminal) -> SessionDetail {
    let status = terminal.status.as_ref().map(|s| HerdrOscStatus {
        state: s.state.clone(),
        kind: s.kind.clone(),
        progress: s.progress,
        app: s.app.clone(),
        title: s.title.clone(),
        msg: s.msg.clone(),
        updated_ms: terminal.status_ms,
    });
    SessionDetail {
        id: terminal.address.clone(),
        name: terminal.name.clone(),
        state: terminal.state.clone(),
        pid: terminal.pid,
        exit_code: terminal.exit_code,
        cols: terminal.cols,
        rows: terminal.rows,
        status,
        title: terminal.title.clone(),
        created_ms: terminal.created_ms,
        finished_ms: terminal.finished_ms,
    }
}

fn parse_summary(value: &Value) -> Result<SessionSummary, HerdrError> {
    Ok(SessionSummary {
        id: value
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| HerdrError::Protocol("terminal has no address".into()))?
            .to_owned(),
        name: value
            .get("name")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        state: value
            .get("state")
            .and_then(Value::as_str)
            .ok_or_else(|| HerdrError::Protocol("terminal has no state".into()))?
            .to_owned(),
        pid: value
            .get("pid")
            .and_then(Value::as_u64)
            .map(|pid| pid as u32),
        exit_code: value
            .get("exit_code")
            .and_then(Value::as_i64)
            .map(|code| code as i32),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use herdr_core::holder_proto::Exit;
    use herdr_core::terminals::NewTerminal;
    use tempfile::tempdir;

    #[test]
    fn paths_are_below_the_requested_state_directory() {
        let root = tempdir().unwrap();
        let paths = isolated_paths(root.path());
        assert!(paths.state.starts_with(root.path()));
        assert!(paths.socket.starts_with(root.path()));
        assert!(paths.holder_socket.starts_with(root.path()));
        assert!(paths.config.starts_with(root.path()));
        assert!(fits_socket_limit(&paths.socket, &paths.holder_socket));
        assert!(
            !paths
                .state
                .to_string_lossy()
                .contains(".local/state/herdr-core/default")
        );
    }

    #[test]
    fn long_state_dir_shortens_socket_paths_within_platform_limit() {
        let root = tempdir().unwrap();
        let deep = root
            .path()
            .join("a_very_long_directory_segment_for_socket_limit_check_01")
            .join("b_very_long_directory_segment_for_socket_limit_check_02")
            .join("c_very_long_directory_segment_for_socket_limit_check_03");
        let (paths_a, short_a) = isolated_paths_with_short_dir(&deep);
        let (paths_b, short_b) = isolated_paths_with_short_dir(&deep);

        assert!(paths_a.state.starts_with(&deep));
        assert!(paths_a.config.starts_with(&deep));
        assert!(short_a.is_some());
        assert_eq!(short_a, short_b, "short socket directory must be deterministic");
        assert_eq!(paths_a.socket, paths_b.socket);
        assert_eq!(paths_a.holder_socket, paths_b.holder_socket);
        assert!(fits_socket_limit(&paths_a.socket, &paths_a.holder_socket));
    }

    #[test]
    fn summary_parses_public_terminal_fields() {
        let summary = parse_summary(
            &json!({"address":"t1","name":"agent","state":"live","pid":42,"exit_code":null}),
        )
        .unwrap();
        assert_eq!(summary.id, "t1");
        assert_eq!(summary.name.as_deref(), Some("agent"));
        assert_eq!(summary.pid, Some(42));
    }

    #[test]
    fn holder_executable_resolves_to_current_exe() {
        let holder = EmbeddedHerdrDriver::holder_executable().unwrap();
        let current = std::env::current_exe().unwrap();
        assert_eq!(holder, current);
    }

    #[test]
    fn driver_can_be_constructed_synchronously_outside_tokio_runtime() {
        let root = tempdir().unwrap();
        let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();
        assert_eq!(driver.state_dir(), root.path());
        assert_eq!(driver.backend_mode(), &HerdrBackendMode::EmbeddedLibrary);
        assert!(driver.paths().state.join("core.json").is_file());
    }

    #[tokio::test]
    async fn driver_starts_lists_and_shuts_down_in_process_without_external_binary() {
        let root = tempdir().unwrap();
        let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();
        assert_eq!(driver.backend_mode(), &HerdrBackendMode::EmbeddedLibrary);

        let sessions = driver.list_sessions().await.unwrap();
        assert!(sessions.is_empty());

        let status = driver.call("server.status", json!({})).await.unwrap();
        assert_eq!(status["pid"].as_u64(), Some(u64::from(std::process::id())));
        assert_eq!(status["live"].as_u64(), Some(0));

        driver.shutdown().await.unwrap();
        // Calling shutdown a second time must be idempotent.
        driver.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn in_process_subscribe_output_receives_chunks_and_closes_on_finish() {
        let root = tempdir().unwrap();
        let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

        let (term_id, addr) = {
            let mut st = driver.core().lock();
            let id = st
                .reg
                .create(
                    NewTerminal {
                        name: Some("stream-test".into()),
                        argv: vec!["sh".into()],
                        cwd: root.path().display().to_string(),
                        cols: 80,
                        rows: 24,
                        ..Default::default()
                    },
                    1,
                )
                .unwrap();
            let addr = st.reg.terminals[&id].address.clone();
            (id, addr)
        };

        let mut rx = driver.subscribe_output(&addr).unwrap();

        // Simulate PTY output chunks arriving from Core::output.
        {
            let mut st = driver.core().lock();
            let watchers = st.output_watch.get(&term_id).expect("watcher registered");
            for watcher in watchers {
                watcher.send(b"hello ".to_vec()).unwrap();
                watcher.send(b"world\n".to_vec()).unwrap();
            }
            *st.output_seq.entry(term_id).or_default() += 1;
        }

        assert_eq!(rx.recv().await.unwrap(), b"hello ".to_vec());
        assert_eq!(rx.recv().await.unwrap(), b"world\n".to_vec());

        // Cursor advances on poll_output and returns None when unchanged.
        let mut cursor = 0;
        let _ = driver.poll_output(&addr, &mut cursor).unwrap();
        assert_eq!(cursor, 1);
        assert_eq!(driver.poll_output(&addr, &mut cursor).unwrap(), None);

        // Finishing the terminal closes the subscription stream cleanly and unregisters the watcher.
        {
            let mut st = driver.core().lock();
            driver.core().finish(
                &mut st,
                term_id,
                Exit {
                    code: Some(0),
                    signal: None,
                },
            );
        }

        assert_eq!(rx.recv().await, None);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!driver.core().lock().output_watch.contains_key(&term_id));

        driver.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn in_process_cancel_session_finishes_live_terminal_and_checks_missing() {
        let root = tempdir().unwrap();
        let driver = EmbeddedHerdrDriver::new(root.path().to_path_buf()).unwrap();

        let err = driver.cancel_session("does-not-exist").await.unwrap_err();
        assert!(matches!(err, HerdrError::Rpc { kind, .. } if kind == "not_found"));

        let addr = {
            let mut st = driver.core().lock();
            let id = st
                .reg
                .create(
                    NewTerminal {
                        name: Some("cancel-test".into()),
                        argv: vec!["sleep".into(), "60".into()],
                        cwd: root.path().display().to_string(),
                        cols: 80,
                        rows: 24,
                        ..Default::default()
                    },
                    1,
                )
                .unwrap();
            st.reg.terminals[&id].address.clone()
        };

        driver
            .cancel_session_with_grace(&addr, Duration::from_millis(120))
            .await
            .unwrap();

        let sessions = driver.list_sessions().await.unwrap();
        let summary = sessions.iter().find(|session| session.id == addr).unwrap();
        assert_eq!(summary.state, "finished");

        // Cancelling an already finished session is idempotent.
        driver
            .cancel_session_with_grace(&addr, Duration::from_millis(50))
            .await
            .unwrap();

        driver.shutdown().await.unwrap();
    }
}
