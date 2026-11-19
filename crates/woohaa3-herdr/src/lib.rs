//! The herdr-core session adapter used by woohaa3 agents.

use herdr_core::{client, paths::Paths};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use thiserror::Error;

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

/// A session driver backed by an isolated herdr-core state directory.
pub struct EmbeddedHerdrDriver {
    paths: Paths,
    state_dir: PathBuf,
    mode: HerdrBackendMode,
    child: Arc<Mutex<Option<Child>>>,
}

/// Runs the PTY holder entry point used by `woohaa3-cli hold --socket`.
pub fn run_holder(socket: PathBuf) -> Result<(), HerdrError> {
    herdr_core::holder::run(socket).map_err(HerdrError::Io)
}

impl EmbeddedHerdrDriver {
    /// Creates and starts an isolated herdr-core session rooted below `state_dir`.
    pub fn new(state_dir: PathBuf) -> Result<Self, HerdrError> {
        std::fs::create_dir_all(&state_dir)?;
        let paths = isolated_paths(&state_dir);
        paths.create_dirs()?;
        if let Some(parent) = paths.config.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let binary = find_core_binary().ok_or(HerdrError::MissingBinary)?;
        let mut command = Command::new(&binary);
        command
            .arg("serve")
            .env("HC_SESSION", "embedded")
            .env("HC_SOCKET", &paths.socket)
            .env("XDG_STATE_HOME", &state_dir)
            .env("XDG_CONFIG_HOME", state_dir.join("config-home"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command
            .spawn()
            .map_err(|error| HerdrError::Process(error.to_string()))?;
        if let Err(error) = wait_for_socket(&paths.socket) {
            let mut child = child;
            let _ = child.kill();
            let _ = child.wait();
            return Err(error);
        }

        Ok(Self {
            paths,
            state_dir,
            mode: HerdrBackendMode::EmbeddedLibrary,
            child: Arc::new(Mutex::new(Some(child))),
        })
    }

    /// Returns the isolated paths used by this driver.
    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    /// Returns the caller-provided root directory.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub async fn start_session(&self, spec: SessionSpawnSpec) -> Result<SessionHandle, HerdrError> {
        let params = json!({
            "argv": spec.argv,
            "cwd": spec.cwd.to_string_lossy(),
            "name": spec.session_name,
            "no_parent": true,
            "outlive_parent": true,
            "env": BTreeMap::<String, String>::new(),
        });
        let result = self.call("terminal.run", params).await?;
        let id = result
            .get("address")
            .and_then(Value::as_str)
            .ok_or_else(|| HerdrError::Protocol("terminal.run did not return an address".into()))?;
        Ok(SessionHandle { id: id.to_owned() })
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

    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>, HerdrError> {
        let result = self.call("terminal.list", json!({"all": true})).await?;
        let terminals = result
            .get("terminals")
            .and_then(Value::as_array)
            .ok_or_else(|| HerdrError::Protocol("terminal.list did not return terminals".into()))?;
        terminals.iter().map(parse_summary).collect()
    }

    pub async fn shutdown(&self) -> Result<(), HerdrError> {
        let should_stop = self
            .child
            .lock()
            .map_err(|_| HerdrError::Process("child lock poisoned".into()))?
            .is_some();
        if should_stop {
            let _ = self.call("server.stop", json!({})).await;
        }
        let child = self
            .child
            .lock()
            .map_err(|_| HerdrError::Process("child lock poisoned".into()))?
            .take();
        if let Some(mut child) = child {
            tokio::task::spawn_blocking(move || child.wait())
                .await
                .map_err(|error| HerdrError::Process(error.to_string()))??;
        }
        Ok(())
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, HerdrError> {
        let paths = Paths {
            socket: self.paths.socket.clone(),
            holder_socket: self.paths.holder_socket.clone(),
            state: self.paths.state.clone(),
            config: self.paths.config.clone(),
        };
        let method = method.to_owned();
        tokio::task::spawn_blocking(move || rpc_call(paths, &method, params))
            .await
            .map_err(|error| HerdrError::Process(error.to_string()))?
    }
}

impl Drop for EmbeddedHerdrDriver {
    fn drop(&mut self) {
        let child = self.child.lock().ok().and_then(|mut child| child.take());
        if let Some(mut child) = child {
            let _ = child.kill();
            let _ = child.wait();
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

fn isolated_paths(state_dir: &Path) -> Paths {
    let state = state_dir.join("herdr-core").join("embedded");
    let socket = state_dir.join("core.sock");
    let holder_socket = state_dir.join("core.holder.sock");
    let config = state_dir
        .join("config-home")
        .join("herdr-core")
        .join("config.toml");
    Paths {
        socket,
        holder_socket,
        state,
        config,
    }
}

fn find_core_binary() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("HERDR_CORE_BIN").filter(|p| !p.is_empty()) {
        return Some(PathBuf::from(path));
    }
    for variable in ["CARGO_BIN_EXE_herdr-core", "CARGO_BIN_EXE_herdr_core"] {
        if let Some(path) = std::env::var_os(variable).filter(|p| !p.is_empty()) {
            return Some(PathBuf::from(path));
        }
    }
    let current = std::env::current_exe().ok()?;
    let sibling = current.parent()?.join("herdr-core");
    sibling.is_file().then_some(sibling).or_else(|| {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join("herdr-core"))
                .find(|path| path.is_file())
        })
    })
}

fn wait_for_socket(socket: &Path) -> Result<(), HerdrError> {
    let paths = isolated_paths(socket.parent().expect("socket has a parent"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if client::connect_existing(&paths).is_some() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(HerdrError::Process(format!(
        "core did not listen at {}",
        socket.display()
    )))
}

fn rpc_call(paths: Paths, method: &str, params: Value) -> Result<Value, HerdrError> {
    let mut stream = client::require_existing(&paths).map_err(|error| HerdrError::Rpc {
        kind: error.kind,
        message: error.message,
    })?;
    let request = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    stream.write_all(serde_json::to_string(&request)?.as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    let response: Value = serde_json::from_str(&response)?;
    if let Some(error) = response.get("error") {
        let error = herdr_core::rpc::RpcError::from_json(error);
        return Err(HerdrError::Rpc {
            kind: error.kind,
            message: error.message,
        });
    }
    response
        .get("result")
        .cloned()
        .ok_or_else(|| HerdrError::Protocol("response did not contain result".into()))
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
    use tempfile::tempdir;

    #[test]
    fn paths_are_below_the_requested_state_directory() {
        let root = tempdir().unwrap();
        let paths = isolated_paths(root.path());
        assert!(paths.state.starts_with(root.path()));
        assert!(paths.socket.starts_with(root.path()));
        assert!(paths.config.starts_with(root.path()));
        assert!(
            !paths
                .state
                .to_string_lossy()
                .contains(".local/state/herdr-core/default")
        );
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

    #[tokio::test]
    async fn driver_lifecycle_runs_when_herdr_binary_is_available() {
        if find_core_binary().is_none() {
            return;
        }
        let root = tempdir().unwrap();
        let driver = match EmbeddedHerdrDriver::new(root.path().to_path_buf()) {
            Ok(driver) => driver,
            Err(HerdrError::MissingBinary) => return,
            Err(error) => panic!("could not start test core: {error}"),
        };
        let handle = driver
            .start_session(SessionSpawnSpec {
                argv: vec!["sh".into(), "-c".into(), "printf lifecycle".into()],
                cwd: root.path().to_path_buf(),
                session_name: "lifecycle".into(),
            })
            .await
            .unwrap();
        let screen = driver.read_screen(&handle.id, None).await.unwrap();
        assert!(screen.contains("lifecycle"));
        assert!(
            driver
                .list_sessions()
                .await
                .unwrap()
                .iter()
                .any(|session| session.id == handle.id)
        );
        driver.shutdown().await.unwrap();
    }
}
