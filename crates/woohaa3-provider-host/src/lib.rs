//! Out-of-process `woohaa3-provider-v1` plugin host.
//!
//! Plugins speak JSON-RPC 2.0 over newline-delimited stdin/stdout. A plugin is
//! started lazily and kept alive until it is reloaded or shut down.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use uuid::Uuid;
use woohaa3_proc::{configure_isolated_group, terminate_process_group};
pub use woohaa3_protocol::provider::{METHOD_MANIFEST, METHOD_STATUS, METHOD_SUBMIT};
pub use woohaa3_protocol::{
    JSONRPC_VERSION, JsonRpcRequest, JsonRpcResponse, PROVIDER_PROTOCOL_V1, ProviderArtifactRef,
    ProviderManifest, ProviderModelDesc, ProviderStatusResult, ProviderSubmitRequest,
    ProviderSubmitResult,
};

/// Method names not yet represented by a typed protocol result.
pub const METHOD_CATALOG: &str = "provider.catalog";
pub const METHOD_CANCEL: &str = "provider.cancel";

/// Runtime used to launch an extension provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginRuntime {
    Node,
    Native,
    Python,
}

impl PluginRuntime {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "node" => Some(Self::Node),
            "native" => Some(Self::Native),
            "python" => Some(Self::Python),
            _ => None,
        }
    }
}

/// A discovered provider plugin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderPluginDescriptor {
    pub extension_id: String,
    pub version: String,
    pub runtime: PluginRuntime,
    /// Canonical path to the executable entry point.
    pub entry: PathBuf,
    pub config_prefix: String,
    /// SHA-256 of the resolved entry file, in lower-case hexadecimal form.
    pub revision: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ProviderHostError {
    #[error("failed to read provider extension: {path}: {source}")]
    ReadExtension {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid provider extension JSON at {path}: {source}")]
    InvalidExtension {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("provider extension at {path} has no id")]
    MissingExtensionId { path: PathBuf },
    #[error("provider extension at {path} has an invalid providerPlugin")]
    InvalidProviderPlugin { path: PathBuf },
    #[error("provider entry escapes extension directory: {path}")]
    PathTraversal { path: PathBuf },
    #[error("provider entry does not exist: {path}")]
    MissingEntry { path: PathBuf },
    #[error("provider entry is not a regular file: {path}")]
    EntryNotFile { path: PathBuf },
    #[error("provider entry cannot be hashed: {path}: {source}")]
    HashEntry {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("provider `{0}` was not found")]
    UnknownProvider(String),
    #[error("provider process exited before replying")]
    ProcessExited,
    #[error("provider returned an unexpected response id")]
    ResponseIdMismatch,
    #[error("provider returned invalid JSON-RPC response: {0}")]
    InvalidResponse(String),
    #[error("provider RPC error {code}: {message}")]
    Rpc {
        code: i32,
        message: String,
        data: Option<Value>,
    },
    #[error("provider RPC `{method}` timed out after {timeout_ms}ms")]
    Timeout { method: String, timeout_ms: u64 },
    #[error("provider process I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("provider protocol error: {0}")]
    Protocol(#[from] woohaa3_protocol::ProtocolError),
    #[error("provider JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("provider process group error: {0}")]
    Process(#[from] woohaa3_proc::ProcError),
}

#[derive(Debug, Deserialize)]
struct ExtensionManifest {
    #[serde(rename = "extensionId", default)]
    extension_id: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(rename = "providerPlugin", default)]
    provider_plugin: Option<ProviderPluginSpec>,
}

#[derive(Debug, Deserialize)]
struct ProviderPluginSpec {
    protocol: String,
    runtime: String,
    entry: String,
    #[serde(rename = "configPrefix", default)]
    config_prefix: String,
}

/// Scan direct child extension directories below all supplied roots.
pub fn scan_provider_plugins(
    roots: &[PathBuf],
) -> Result<Vec<ProviderPluginDescriptor>, ProviderHostError> {
    let mut descriptors = Vec::new();
    for root in roots {
        let entries = match fs::read_dir(root) {
            Ok(entries) => entries,
            Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(ProviderHostError::ReadExtension {
                    path: root.clone(),
                    source,
                });
            }
        };
        for child in entries {
            let child = child.map_err(|source| ProviderHostError::ReadExtension {
                path: root.clone(),
                source,
            })?;
            let file_name = child.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if name.starts_with('.')
                || !child
                    .file_type()
                    .map_err(|source| ProviderHostError::ReadExtension {
                        path: child.path(),
                        source,
                    })?
                    .is_dir()
            {
                continue;
            }
            let extension_dir = child.path();
            let extension_json = extension_dir.join("extension.json");
            if !extension_json.is_file() {
                continue;
            }
            let raw = fs::read_to_string(&extension_json).map_err(|source| {
                ProviderHostError::ReadExtension {
                    path: extension_json.clone(),
                    source,
                }
            })?;
            let extension: ExtensionManifest = serde_json::from_str(&raw).map_err(|source| {
                ProviderHostError::InvalidExtension {
                    path: extension_json.clone(),
                    source,
                }
            })?;
            let Some(plugin) = extension.provider_plugin else {
                continue;
            };
            if plugin.protocol != PROVIDER_PROTOCOL_V1 {
                continue;
            }
            let Some(runtime) = PluginRuntime::parse(&plugin.runtime) else {
                return Err(ProviderHostError::InvalidProviderPlugin {
                    path: extension_json,
                });
            };
            let extension_dir = fs::canonicalize(&extension_dir).map_err(|source| {
                ProviderHostError::ReadExtension {
                    path: extension_dir.clone(),
                    source,
                }
            })?;
            let relative_entry = Path::new(&plugin.entry);
            if relative_entry.is_absolute() || path_escapes_extension(relative_entry) {
                return Err(ProviderHostError::PathTraversal {
                    path: extension_dir.join(relative_entry),
                });
            }
            let candidate = extension_dir.join(relative_entry);
            let entry = fs::canonicalize(&candidate).map_err(|source| {
                if source.kind() == io::ErrorKind::NotFound {
                    ProviderHostError::MissingEntry {
                        path: candidate.clone(),
                    }
                } else {
                    ProviderHostError::ReadExtension {
                        path: candidate.clone(),
                        source,
                    }
                }
            })?;
            if !entry.starts_with(&extension_dir) {
                return Err(ProviderHostError::PathTraversal { path: candidate });
            }
            if !entry.is_file() {
                return Err(ProviderHostError::EntryNotFile { path: entry });
            }
            let bytes = fs::read(&entry).map_err(|source| ProviderHostError::HashEntry {
                path: entry.clone(),
                source,
            })?;
            let revision = format!("{:x}", Sha256::digest(bytes));
            let extension_id = extension
                .extension_id
                .or(extension.id)
                .or(extension.name)
                .unwrap_or_else(|| name.to_owned());
            if extension_id.trim().is_empty() {
                return Err(ProviderHostError::MissingExtensionId {
                    path: extension_json,
                });
            }
            descriptors.push(ProviderPluginDescriptor {
                extension_id,
                version: extension.version.unwrap_or_else(|| "0.0.0".to_owned()),
                runtime,
                entry,
                config_prefix: plugin.config_prefix,
                revision,
            });
        }
    }
    descriptors.sort_by(|a, b| a.extension_id.cmp(&b.extension_id));
    Ok(descriptors)
}

fn path_escapes_extension(path: &Path) -> bool {
    let mut depth = 0usize;
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir if depth > 0 => depth -= 1,
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return true,
        }
    }
    false
}

/// Launch configuration for interpreter-backed plugins.
#[derive(Debug, Clone)]
pub struct ProviderHostConfig {
    pub node_bin: PathBuf,
    pub python_bin: PathBuf,
}

impl Default for ProviderHostConfig {
    fn default() -> Self {
        Self {
            node_bin: PathBuf::from("node"),
            python_bin: PathBuf::from("python3"),
        }
    }
}

struct PluginProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    pgid: i32,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
}

fn timeout_for_method(method: &str) -> Duration {
    match method {
        METHOD_MANIFEST => Duration::from_secs(15),
        METHOD_CATALOG => Duration::from_secs(30),
        METHOD_SUBMIT => Duration::from_secs(60),
        METHOD_STATUS => Duration::from_secs(30),
        METHOD_CANCEL => Duration::from_secs(15),
        _ => Duration::from_secs(30),
    }
}

impl PluginProcess {
    async fn call(&mut self, request: JsonRpcRequest) -> Result<Value, ProviderHostError> {
        if self.child.try_wait()?.is_some() {
            return Err(ProviderHostError::ProcessExited);
        }
        let method = request.method.clone();
        let timeout = timeout_for_method(&method);
        let expected_id = request.id.clone();
        let line = request.to_jsonl()?;

        let fut = async {
            self.stdin.write_all(line.as_bytes()).await?;
            self.stdin.write_all(b"\n").await?;
            self.stdin.flush().await?;
            let mut response_line = String::new();
            if self.stdout.read_line(&mut response_line).await? == 0 {
                return Err(ProviderHostError::ProcessExited);
            }
            let response = JsonRpcResponse::from_jsonl(&response_line)
                .map_err(|error| ProviderHostError::InvalidResponse(error.to_string()))?;
            if response.id != expected_id {
                return Err(ProviderHostError::ResponseIdMismatch);
            }
            match response.into_result()? {
                Ok(value) => Ok(value),
                Err(error) => Err(ProviderHostError::Rpc {
                    code: error.code.get(),
                    message: error.message,
                    data: error.data,
                }),
            }
        };

        tokio::time::timeout(timeout, fut).await.map_err(|_| {
            ProviderHostError::Timeout {
                method,
                timeout_ms: timeout.as_millis() as u64,
            }
        })?
    }

    fn recent_stderr(&self) -> Vec<String> {
        self.stderr_tail
            .lock()
            .map(|buf| buf.iter().cloned().collect())
            .unwrap_or_default()
    }
}

struct PluginSlot {
    descriptor: ProviderPluginDescriptor,
    process: Arc<Mutex<Option<PluginProcess>>>,
}

struct HostState {
    slots: HashMap<String, PluginSlot>,
}

/// A lazy process pool for provider plugins with per-plugin locking, timeouts, and stderr drain.
pub struct ProviderHost {
    config: ProviderHostConfig,
    state: Mutex<HostState>,
}

impl ProviderHost {
    pub fn new(descriptors: Vec<ProviderPluginDescriptor>) -> Self {
        Self::with_config(descriptors, ProviderHostConfig::default())
    }

    pub fn with_config(
        descriptors: Vec<ProviderPluginDescriptor>,
        config: ProviderHostConfig,
    ) -> Self {
        let slots = descriptors
            .into_iter()
            .map(|descriptor| {
                (
                    descriptor.extension_id.clone(),
                    PluginSlot {
                        descriptor,
                        process: Arc::new(Mutex::new(None)),
                    },
                )
            })
            .collect();
        Self {
            config,
            state: Mutex::new(HostState { slots }),
        }
    }

    pub fn with_binaries(
        descriptors: Vec<ProviderPluginDescriptor>,
        node_bin: impl Into<PathBuf>,
        python_bin: impl Into<PathBuf>,
    ) -> Self {
        Self::with_config(
            descriptors,
            ProviderHostConfig {
                node_bin: node_bin.into(),
                python_bin: python_bin.into(),
            },
        )
    }

    pub fn set_node_bin(&mut self, node_bin: impl Into<PathBuf>) {
        self.config.node_bin = node_bin.into();
    }

    pub fn set_python_bin(&mut self, python_bin: impl Into<PathBuf>) {
        self.config.python_bin = python_bin.into();
    }

    async fn spawn_plugin(
        &self,
        descriptor: &ProviderPluginDescriptor,
    ) -> Result<PluginProcess, ProviderHostError> {
        let mut command = match descriptor.runtime {
            PluginRuntime::Node => {
                let mut command = Command::new(&self.config.node_bin);
                command.arg(&descriptor.entry);
                command
            }
            PluginRuntime::Python => {
                let mut command = Command::new(&self.config.python_bin);
                command.arg(&descriptor.entry);
                command
            }
            PluginRuntime::Native => Command::new(&descriptor.entry),
        };
        if let Some(parent) = descriptor.entry.parent() {
            command.current_dir(parent);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        configure_isolated_group(command.as_std_mut());
        let mut child = command.spawn()?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing plugin stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing plugin stdout"))?;
        let stderr_tail = Arc::new(StdMutex::new(VecDeque::with_capacity(16)));
        if let Some(stderr) = child.stderr.take() {
            let tail = stderr_tail.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let clipped = if line.len() > 512 {
                        format!("{}...", &line[..512])
                    } else {
                        line
                    };
                    if let Ok(mut guard) = tail.lock() {
                        if guard.len() >= 16 {
                            guard.pop_front();
                        }
                        guard.push_back(clipped);
                    }
                }
            });
        }
        let pgid = child.id().unwrap_or_default() as i32;
        Ok(PluginProcess {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            pgid,
            stderr_tail,
        })
    }

    async fn rpc(
        &self,
        id: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, ProviderHostError> {
        let mut request = JsonRpcRequest::new(Uuid::new_v4().to_string(), method);
        request.params = params;
        // Short global lock only to clone descriptor & per-plugin mutex handle.
        let (descriptor, process_lock) = {
            let state = self.state.lock().await;
            let expected_prefix = format!("providers.{id}");
            let expected_ext = format!("{id}-provider");
            let slot = state
                .slots
                .get(id)
                .or_else(|| state.slots.get(&expected_ext))
                .or_else(|| {
                    state
                        .slots
                        .values()
                        .find(|s| s.descriptor.config_prefix == expected_prefix)
                })
                .ok_or_else(|| ProviderHostError::UnknownProvider(id.to_owned()))?;
            (slot.descriptor.clone(), slot.process.clone())
        };
        let mut proc_guard = process_lock.lock().await;
        if let Some(mut process) = proc_guard.take() {
            let result = process.call(request).await;
            if result.is_err() && !matches!(result, Err(ProviderHostError::Rpc { .. })) {
                let _ = process.recent_stderr();
                stop_process(process).await;
            } else {
                *proc_guard = Some(process);
            }
            return result;
        }
        let mut process = self.spawn_plugin(&descriptor).await?;
        let result = process.call(request).await;
        if result.is_err() && !matches!(result, Err(ProviderHostError::Rpc { .. })) {
            let _ = process.recent_stderr();
            stop_process(process).await;
        } else {
            *proc_guard = Some(process);
        }
        result
    }

    pub async fn manifest(&self, id: &str) -> Result<ProviderManifest, ProviderHostError> {
        let value = self.rpc(id, METHOD_MANIFEST, None).await?;
        let manifest: ProviderManifest = serde_json::from_value(value)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub async fn catalog(&self, id: &str, config: Value) -> Result<Value, ProviderHostError> {
        self.rpc(id, METHOD_CATALOG, Some(json!({ "config": config })))
            .await
    }

    pub async fn submit(
        &self,
        id: &str,
        config: Value,
        request: ProviderSubmitRequest,
    ) -> Result<ProviderSubmitResult, ProviderHostError> {
        let value = self
            .rpc(
                id,
                METHOD_SUBMIT,
                Some(json!({ "config": config, "request": request })),
            )
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn status(
        &self,
        id: &str,
        config: Value,
        operation: &str,
        staging_dir: &Path,
    ) -> Result<ProviderStatusResult, ProviderHostError> {
        let value = self
            .rpc(
                id,
                METHOD_STATUS,
                Some(json!({
                    "config": config,
                    "operation": operation,
                    "staging_dir": staging_dir,
                })),
            )
            .await?;
        Ok(serde_json::from_value(value)?)
    }

    pub async fn cancel(
        &self,
        id: &str,
        config: Value,
        operation: &str,
    ) -> Result<Value, ProviderHostError> {
        self.rpc(
            id,
            METHOD_CANCEL,
            Some(json!({ "config": config, "operation": operation })),
        )
        .await
    }

    /// Re-scan roots and replace all processes whose entry or revision changed.
    pub async fn reload(
        &self,
        roots: &[PathBuf],
    ) -> Result<Vec<ProviderPluginDescriptor>, ProviderHostError> {
        let descriptors = scan_provider_plugins(roots)?;
        let replacement = descriptors
            .iter()
            .map(|descriptor| (descriptor.extension_id.clone(), descriptor.clone()))
            .collect::<HashMap<_, _>>();
        let mut to_stop_locks = Vec::new();
        {
            let mut state = self.state.lock().await;
            let mut next_slots = HashMap::new();
            for (id, old_slot) in state.slots.drain() {
                match replacement.get(&id) {
                    Some(new_desc)
                        if old_slot.descriptor.entry == new_desc.entry
                            && old_slot.descriptor.revision == new_desc.revision =>
                    {
                        next_slots.insert(
                            id,
                            PluginSlot {
                                descriptor: new_desc.clone(),
                                process: old_slot.process,
                            },
                        );
                    }
                    _ => {
                        to_stop_locks.push(old_slot.process);
                    }
                }
            }
            for (id, desc) in replacement {
                next_slots.entry(id).or_insert_with(|| PluginSlot {
                    descriptor: desc,
                    process: Arc::new(Mutex::new(None)),
                });
            }
            state.slots = next_slots;
        }
        for lock in to_stop_locks {
            let mut guard = lock.lock().await;
            if let Some(process) = guard.take() {
                stop_process(process).await;
            }
        }
        Ok(descriptors)
    }

    pub async fn shutdown_all(&self) {
        let locks: Vec<Arc<Mutex<Option<PluginProcess>>>> = {
            let mut state = self.state.lock().await;
            state.slots.drain().map(|(_, slot)| slot.process).collect()
        };
        for lock in locks {
            let mut guard = lock.lock().await;
            if let Some(process) = guard.take() {
                stop_process(process).await;
            }
        }
    }
}

async fn stop_process(mut process: PluginProcess) {
    let pgid = process.pgid;
    let _ = tokio::task::spawn_blocking(move || {
        terminate_process_group(pgid, Duration::from_millis(250))
    })
    .await;
    let _ = process.child.wait().await;
}
