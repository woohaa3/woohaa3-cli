//! Embedded Herdr interactive terminal JSON-RPC 2.0 methods (`terminal.*`).
//!
//! Implements the normative `terminal-v1` protocol (`docs/protocols/terminal-v1.md`):
//! - `terminal.create`
//! - `terminal.list`
//! - `terminal.get`
//! - `terminal.poll`
//! - `terminal.input`
//! - `terminal.resize`
//! - `terminal.interrupt`
//! - `terminal.kill`
//! - `terminal.sendContext`
//!
//! Security invariants:
//! - `apiKey` and `mcp.bearerToken` are wrapped in [`SecretString`] and passed ONLY via in-memory
//!   process environment variables.
//! - Neither `<state_dir>/terminals/sessions.json` nor any temporary isolation directory ever
//!   writes plaintext secrets to disk.
//! - Error messages are scrubbed via [`Redactor`] before returning to RPC callers.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use woohaa3_engines::{Redactor, SecretString};
use woohaa3_herdr::{
    EmbeddedHerdrDriver, HerdrError, HerdrOscStatus, SessionDetail, SessionSpawnSpec,
};
use woohaa3_kernel::now_ms;

const DEFAULT_COLS: u16 = 100;
const DEFAULT_ROWS: u16 = 32;
const MIN_COLS: u16 = 20;
const MAX_COLS: u16 = 500;
const MIN_ROWS: u16 = 5;
const MAX_ROWS: u16 = 200;
const MAX_WAIT_MS: u64 = 15_000;

pub type TerminalRpcError = (i32, String, Option<Value>);

fn rpc_err(code: i32, data_code: &str, message: impl Into<String>) -> TerminalRpcError {
    (code, message.into(), Some(json!({ "code": data_code })))
}

fn invalid_params(message: impl Into<String>) -> TerminalRpcError {
    rpc_err(-32602, "invalid-params", message)
}

fn not_found(session_id: &str) -> TerminalRpcError {
    (
        -32005,
        format!("terminal session `{session_id}` not found"),
        Some(json!({ "code": "terminal-not-found", "sessionId": session_id })),
    )
}

fn internal_err(redactor: Option<&Redactor>, message: impl Into<String>) -> TerminalRpcError {
    let raw = message.into();
    let safe = match redactor {
        Some(r) => r.redact(&raw),
        None => raw,
    };
    rpc_err(-32603, "internal", safe)
}

fn map_herdr_error(
    session_id: &str,
    redactor: Option<&Redactor>,
    err: HerdrError,
) -> TerminalRpcError {
    let msg = match redactor {
        Some(r) => r.redact(&err.to_string()),
        None => err.to_string(),
    };
    match err {
        HerdrError::Rpc { kind, .. } if kind == "not_found" => not_found(session_id),
        HerdrError::Rpc { kind, .. } if kind == "finished" => (
            -32003,
            msg,
            Some(json!({ "code": "terminal-finished", "sessionId": session_id })),
        ),
        HerdrError::Rpc { kind, .. } if kind == "invalid_params" => invalid_params(msg),
        HerdrError::Rpc { kind, .. } if kind == "spawn_failed" => (
            -32009,
            msg,
            Some(json!({ "code": "runtime-missing", "sessionId": session_id })),
        ),
        _ => rpc_err(-32603, "internal", msg),
    }
}

/// Public OSC 7501 status projection returned in `AgentTerminalSessionView` and `terminal.poll`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentTerminalStatus {
    pub state: String,
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app: String,
    pub title: String,
    pub msg: String,
    pub updated_at: String,
}

/// Public terminal session snapshot matching `terminal-v1.md`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AgentTerminalSessionView {
    pub session_id: String,
    pub tool_id: String,
    pub title: String,
    pub state: String,
    pub status: AgentTerminalStatus,
    pub cols: u16,
    pub rows: u16,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub canvas_id: Option<String>,
    pub node_id: Option<String>,
    pub service_connection_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedTerminalRecord {
    session_id: String,
    herdr_id: String,
    tool_id: String,
    title: String,
    #[serde(default)]
    canvas_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    service_connection_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    created_at: String,
    created_ms: u64,
    cols: u16,
    rows: u16,
    cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    temp_dir: Option<String>,
    #[serde(default = "default_state_live")]
    last_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_exit_code: Option<i32>,
}

fn default_state_live() -> String {
    "live".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedSessionsFile {
    schema_version: u32,
    sessions: Vec<PersistedTerminalRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalCreateParams {
    #[serde(default)]
    tool_id: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
    #[serde(default)]
    command: Option<Vec<String>>,
    #[serde(default)]
    canvas_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    service_connection_id: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    initial_prompt: Option<String>,
    #[serde(default)]
    submit_initial_prompt: Option<bool>,
    #[serde(default)]
    mcp: Option<McpParams>,
    #[serde(default)]
    provider_injection: Option<ProviderInjectionParams>,
    #[serde(default)]
    #[allow(dead_code)]
    enable_osc7501_hook: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct McpParams {
    name: String,
    url: String,
    #[serde(default)]
    bearer_token: Option<String>,
}

impl std::fmt::Debug for McpParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpParams")
            .field("name", &self.name)
            .field("url", &self.url)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderInjectionParams {
    #[serde(default)]
    credential_id: Option<String>,
    #[serde(default)]
    service_connection_id: Option<String>,
    #[serde(default)]
    wire_api: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default)]
    model: Option<String>,
}

impl std::fmt::Debug for ProviderInjectionParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderInjectionParams")
            .field("credential_id", &self.credential_id)
            .field("service_connection_id", &self.service_connection_id)
            .field("wire_api", &self.wire_api)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("model", &self.model)
            .finish()
    }
}

#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TerminalListParams {
    #[serde(default)]
    include_finished: bool,
    #[serde(default)]
    canvas_id: Option<String>,
    #[serde(default)]
    node_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalGetParams {
    session_id: String,
    #[serde(default)]
    screen_lines: Option<u32>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalPollParams {
    session_id: String,
    #[serde(default)]
    cursor: u64,
    #[serde(default)]
    include_first_paint: bool,
    #[serde(default)]
    wait_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalInputParams {
    session_id: String,
    #[serde(default)]
    data_base64: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalResizeParams {
    session_id: String,
    cols: u16,
    rows: u16,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalSessionIdParams {
    session_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TerminalSendContextParams {
    session_id: String,
    text: String,
    #[serde(default)]
    submit: bool,
}

/// Manages embedded Herdr terminal sessions, durable non-secret metadata, and secret redaction.
pub struct TerminalManager {
    state_dir: PathBuf,
    sessions_path: PathBuf,
    herdr_dir: PathBuf,
    isolated_root: PathBuf,
    pkg: Option<Arc<crate::pkg_rpc::PkgRpcController>>,
    vault: Option<Arc<woohaa3_secrets::CredentialVault>>,
    driver: AsyncMutex<Option<Arc<EmbeddedHerdrDriver>>>,
    sessions: StdMutex<HashMap<String, PersistedTerminalRecord>>,
    redactors: StdMutex<HashMap<String, Redactor>>,
}

impl TerminalManager {
    /// Opens a `TerminalManager` rooted under `<state_dir>/terminals/`, reloading any persisted
    /// non-secret session records from `sessions.json`.
    pub fn new(state_dir: PathBuf) -> Self {
        let terminals_dir = state_dir.join("terminals");
        let sessions_path = terminals_dir.join("sessions.json");
        let herdr_dir = terminals_dir.join("herdr");
        let isolated_root = terminals_dir.join("isolated");
        let loaded = load_sessions_file(&sessions_path);
        let mut map = HashMap::new();
        for record in loaded.sessions {
            map.insert(record.session_id.clone(), record);
        }
        Self {
            state_dir,
            sessions_path,
            herdr_dir,
            isolated_root,
            pkg: None,
            vault: None,
            driver: AsyncMutex::new(None),
            sessions: StdMutex::new(map),
            redactors: StdMutex::new(HashMap::new()),
        }
    }

    /// Attaches the daemon's `PkgRpcController` so built-in catalog tools resolve managed binaries
    /// and isolated Provider/MCP/OSC 7501 launch plans via `woohaa3-pkg`.
    pub fn with_pkg(mut self, pkg: Arc<crate::pkg_rpc::PkgRpcController>) -> Self {
        self.pkg = Some(pkg);
        self
    }

    /// Attaches the daemon's `CredentialVault` so `providerInjection` can resolve secrets by
    /// `credentialId` / `serviceConnectionId` in memory without host plaintext passthrough.
    pub fn with_vault(mut self, vault: Arc<woohaa3_secrets::CredentialVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    fn resolve_tool_binary(&self, tool_id: &str) -> (Option<PathBuf>, Option<PathBuf>) {
        let mgr = self
            .pkg
            .as_ref()
            .and_then(|pkg| pkg.open_package_manager(None, None).ok());
        let empty_overrides = HashMap::new();
        let catalog = woohaa3_pkg::catalog::probe_agent_catalog(mgr.as_ref(), &empty_overrides);
        let resolved = catalog
            .into_iter()
            .find(|entry| entry.tool_id == tool_id)
            .and_then(|entry| entry.binary_path)
            .map(PathBuf::from);
        let node_bin = if tool_id == "dsh-tui" {
            mgr.as_ref().and_then(|m| m.resolve_managed_node())
        } else {
            None
        };
        (resolved, node_bin)
    }

    async fn ensure_driver(&self) -> Result<Arc<EmbeddedHerdrDriver>, TerminalRpcError> {
        let mut slot = self.driver.lock().await;
        if let Some(existing) = slot.as_ref() {
            return Ok(Arc::clone(existing));
        }
        let created = EmbeddedHerdrDriver::new(self.herdr_dir.clone())
            .map_err(|err| internal_err(None, format!("failed to initialize embedded herdr: {err}")))?;
        let arc = Arc::new(created);
        *slot = Some(Arc::clone(&arc));
        Ok(arc)
    }

    async fn existing_or_reattach_driver(&self) -> Result<Option<Arc<EmbeddedHerdrDriver>>, TerminalRpcError> {
        {
            let slot = self.driver.lock().await;
            if let Some(existing) = slot.as_ref() {
                return Ok(Some(Arc::clone(existing)));
            }
        }
        let has_records = !self
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty();
        let has_herdr_state = self
            .herdr_dir
            .join("herdr-core")
            .join("embedded")
            .join("terminals.json")
            .is_file();
        if has_records || has_herdr_state {
            return Ok(Some(self.ensure_driver().await?));
        }
        Ok(None)
    }

    fn persist_sessions(&self) -> Result<(), TerminalRpcError> {
        let records: Vec<PersistedTerminalRecord> = {
            let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let mut list: Vec<_> = map.values().cloned().collect();
            list.sort_by_key(|r| (r.created_ms, r.session_id.clone()));
            list
        };
        let file = PersistedSessionsFile {
            schema_version: 1,
            sessions: records,
        };
        write_sessions_file(&self.sessions_path, &file)
            .map_err(|err| internal_err(None, format!("failed to persist terminal sessions: {err}")))
    }

    fn get_record(&self, session_id: &str) -> Result<PersistedTerminalRecord, TerminalRpcError> {
        let map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.get(session_id)
            .cloned()
            .ok_or_else(|| not_found(session_id))
    }

    fn get_redactor(&self, session_id: &str) -> Option<Redactor> {
        self.redactors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(session_id)
            .cloned()
    }

    /// Gracefully shuts down the embedded Herdr runtime and cleans up temporary isolation dirs.
    pub async fn shutdown(&self) {
        let temp_dirs: Vec<PathBuf> = {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let mut dirs = Vec::new();
            for rec in map.values_mut() {
                if let Some(dir) = rec.temp_dir.take() {
                    dirs.push(PathBuf::from(dir));
                }
            }
            dirs
        };
        if let Some(driver) = self.driver.lock().await.take() {
            let _ = driver.shutdown().await;
        }
        for dir in temp_dirs {
            let _ = std::fs::remove_dir_all(dir);
        }
        let _ = self.persist_sessions();
    }

    /// `terminal.create`
    pub async fn create(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalCreateParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.create params: {err}")))?;

        let tool_id = match req
            .tool_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(id) => id.to_owned(),
            None if req.command.as_ref().is_some_and(|c| !c.is_empty()) => "custom".to_owned(),
            None => return Err(invalid_params("toolId is required")),
        };

        let cols = req.cols.unwrap_or(DEFAULT_COLS);
        let rows = req.rows.unwrap_or(DEFAULT_ROWS);
        validate_viewport_size(cols, rows)?;

        let canvas_id = req
            .canvas_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let node_id = req
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let cwd = match req.cwd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(dir) => {
                let path = PathBuf::from(dir);
                if !path.is_dir() {
                    return Err(invalid_params(format!("cwd does not exist or is not a directory: {dir}")));
                }
                path
            }
            None => ensure_default_terminal_cwd(&self.state_dir, canvas_id.as_deref())
                .map_err(|err| internal_err(None, format!("failed to prepare terminal workspace dir: {err}")))?,
        };

        let session_id = format!("term-{}", &Uuid::new_v4().simple().to_string()[..12]);
        let title = req
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| default_tool_title(&tool_id).to_owned());

        let initial_prompt = req
            .initial_prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let submit_initial_prompt = req.submit_initial_prompt.unwrap_or(true);
        let mut initial_prompt_consumed = false;

        let mut env = BTreeMap::new();
        let mut secrets_for_redactor: Vec<String> = Vec::new();
        let mut temp_dir: Option<PathBuf> = None;

        let mut service_connection_id = req
            .service_connection_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut model = req
            .model
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let argv = if tool_id != "custom" {
            let (resolved_binary, node_bin) = if req.command.is_none() {
                self.resolve_tool_binary(&tool_id)
            } else {
                (None, None)
            };
            let mcp_spec = if let Some(mcp) = req.mcp {
                let name = mcp.name.trim().to_owned();
                let url = mcp.url.trim().to_owned();
                if name.is_empty() || url.is_empty() {
                    return Err(invalid_params("mcp.name and mcp.url must be non-empty"));
                }
                let bearer_token = mcp.bearer_token.filter(|t| !t.trim().is_empty());
                if let Some(token) = bearer_token.as_ref() {
                    secrets_for_redactor.push(token.clone());
                }
                Some(woohaa3_pkg::launcher::TerminalMcpSpec {
                    name,
                    url,
                    bearer_token,
                })
            } else {
                None
            };
            let provider_spec = if let Some(provider) = req.provider_injection {
                if service_connection_id.is_none() {
                    service_connection_id = provider
                        .service_connection_id
                        .as_deref()
                        .or(provider.credential_id.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                }
                if model.is_none() {
                    model = provider
                        .model
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                }
                let mut base_url = provider.base_url.unwrap_or_default().trim().to_owned();
                let mut api_key = provider.api_key.unwrap_or_default();
                let mut wire_api = provider
                    .wire_api
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);

                // Prefer unsealing directly from daemon CredentialVault when credentialId /
                // serviceConnectionId is provided and apiKey (or baseUrl) is omitted.
                if (api_key.trim().is_empty() || base_url.is_empty())
                    && let Some(vault) = self.vault.as_deref()
                {
                    let lookup_id = provider
                        .credential_id
                        .as_deref()
                        .or(service_connection_id.as_deref())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    if let Some(lookup_id) = lookup_id {
                        let preferred: Vec<&str> = match wire_api.as_deref() {
                            Some("openai-responses") | Some("responses") => {
                                vec!["responses", "openai-responses", "chat-completions"]
                            }
                            Some("anthropic-messages") | Some("messages") => {
                                vec!["messages", "anthropic-messages", "chat-completions"]
                            }
                            _ => vec!["chat-completions", "responses", "messages"],
                        };
                        if let Ok(Some((resolved, matched_proto, matched_url))) =
                            vault.resolve_endpoint_and_secret(lookup_id, &preferred)
                        {
                            if api_key.trim().is_empty() {
                                api_key = resolved.api_key().to_owned();
                            }
                            if base_url.is_empty()
                                && let Some(url) = matched_url
                            {
                                base_url = url;
                            }
                            if wire_api.is_none()
                                && let Some(proto) = matched_proto
                            {
                                wire_api = Some(match proto.as_str() {
                                    "responses" | "openai-responses" => {
                                        "openai-responses".to_owned()
                                    }
                                    "messages" | "anthropic-messages" => {
                                        "anthropic-messages".to_owned()
                                    }
                                    _ => "chat-completions".to_owned(),
                                });
                            }
                        }
                    }
                }

                if !api_key.trim().is_empty() {
                    secrets_for_redactor.push(api_key.clone());
                }
                let wire_api = wire_api.unwrap_or_else(|| {
                    if tool_id == "claude" {
                        "anthropic-messages".to_owned()
                    } else if tool_id == "codex" {
                        "openai-responses".to_owned()
                    } else {
                        "chat-completions".to_owned()
                    }
                });
                Some(woohaa3_pkg::launcher::TerminalProviderInjection {
                    service_connection_id: service_connection_id.clone(),
                    wire_api,
                    base_url,
                    api_key,
                    model: model.clone(),
                })
            } else {
                None
            };
            let plan = woohaa3_pkg::launcher::build_terminal_launch_plan(
                &woohaa3_pkg::launcher::TerminalLaunchSpec {
                    session_id: session_id.clone(),
                    tool_id: tool_id.clone(),
                    state_dir: self.state_dir.clone(),
                    cwd: cwd.clone(),
                    command: req.command.clone(),
                    resolved_binary,
                    node_bin,
                    canvas_id: req.canvas_id.clone(),
                    model: model.clone(),
                    initial_prompt: if submit_initial_prompt {
                        initial_prompt.clone()
                    } else {
                        None
                    },
                    mcp: mcp_spec,
                    provider_injection: provider_spec,
                    enable_osc7501_hook: req.enable_osc7501_hook.unwrap_or(true),
                    extra_env: BTreeMap::new(),
                },
            )
            .map_err(|err| invalid_params(format!("failed to build terminal launch plan: {err}")))?;
            env = plan.env;
            temp_dir = plan.isolation_dir;
            initial_prompt_consumed = plan.initial_prompt_consumed;
            plan.argv
        } else {
            let argv = resolve_command(&tool_id, req.command.as_deref())?;
            // MCP endpoint injection (in-memory env only; never logged or persisted).
            if let Some(mcp) = req.mcp {
                let name = mcp.name.trim();
                let url = mcp.url.trim();
                if name.is_empty() || url.is_empty() {
                    return Err(invalid_params("mcp.name and mcp.url must be non-empty"));
                }
                env.insert("WOOHAA3_MCP_NAME".to_owned(), name.to_owned());
                env.insert("WOOHAA3_MCP_URL".to_owned(), url.to_owned());
                if let Some(raw_token) = mcp.bearer_token.filter(|t| !t.trim().is_empty()) {
                    let secret = SecretString::new(raw_token);
                    env.insert("WOOHAA3_MCP_BEARER".to_owned(), secret.expose().to_owned());
                    secrets_for_redactor.push(secret.expose().to_owned());
                }
            }
            if let Some(canvas_id) = req
                .canvas_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                env.insert("WOOHAA3_CANVAS_ID".to_owned(), canvas_id.to_owned());
            }
            // Provider API injection for custom commands: isolated temp dir + in-memory env.
            if let Some(provider) = req.provider_injection {
                if service_connection_id.is_none() {
                    service_connection_id = provider
                        .service_connection_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                }
                if model.is_none() {
                    model = provider
                        .model
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                }
                let iso_dir = create_isolated_dir(&self.isolated_root, &session_id).map_err(|err| {
                    internal_err(None, format!("failed to create terminal isolation dir: {err}"))
                })?;
                env.insert(
                    "WOOHAA3_TERMINAL_ISOLATION_DIR".to_owned(),
                    iso_dir.to_string_lossy().into_owned(),
                );
                let wire_api = provider
                    .wire_api
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let base_url = provider
                    .base_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let api_key = provider
                    .api_key
                    .filter(|k| !k.trim().is_empty())
                    .map(SecretString::new);
                if let Some(w) = wire_api {
                    env.insert("WOOHAA3_PROVIDER_WIRE_API".to_owned(), w.to_owned());
                }
                if let Some(url) = base_url {
                    env.insert("WOOHAA3_PROVIDER_BASE_URL".to_owned(), url.to_owned());
                }
                if let Some(m) = model.as_deref() {
                    env.insert("WOOHAA3_PROVIDER_MODEL".to_owned(), m.to_owned());
                }
                if matches!(wire_api, Some("anthropic-messages" | "anthropic")) {
                    if let Some(url) = base_url {
                        env.insert("ANTHROPIC_BASE_URL".to_owned(), url.to_owned());
                    }
                    if let Some(key) = api_key.as_ref() {
                        env.insert("ANTHROPIC_API_KEY".to_owned(), key.expose().to_owned());
                    }
                    if let Some(m) = model.as_deref() {
                        env.insert("ANTHROPIC_MODEL".to_owned(), m.to_owned());
                    }
                } else {
                    if let Some(url) = base_url {
                        env.insert("OPENAI_BASE_URL".to_owned(), url.to_owned());
                    }
                    if let Some(key) = api_key.as_ref() {
                        env.insert("OPENAI_API_KEY".to_owned(), key.expose().to_owned());
                    }
                    if let Some(m) = model.as_deref() {
                        env.insert("OPENAI_MODEL".to_owned(), m.to_owned());
                    }
                }
                if let Some(key) = api_key {
                    secrets_for_redactor.push(key.expose().to_owned());
                }
                temp_dir = Some(iso_dir);
            }
            argv
        };

        let redactor = if secrets_for_redactor.is_empty() {
            None
        } else {
            Some(Redactor::new(secrets_for_redactor))
        };

        if let Some(ref nid) = node_id {
            env.insert("WOOHAA3_NODE_ID".to_owned(), nid.clone());
        }

        let driver = match self.ensure_driver().await {
            Ok(d) => d,
            Err(err) => {
                if let Some(dir) = temp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(err);
            }
        };

        let spec = SessionSpawnSpec::new(argv, cwd.clone(), session_id.clone());
        let handle = match driver
            .start_session_with_options(spec, env, Some(cols), Some(rows))
            .await
        {
            Ok(handle) => handle,
            Err(err) => {
                if let Some(dir) = temp_dir {
                    let _ = std::fs::remove_dir_all(dir);
                }
                return Err(map_herdr_error(&session_id, redactor.as_ref(), err));
            }
        };

        let created_ms = now_ms();
        let created_at = format_unix_ms_iso8601(created_ms);
        let detail = driver.get_session_detail(&handle.id).ok();

        let herdr_id_for_prompt = handle.id.clone();
        let record = PersistedTerminalRecord {
            session_id: session_id.clone(),
            herdr_id: handle.id,
            tool_id,
            title,
            canvas_id,
            node_id,
            service_connection_id,
            model,
            created_at,
            created_ms,
            cols: detail.as_ref().map(|d| d.cols).unwrap_or(cols),
            rows: detail.as_ref().map(|d| d.rows).unwrap_or(rows),
            cwd: cwd.to_string_lossy().into_owned(),
            temp_dir: temp_dir.map(|p| p.to_string_lossy().into_owned()),
            last_state: detail
                .as_ref()
                .map(|d| d.state.clone())
                .unwrap_or_else(default_state_live),
            last_exit_code: detail.as_ref().and_then(|d| d.exit_code),
        };

        let view = build_session_view(&record, detail.as_ref());
        {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            map.insert(session_id.clone(), record);
        }
        if let Some(r) = redactor {
            self.redactors
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(session_id, r);
        }
        self.persist_sessions()?;

        if let Some(prompt) = initial_prompt {
            if !initial_prompt_consumed {
                let driver_clone = Arc::clone(&driver);
                tokio::spawn(async move {
                    deliver_initial_prompt_when_ready(
                        driver_clone,
                        herdr_id_for_prompt,
                        prompt,
                        submit_initial_prompt,
                    )
                    .await;
                });
            }
        }

        serde_json::to_value(view).map_err(|err| internal_err(None, err.to_string()))
    }

    /// `terminal.list`
    pub async fn list(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalListParams = if params.is_null() {
            TerminalListParams::default()
        } else {
            serde_json::from_value(params.clone())
                .map_err(|err| invalid_params(format!("invalid terminal.list params: {err}")))?
        };

        let detail_by_herdr_id: HashMap<String, SessionDetail> =
            match self.existing_or_reattach_driver().await? {
                Some(driver) => driver
                    .list_session_details(true)
                    .into_iter()
                    .map(|d| (d.id.clone(), d))
                    .collect(),
                None => HashMap::new(),
            };

        let filter_canvas = req
            .canvas_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let filter_node = req
            .node_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut dirty = false;
        let mut views = Vec::new();
        {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort_by_key(|k| {
                let r = &map[k];
                (r.created_ms, r.session_id.clone())
            });
            for key in keys {
                if let Some(rec) = map.get_mut(&key) {
                    let detail = detail_by_herdr_id.get(&rec.herdr_id);
                    if let Some(d) = detail {
                        if rec.last_state != d.state
                            || rec.last_exit_code != d.exit_code
                            || rec.cols != d.cols
                            || rec.rows != d.rows
                        {
                            rec.last_state = d.state.clone();
                            rec.last_exit_code = d.exit_code;
                            rec.cols = d.cols;
                            rec.rows = d.rows;
                            dirty = true;
                        }
                    } else if rec.last_state == "live" {
                        rec.last_state = "finished".to_owned();
                        dirty = true;
                    }
                    let view = build_session_view(rec, detail);
                    let matches_state = req.include_finished || view.state == "live";
                    let matches_canvas = filter_canvas
                        .map_or(true, |cid| view.canvas_id.as_deref() == Some(cid));
                    let matches_node =
                        filter_node.map_or(true, |nid| view.node_id.as_deref() == Some(nid));
                    if matches_state && matches_canvas && matches_node {
                        views.push(view);
                    }
                }
            }
        }
        if dirty {
            let _ = self.persist_sessions();
        }
        Ok(json!({ "sessions": views }))
    }

    /// `terminal.get`
    pub async fn get(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalGetParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.get params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let rec = self.get_record(session_id)?;
        let driver = self.existing_or_reattach_driver().await?;
        let detail = driver
            .as_ref()
            .and_then(|d| d.get_session_detail(&rec.herdr_id).ok());
        let screen_text = match (&driver, req.screen_lines) {
            (Some(d), Some(lines)) => d.read_screen(&rec.herdr_id, Some(lines)).await.ok(),
            (Some(d), None) => d.read_screen(&rec.herdr_id, Some(0)).await.ok(),
            (None, _) => None,
        };
        let view = build_session_view(&rec, detail.as_ref());
        let mut out = json!({ "session": view });
        if let Some(text) = screen_text {
            out["screenText"] = Value::String(text);
        }
        Ok(out)
    }

    /// `terminal.poll`
    pub async fn poll(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalPollParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.poll params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);
        let driver = self.ensure_driver().await?;
        let wait_ms = req.wait_ms.min(MAX_WAIT_MS);

        let polled = driver
            .poll_stream(&rec.herdr_id, req.cursor, req.include_first_paint, wait_ms)
            .await
            .map_err(|err| map_herdr_error(session_id, redactor.as_ref(), err))?;

        if polled.state != rec.last_state || polled.exit_code != rec.last_exit_code {
            {
                let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
                if let Some(entry) = map.get_mut(session_id) {
                    entry.last_state = polled.state.clone();
                    entry.last_exit_code = polled.exit_code;
                }
            }
            let _ = self.persist_sessions();
        }

        let chunks: Vec<Value> = polled
            .chunks
            .into_iter()
            .map(|(seq, data)| {
                json!({
                    "seq": seq,
                    "dataBase64": BASE64.encode(data),
                })
            })
            .collect();

        let status = map_osc_status(polled.status.as_ref(), &rec.created_at, rec.created_ms);
        let mut result = json!({
            "sessionId": session_id,
            "chunks": chunks,
            "nextCursor": polled.next_cursor,
            "state": polled.state,
            "status": status,
            "exitCode": polled.exit_code,
        });
        if let Some(first_paint) = polled.first_paint {
            result["firstPaintBase64"] = Value::String(BASE64.encode(first_paint));
        }
        Ok(result)
    }

    /// `terminal.input`
    pub async fn input(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalInputParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.input params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let bytes = match (req.data_base64, req.text) {
            (Some(b64), _) => BASE64
                .decode(b64.as_bytes())
                .map_err(|err| invalid_params(format!("invalid dataBase64: {err}")))?,
            (None, Some(text)) => text.into_bytes(),
            (None, None) => {
                return Err(invalid_params("either dataBase64 or text is required"));
            }
        };
        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);
        let driver = self.ensure_driver().await?;
        driver
            .write_raw(&rec.herdr_id, &bytes)
            .map_err(|err| map_herdr_error(session_id, redactor.as_ref(), err))?;
        Ok(json!({ "ok": true }))
    }

    /// `terminal.resize`
    pub async fn resize(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalResizeParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.resize params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        validate_viewport_size(req.cols, req.rows)?;

        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);
        let driver = self.ensure_driver().await?;
        driver
            .resize(&rec.herdr_id, req.cols, req.rows)
            .map_err(|err| map_herdr_error(session_id, redactor.as_ref(), err))?;

        {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = map.get_mut(session_id) {
                entry.cols = req.cols;
                entry.rows = req.rows;
            }
        }
        let _ = self.persist_sessions();

        Ok(json!({
            "ok": true,
            "cols": req.cols,
            "rows": req.rows,
        }))
    }

    /// `terminal.interrupt`
    pub async fn interrupt(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalSessionIdParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.interrupt params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);
        let driver = self.ensure_driver().await?;
        match driver.write_raw(&rec.herdr_id, b"\x03") {
            Ok(()) => Ok(json!({ "ok": true })),
            Err(HerdrError::Rpc { kind, .. }) if kind == "finished" => Ok(json!({ "ok": true })),
            Err(err) => Err(map_herdr_error(session_id, redactor.as_ref(), err)),
        }
    }

    /// `terminal.kill`
    pub async fn kill(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalSessionIdParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.kill params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);

        if let Some(driver) = self.existing_or_reattach_driver().await? {
            match driver.kill(&rec.herdr_id).await {
                Ok(()) => {}
                Err(HerdrError::Rpc { kind, .. }) if kind == "not_found" => {}
                Err(err) => return Err(map_herdr_error(session_id, redactor.as_ref(), err)),
            }
            let exit_code = driver
                .get_session_detail(&rec.herdr_id)
                .ok()
                .and_then(|d| d.exit_code);
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = map.get_mut(session_id) {
                entry.last_state = "finished".to_owned();
                if exit_code.is_some() {
                    entry.last_exit_code = exit_code;
                }
            }
        }

        // Remove isolated temp directory if created for provider injection.
        let temp_dir = {
            let mut map = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
            map.get_mut(session_id).and_then(|entry| {
                entry.last_state = "finished".to_owned();
                entry.temp_dir.take()
            })
        };
        if let Some(dir) = temp_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
        self.redactors
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(session_id);
        let _ = self.persist_sessions();

        Ok(json!({ "ok": true, "sessionId": session_id }))
    }

    /// `terminal.sendContext`
    pub async fn send_context(&self, params: &Value) -> Result<Value, TerminalRpcError> {
        let req: TerminalSendContextParams = serde_json::from_value(params.clone())
            .map_err(|err| invalid_params(format!("invalid terminal.sendContext params: {err}")))?;
        let session_id = req.session_id.trim();
        if session_id.is_empty() {
            return Err(invalid_params("sessionId is required"));
        }
        let rec = self.get_record(session_id)?;
        let redactor = self.get_redactor(session_id);
        let driver = self.ensure_driver().await?;

        write_context_to_pty(&driver, &rec.herdr_id, &req.text, req.submit)
            .await
            .map_err(|err| map_herdr_error(session_id, redactor.as_ref(), err))?;
        Ok(json!({ "ok": true }))
    }
}

async fn write_context_to_pty(
    driver: &EmbeddedHerdrDriver,
    herdr_id: &str,
    text: &str,
    submit: bool,
) -> Result<(), HerdrError> {
    let normalized = text.replace("\r\n", "\n");
    if normalized.contains('\n') {
        // Multi-line TUI input: use bracketed paste so Ink/Ratatui/Bubbletea TUIs keep all
        // lines intact inside a single prompt instead of submitting on the first newline.
        let mut framed = Vec::with_capacity(normalized.len() + 12);
        framed.extend_from_slice(b"\x1b[200~");
        framed.extend_from_slice(normalized.as_bytes());
        framed.extend_from_slice(b"\x1b[201~");
        driver.write_raw(herdr_id, &framed)?;
    } else if !normalized.is_empty() {
        driver.write_raw(herdr_id, normalized.as_bytes())?;
    }
    if submit {
        // Brief pause so TUI input buffers flush the pasted text before Enter arrives.
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        driver.write_raw(herdr_id, b"\r")?;
    }
    Ok(())
}

async fn deliver_initial_prompt_when_ready(
    driver: Arc<EmbeddedHerdrDriver>,
    herdr_id: String,
    prompt: String,
    submit: bool,
) {
    // Wait until the spawned TUI produces its initial render (up to 2.5s), then settle
    // briefly so stdin raw mode / prompt handlers are ready before writing.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2_500);
    let mut cursor = 0u64;
    let mut saw_output = false;
    while tokio::time::Instant::now() < deadline {
        match driver.poll_stream(&herdr_id, cursor, false, 200).await {
            Ok(batch) => {
                cursor = batch.next_cursor;
                if batch.state != "live" {
                    return;
                }
                if !batch.chunks.is_empty() {
                    saw_output = true;
                    break;
                }
            }
            Err(_) => return,
        }
    }
    if saw_output {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    }
    let _ = write_context_to_pty(&driver, &herdr_id, &prompt, submit).await;
}

fn sanitize_workspace_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "default".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn ensure_default_terminal_cwd(
    state_dir: &Path,
    canvas_id: Option<&str>,
) -> std::io::Result<PathBuf> {
    let dir = match canvas_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(cid) => state_dir
            .join("canvas-workspaces")
            .join(sanitize_workspace_segment(cid)),
        None => state_dir.join("workspaces").join("default"),
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Dispatches all `terminal.*` JSON-RPC 2.0 requests.
pub async fn dispatch_terminal_rpc(
    manager: &TerminalManager,
    method: &str,
    params: &Value,
) -> Result<Value, TerminalRpcError> {
    match method {
        "terminal.create" => manager.create(params).await,
        "terminal.list" => manager.list(params).await,
        "terminal.get" => manager.get(params).await,
        "terminal.poll" => manager.poll(params).await,
        "terminal.input" => manager.input(params).await,
        "terminal.resize" => manager.resize(params).await,
        "terminal.interrupt" => manager.interrupt(params).await,
        "terminal.kill" => manager.kill(params).await,
        "terminal.sendContext" => manager.send_context(params).await,
        _ => Err(rpc_err(
            -32601,
            "method-not-found",
            format!("method not found: {method}"),
        )),
    }
}

fn validate_viewport_size(cols: u16, rows: u16) -> Result<(), TerminalRpcError> {
    if !(MIN_COLS..=MAX_COLS).contains(&cols) {
        return Err(invalid_params(format!(
            "cols must be within {MIN_COLS}..={MAX_COLS}, got {cols}"
        )));
    }
    if !(MIN_ROWS..=MAX_ROWS).contains(&rows) {
        return Err(invalid_params(format!(
            "rows must be within {MIN_ROWS}..={MAX_ROWS}, got {rows}"
        )));
    }
    Ok(())
}

fn resolve_command(
    tool_id: &str,
    explicit_command: Option<&[String]>,
) -> Result<Vec<String>, TerminalRpcError> {
    if let Some(cmd) = explicit_command {
        if cmd.is_empty() || cmd[0].trim().is_empty() {
            return Err(invalid_params("command must be a non-empty array of arguments"));
        }
        return Ok(cmd.to_vec());
    }
    match tool_id {
        "codex" => Ok(vec!["codex".to_owned()]),
        "claude" => Ok(vec!["claude".to_owned()]),
        "agy" => Ok(vec!["agy".to_owned()]),
        "opencode" => Ok(vec!["opencode".to_owned()]),
        "codebuddy" => Ok(vec!["codebuddy".to_owned()]),
        "dsh-tui" => Ok(vec![
            "dsh".to_owned(),
            "--profile".to_owned(),
            "dsh-tui".to_owned(),
        ]),
        "custom" => Err(invalid_params("command is required when toolId is `custom`")),
        other => Err(invalid_params(format!(
            "unsupported toolId `{other}` without explicit command"
        ))),
    }
}

fn default_tool_title(tool_id: &str) -> &'static str {
    match tool_id {
        "codex" => "Codex",
        "claude" => "Claude Code",
        "agy" => "Antigravity",
        "opencode" => "OpenCode",
        "codebuddy" => "CodeBuddy",
        "dsh-tui" => "DSH TUI",
        _ => "Terminal",
    }
}

fn create_isolated_dir(root: &Path, session_id: &str) -> std::io::Result<PathBuf> {
    let dir = root.join(session_id);
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

fn map_osc_status(
    status: Option<&HerdrOscStatus>,
    fallback_iso: &str,
    fallback_ms: u64,
) -> AgentTerminalStatus {
    match status {
        Some(s) => AgentTerminalStatus {
            state: s.state.clone(),
            kind: s.kind.clone(),
            progress: s.progress,
            app: s.app.clone(),
            title: s.title.clone(),
            msg: s.msg.clone(),
            updated_at: format_unix_ms_iso8601(s.updated_ms.unwrap_or(fallback_ms)),
        },
        None => AgentTerminalStatus {
            state: "idle".to_owned(),
            kind: None,
            progress: None,
            app: String::new(),
            title: String::new(),
            msg: String::new(),
            updated_at: fallback_iso.to_owned(),
        },
    }
}

fn build_session_view(
    rec: &PersistedTerminalRecord,
    detail: Option<&SessionDetail>,
) -> AgentTerminalSessionView {
    let state = detail
        .map(|d| d.state.clone())
        .unwrap_or_else(|| rec.last_state.clone());
    let cols = detail.map(|d| d.cols).unwrap_or(rec.cols);
    let rows = detail.map(|d| d.rows).unwrap_or(rec.rows);
    let pid = detail.and_then(|d| d.pid);
    let exit_code = detail.and_then(|d| d.exit_code).or(rec.last_exit_code);
    let status = map_osc_status(
        detail.and_then(|d| d.status.as_ref()),
        &rec.created_at,
        rec.created_ms,
    );
    AgentTerminalSessionView {
        session_id: rec.session_id.clone(),
        tool_id: rec.tool_id.clone(),
        title: rec.title.clone(),
        state,
        status,
        cols,
        rows,
        pid,
        exit_code,
        canvas_id: rec.canvas_id.clone(),
        node_id: rec.node_id.clone(),
        service_connection_id: rec.service_connection_id.clone(),
        model: rec.model.clone(),
        created_at: rec.created_at.clone(),
    }
}

fn load_sessions_file(path: &Path) -> PersistedSessionsFile {
    let Ok(bytes) = std::fs::read(path) else {
        return PersistedSessionsFile::default();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn write_sessions_file(path: &Path, data: &PersistedSessionsFile) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(data).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, &bytes)?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Formats Unix epoch milliseconds into an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.sssZ`).
fn format_unix_ms_iso8601(ms: u64) -> String {
    let total_secs = (ms / 1000) as i64;
    let millis = ms % 1000;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u64;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    use tempfile::tempdir;

    #[test]
    fn resolves_default_tool_commands_and_rejects_invalid() {
        assert_eq!(resolve_command("codex", None).unwrap(), vec!["codex"]);
        assert_eq!(resolve_command("claude", None).unwrap(), vec!["claude"]);
        assert_eq!(resolve_command("agy", None).unwrap(), vec!["agy"]);
        assert_eq!(resolve_command("opencode", None).unwrap(), vec!["opencode"]);
        assert_eq!(resolve_command("codebuddy", None).unwrap(), vec!["codebuddy"]);
        assert_eq!(
            resolve_command("dsh-tui", None).unwrap(),
            vec!["dsh", "--profile", "dsh-tui"]
        );
        assert!(resolve_command("custom", None).is_err());
        assert!(resolve_command("unknown-tool", None).is_err());
        assert_eq!(
            resolve_command("custom", Some(&["sh".into(), "-lc".into(), "echo hi".into()])).unwrap(),
            vec!["sh", "-lc", "echo hi"]
        );
    }

    #[test]
    fn validates_viewport_bounds_and_iso8601_formatting() {
        assert!(validate_viewport_size(20, 5).is_ok());
        assert!(validate_viewport_size(500, 200).is_ok());
        assert!(validate_viewport_size(19, 32).is_err());
        assert!(validate_viewport_size(501, 32).is_err());
        assert!(validate_viewport_size(100, 4).is_err());
        assert!(validate_viewport_size(100, 201).is_err());

        assert_eq!(format_unix_ms_iso8601(0), "1970-01-01T00:00:00.000Z");
        // 2026-11-21T10:00:00.000Z = 1795255200 seconds
        assert_eq!(
            format_unix_ms_iso8601(1_795_255_200_123),
            "2026-11-21T10:00:00.123Z"
        );
    }

    #[tokio::test]
    async fn dispatch_rejects_unknown_method_and_missing_session() {
        let dir = tempdir().unwrap();
        let manager = TerminalManager::new(dir.path().to_path_buf());

        let (code, _, data) = dispatch_terminal_rpc(&manager, "terminal.nope", &json!({}))
            .await
            .unwrap_err();
        assert_eq!(code, -32601);
        assert_eq!(data.unwrap()["code"], "method-not-found");

        let (code, _, data) = dispatch_terminal_rpc(
            &manager,
            "terminal.resize",
            &json!({"sessionId": "term-missing", "cols": 10, "rows": 32}),
        )
        .await
        .unwrap_err();
        assert_eq!(code, -32602);
        assert_eq!(data.unwrap()["code"], "invalid-params");

        let (code, _, data) = dispatch_terminal_rpc(
            &manager,
            "terminal.get",
            &json!({"sessionId": "term-missing"}),
        )
        .await
        .unwrap_err();
        assert_eq!(code, -32005);
        assert_eq!(data.unwrap()["code"], "terminal-not-found");

        let listed = dispatch_terminal_rpc(&manager, "terminal.list", &json!({}))
            .await
            .unwrap();
        assert_eq!(listed["sessions"].as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn node_id_persists_in_sessions_json_and_filters_terminal_list() {
        let dir = tempdir().unwrap();
        let sessions_path = dir.path().join("terminals/sessions.json");
        let file = PersistedSessionsFile {
            schema_version: 1,
            sessions: vec![
                PersistedTerminalRecord {
                    session_id: "term-a".to_owned(),
                    herdr_id: "h-a".to_owned(),
                    tool_id: "codex".to_owned(),
                    title: "Node A".to_owned(),
                    canvas_id: Some("canvas-1".to_owned()),
                    node_id: Some("node-1".to_owned()),
                    service_connection_id: None,
                    model: None,
                    created_at: "2026-11-22T00:00:00.000Z".to_owned(),
                    created_ms: 1,
                    cols: 100,
                    rows: 32,
                    cwd: dir.path().to_string_lossy().into_owned(),
                    temp_dir: None,
                    last_state: "finished".to_owned(),
                    last_exit_code: Some(0),
                },
                PersistedTerminalRecord {
                    session_id: "term-b".to_owned(),
                    herdr_id: "h-b".to_owned(),
                    tool_id: "claude".to_owned(),
                    title: "Node B".to_owned(),
                    canvas_id: Some("canvas-1".to_owned()),
                    node_id: Some("node-2".to_owned()),
                    service_connection_id: None,
                    model: None,
                    created_at: "2026-11-22T00:00:01.000Z".to_owned(),
                    created_ms: 2,
                    cols: 100,
                    rows: 32,
                    cwd: dir.path().to_string_lossy().into_owned(),
                    temp_dir: None,
                    last_state: "finished".to_owned(),
                    last_exit_code: Some(0),
                },
                PersistedTerminalRecord {
                    session_id: "term-c".to_owned(),
                    herdr_id: "h-c".to_owned(),
                    tool_id: "custom".to_owned(),
                    title: "Canvas 2".to_owned(),
                    canvas_id: Some("canvas-2".to_owned()),
                    node_id: None,
                    service_connection_id: None,
                    model: None,
                    created_at: "2026-11-22T00:00:02.000Z".to_owned(),
                    created_ms: 3,
                    cols: 100,
                    rows: 32,
                    cwd: dir.path().to_string_lossy().into_owned(),
                    temp_dir: None,
                    last_state: "finished".to_owned(),
                    last_exit_code: Some(0),
                },
            ],
        };
        write_sessions_file(&sessions_path, &file).unwrap();
        let raw = std::fs::read_to_string(&sessions_path).unwrap();
        assert!(raw.contains("\"nodeId\": \"node-1\""));

        let manager = TerminalManager::new(dir.path().to_path_buf());

        let got = dispatch_terminal_rpc(&manager, "terminal.get", &json!({ "sessionId": "term-a" }))
            .await
            .unwrap();
        assert_eq!(got["session"]["canvasId"], "canvas-1");
        assert_eq!(got["session"]["nodeId"], "node-1");

        let got_none = dispatch_terminal_rpc(&manager, "terminal.get", &json!({ "sessionId": "term-c" }))
            .await
            .unwrap();
        assert_eq!(got_none["session"]["nodeId"], Value::Null);

        let all = dispatch_terminal_rpc(&manager, "terminal.list", &json!({ "includeFinished": true }))
            .await
            .unwrap();
        assert_eq!(all["sessions"].as_array().unwrap().len(), 3);

        let by_canvas = dispatch_terminal_rpc(
            &manager,
            "terminal.list",
            &json!({ "includeFinished": true, "canvasId": "canvas-1" }),
        )
        .await
        .unwrap();
        let canvas_ids: Vec<&str> = by_canvas["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["sessionId"].as_str().unwrap())
            .collect();
        assert_eq!(canvas_ids, vec!["term-a", "term-b"]);

        let by_node = dispatch_terminal_rpc(
            &manager,
            "terminal.list",
            &json!({ "includeFinished": true, "canvasId": "canvas-1", "nodeId": "node-2" }),
        )
        .await
        .unwrap();
        let node_sessions = by_node["sessions"].as_array().unwrap();
        assert_eq!(node_sessions.len(), 1);
        assert_eq!(node_sessions[0]["sessionId"], "term-b");
        assert_eq!(node_sessions[0]["nodeId"], "node-2");

        let empty_match = dispatch_terminal_rpc(
            &manager,
            "terminal.list",
            &json!({ "includeFinished": true, "nodeId": "node-missing" }),
        )
        .await
        .unwrap();
        assert_eq!(empty_match["sessions"].as_array().unwrap().len(), 0);
    }

    fn locate_cli_binary() -> PathBuf {
        let current = std::env::current_exe().expect("current_exe");
        let exe_name = if cfg!(windows) {
            "woohaa3-cli.exe"
        } else {
            "woohaa3-cli"
        };
        // Unit tests live under `<target>/<profile>/deps/<bin>-<hash>`; the built bin is one level up.
        if let Some(parent_bin) = current
            .parent()
            .and_then(Path::parent)
            .map(|dir| dir.join(exe_name))
            .filter(|p| p.is_file())
        {
            return parent_bin;
        }
        // Fallback: build `woohaa3-cli` into the same target dir if invoked with `--bin`.
        let status = Command::new("cargo")
            .args(["build", "-p", "woohaa3-cli", "--bin", "woohaa3-cli"])
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")))
            .status()
            .expect("invoke cargo build for woohaa3-cli");
        assert!(status.success(), "cargo build -p woohaa3-cli failed");
        current
            .parent()
            .and_then(Path::parent)
            .map(|dir| dir.join(exe_name))
            .filter(|p| p.is_file())
            .expect("woohaa3-cli binary not found after cargo build")
    }

    #[cfg(unix)]
    #[test]
    fn real_pty_terminal_rpc_end_to_end_flow() {
        let bin = locate_cli_binary();
        let state_dir = tempdir().unwrap();
        let work_dir = tempdir().unwrap();

        let mut child = Command::new(&bin)
            .args([
                "serve",
                "--stdio",
                "--state",
                state_dir.path().to_str().unwrap(),
                "--workspace-key",
                "ws-terminal-e2e",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn woohaa3-cli serve --stdio");

        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut next_id = 1u64;

        let mut rpc = |method: &str, params: Value| -> Value {
            let id = next_id;
            next_id += 1;
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": params,
            });
            writeln!(stdin, "{req}").expect("write json-rpc request");
            stdin.flush().expect("flush stdin");

            let mut line = String::new();
            stdout.read_line(&mut line).expect("read json-rpc response");
            let resp: Value = serde_json::from_str(line.trim())
                .unwrap_or_else(|e| panic!("invalid JSON response for {method}: {e}; line={line:?}"));
            assert!(
                resp.get("error").is_none(),
                "RPC {method} returned error: {resp}"
            );
            resp["result"].clone()
        };

        let secret_api_key = "sk-ephemeral-never-persist-987654";
        let secret_mcp_bearer = "mcp-bearer-never-persist-123456";

        // 1. terminal.create with real interactive shell + MCP & providerInjection secrets.
        let script = concat!(
            "printf 'PROMPT_READY|%s|%s|%s\\n' \"$WOOHAA3_MCP_NAME\" \"$OPENAI_MODEL\" \"$WOOHAA3_NODE_ID\"; ",
            "IFS= read -r line; ",
            "printf 'GOT:%s\\n' \"$line\"; ",
            "printf '\\033]7501;state=blocked:kind=permission:title=QXBwbHk=:msg=Q29uZmlybQ==\\033\\\\'; ",
            "IFS= read -r ctx; ",
            "printf 'CTX:%s\\n' \"$ctx\"; ",
            "sleep 30"
        );
        let created = rpc(
            "terminal.create",
            json!({
                "toolId": "custom",
                "title": "PTY E2E",
                "cwd": work_dir.path().to_str().unwrap(),
                "cols": 90,
                "rows": 30,
                "command": ["/bin/sh", "-lc", script],
                "canvasId": "canvas-e2e-1",
                "nodeId": "node-e2e-9",
                "mcp": {
                    "name": "woohaa3-canvas",
                    "url": "http://127.0.0.1:5180/api/mcp",
                    "bearerToken": secret_mcp_bearer
                },
                "providerInjection": {
                    "serviceConnectionId": "src-e2e-1",
                    "wireApi": "openai-responses",
                    "baseUrl": "https://api.example.com/v1",
                    "apiKey": secret_api_key,
                    "model": "gpt-5"
                }
            }),
        );
        let session_id = created["sessionId"].as_str().unwrap().to_owned();
        assert_eq!(created["toolId"], "custom");
        assert_eq!(created["title"], "PTY E2E");
        assert_eq!(created["state"], "live");
        assert_eq!(created["cols"], 90);
        assert_eq!(created["rows"], 30);
        assert_eq!(created["canvasId"], "canvas-e2e-1");
        assert_eq!(created["nodeId"], "node-e2e-9");
        assert_eq!(created["serviceConnectionId"], "src-e2e-1");
        assert!(created["pid"].as_u64().is_some());

        // Verify neither sessions.json nor isolated dir nor herdr terminals.json contains secrets.
        let sessions_file = state_dir.path().join("terminals/sessions.json");
        let sessions_raw = std::fs::read_to_string(&sessions_file).expect("sessions.json written");
        assert!(!sessions_raw.contains(secret_api_key));
        assert!(!sessions_raw.contains(secret_mcp_bearer));
        assert!(sessions_raw.contains(&session_id));
        assert!(sessions_raw.contains("\"nodeId\": \"node-e2e-9\""));

        let isolated_dir = state_dir.path().join("terminals/isolated").join(&session_id);
        assert!(isolated_dir.is_dir(), "isolated temp dir should exist while live");

        // 2. Wait for initial prompt via terminal.poll(includeFirstPaint = true).
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut cursor = 0u64;
        let mut saw_ready = false;
        while Instant::now() < deadline {
            let first = rpc(
                "terminal.poll",
                json!({
                    "sessionId": session_id,
                    "cursor": 0,
                    "includeFirstPaint": true,
                    "waitMs": 0
                }),
            );
            let paint_b64 = first["firstPaintBase64"]
                .as_str()
                .expect("firstPaintBase64 present");
            let paint_bytes = BASE64.decode(paint_b64).expect("valid base64");
            let paint_text = String::from_utf8_lossy(&paint_bytes);
            cursor = first["nextCursor"].as_u64().unwrap();
            if paint_text.contains("PROMPT_READY|woohaa3-canvas|gpt-5|node-e2e-9") {
                saw_ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_ready, "firstPaintBase64 did not contain PROMPT_READY marker with WOOHAA3_NODE_ID");

        // 3. terminal.input (raw bytes + enter) and verify incremental poll receives GOT:<line> + OSC 7501.
        let input_res = rpc(
            "terminal.input",
            json!({
                "sessionId": session_id,
                "dataBase64": BASE64.encode(b"alpha-42\r")
            }),
        );
        assert_eq!(input_res["ok"], true);

        let mut acc = Vec::new();
        let mut captured_blocked = false;
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            let polled = rpc(
                "terminal.poll",
                json!({
                    "sessionId": session_id,
                    "cursor": cursor,
                    "includeFirstPaint": false,
                    "waitMs": 1000
                }),
            );
            cursor = polled["nextCursor"].as_u64().unwrap();
            for chunk in polled["chunks"].as_array().unwrap() {
                let bytes = BASE64
                    .decode(chunk["dataBase64"].as_str().unwrap())
                    .unwrap();
                acc.extend_from_slice(&bytes);
            }
            if polled["status"]["state"] == "blocked"
                && polled["status"]["kind"] == "permission"
            {
                captured_blocked = true;
            }
            if String::from_utf8_lossy(&acc).contains("GOT:alpha-42") && captured_blocked {
                break;
            }
        }
        assert!(
            String::from_utf8_lossy(&acc).contains("GOT:alpha-42"),
            "incremental poll missed GOT:alpha-42; got {:?}",
            String::from_utf8_lossy(&acc)
        );
        assert!(
            captured_blocked,
            "OSC 7501 state=blocked:kind=permission was not captured"
        );

        // 4. terminal.resize and verify updated dimensions via terminal.list & terminal.get.
        let resized = rpc(
            "terminal.resize",
            json!({
                "sessionId": session_id,
                "cols": 132,
                "rows": 44
            }),
        );
        assert_eq!(resized, json!({ "ok": true, "cols": 132, "rows": 44 }));

        let listed = rpc("terminal.list", json!({ "includeFinished": false }));
        let sessions = listed["sessions"].as_array().unwrap();
        let entry = sessions
            .iter()
            .find(|s| s["sessionId"] == session_id)
            .expect("session in terminal.list");
        assert_eq!(entry["cols"], 132);
        assert_eq!(entry["rows"], 44);
        assert_eq!(entry["nodeId"], "node-e2e-9");
        assert_eq!(entry["status"]["state"], "blocked");
        assert_eq!(entry["status"]["kind"], "permission");

        let filtered_hit = rpc(
            "terminal.list",
            json!({ "canvasId": "canvas-e2e-1", "nodeId": "node-e2e-9" }),
        );
        assert_eq!(filtered_hit["sessions"].as_array().unwrap().len(), 1);
        assert_eq!(filtered_hit["sessions"][0]["sessionId"], session_id);

        let filtered_miss = rpc(
            "terminal.list",
            json!({ "canvasId": "canvas-e2e-1", "nodeId": "node-other" }),
        );
        assert_eq!(filtered_miss["sessions"].as_array().unwrap().len(), 0);

        // 5. terminal.sendContext with submit: true.
        let sent = rpc(
            "terminal.sendContext",
            json!({
                "sessionId": session_id,
                "text": "canvas-node-7",
                "submit": true
            }),
        );
        assert_eq!(sent["ok"], true);

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut saw_ctx = false;
        while Instant::now() < deadline {
            let got = rpc(
                "terminal.get",
                json!({
                    "sessionId": session_id,
                    "screenLines": 50
                }),
            );
            if got["screenText"]
                .as_str()
                .is_some_and(|t| t.contains("CTX:canvas-node-7"))
            {
                saw_ctx = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_ctx, "terminal.sendContext output not observed on screen");

        // 6. terminal.interrupt succeeds without blocking.
        let interrupted = rpc("terminal.interrupt", json!({ "sessionId": session_id }));
        assert_eq!(interrupted["ok"], true);

        // 7. terminal.kill terminates process and cleans up isolated temp dir.
        let killed = rpc("terminal.kill", json!({ "sessionId": session_id }));
        assert_eq!(killed["ok"], true);
        assert!(
            !isolated_dir.exists(),
            "isolated temp dir must be cleaned up on terminal.kill"
        );

        let live_after_kill = rpc("terminal.list", json!({ "includeFinished": false }));
        assert!(
            live_after_kill["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|s| s["sessionId"] != session_id),
            "killed session should not appear in live-only list"
        );
        let all_after_kill = rpc("terminal.list", json!({ "includeFinished": true }));
        let killed_entry = all_after_kill["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["sessionId"] == session_id)
            .expect("killed session appears with includeFinished=true");
        assert_eq!(killed_entry["state"], "finished");

        // Close stdin so serve --stdio shuts down cleanly.
        drop(stdin);
        let status = child.wait().expect("wait for woohaa3-cli");
        assert!(status.success(), "woohaa3-cli exited with {status}");
    }

    #[test]
    fn default_terminal_cwd_isolates_per_canvas_and_never_uses_repo_cwd() {
        let tmp = tempfile::tempdir().unwrap();
        let canvas_cwd = ensure_default_terminal_cwd(tmp.path(), Some("canvas-abc/123")).unwrap();
        assert!(canvas_cwd.is_dir());
        assert_eq!(
            canvas_cwd,
            tmp.path().join("canvas-workspaces").join("canvas-abc_123")
        );
        assert_ne!(canvas_cwd, std::env::current_dir().unwrap());

        let fallback_cwd = ensure_default_terminal_cwd(tmp.path(), None).unwrap();
        assert!(fallback_cwd.is_dir());
        assert_eq!(fallback_cwd, tmp.path().join("workspaces").join("default"));
    }
}
