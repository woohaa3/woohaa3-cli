//! SDK 引擎回合：安装解析、统一 workspace、租约、状态机与真取消。
//!
//! 凭据只存在于内存中的 [`EngineEndpointConfig::api_key`]，经 [`SecretString`] 交给
//! 引擎适配层。本模块写入 rollout / SQLite / 日志的文本都会先过 [`Redactor`]。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use woohaa3_engines::{
    CancelSignal, EngineError, EngineMcpConfig, EngineRunHooks, EngineRunRequest, Redactor,
    SecretString, run_engine, validate_base_url,
};
use woohaa3_kernel::RuntimeKernel;
use woohaa3_pkg::{InstalledEngine, PackageManager, PackageStoreConfig, resolve_lock_path};
use woohaa3_protocol::{
    EngineEndpointConfig, EngineInstallOptions, EngineKind, NormalizedTurnEvent, TurnKind,
    TurnStatus, WorkspaceRunSpec,
};
use woohaa3_workspace::{
    CanvasWorkspaceManager, LeaseRequest, PrepareWorkspaceSpec,
};

/// 一个正在执行的回合。`process` 在引擎子进程启动后填入，供 `turn.cancel` 强杀进程组。
pub struct ActiveTurn {
    pub handle: JoinHandle<()>,
    pub cancel: CancelSignal,
    pub process: Arc<StdMutex<Option<woohaa3_proc::ProcessIdentity>>>,
}

pub type ActiveMap = Mutex<std::collections::HashMap<String, ActiveTurn>>;

struct EngineSpec {
    engine: EngineKind,
    endpoint: EngineEndpointConfig,
    install: EngineInstallOptions,
    workspace: WorkspaceRunSpec,
    prompt: String,
}

struct ResolvedBinary {
    binary_path: PathBuf,
    node_bin: Option<PathBuf>,
    native_node_path: Option<PathBuf>,
    /// 持有到 `run_engine` 返回，避免安装租约提前释放。
    _installed: Option<InstalledEngine>,
}

struct WorkspaceLeaseGuard {
    manager: CanvasWorkspaceManager,
    lease_id: String,
}

impl Drop for WorkspaceLeaseGuard {
    fn drop(&mut self) {
        let _ = self.manager.release_lease(&self.lease_id);
    }
}

fn invalid(msg: impl Into<String>) -> (i32, String) {
    (-32602, msg.into())
}

fn internal<E: ToString>(err: E) -> (i32, String) {
    (-32603, err.to_string())
}

fn store(kernel: &RuntimeKernel) -> Result<&woohaa3_kernel::StateStore, (i32, String)> {
    kernel
        .state_store()
        .ok_or_else(|| (-32603, "kernel is not opened".to_owned()))
}

pub fn turn_view(turn: &woohaa3_kernel::AgentTurn) -> Value {
    json!({
        "turn_id": turn.turn_id,
        "session_id": turn.session_id,
        "kind": turn.kind.as_str(),
        "status": turn.status.as_str(),
        "boot_id": turn.boot_id,
        "last_cursor": turn.last_cursor,
        "prepared_hash": turn.prepared_hash,
        "updated_at": turn.updated_at,
    })
}

pub fn query_turn(kernel: &RuntimeKernel, params: &Value) -> Result<Value, (i32, String)> {
    let turn_id = params
        .get("turn_id")
        .or_else(|| params.get("turnId"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| invalid("turn_id is required"))?;
    match store(kernel)?.turn(turn_id).map_err(internal)? {
        Some(turn) => Ok(turn_view(&turn)),
        None => Ok(Value::Null),
    }
}

fn non_empty<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

/// 在创建目录、下载包或写库之前校验引擎请求。
fn parse_engine_spec(params: &Value) -> Result<Option<EngineSpec>, (i32, String)> {
    let Some(raw) = non_empty(params, "engine") else {
        return Ok(None);
    };
    let engine = EngineKind::from_wire(raw)
        .ok_or_else(|| invalid(format!("unknown engine `{raw}`, expected codex|claude|dsh|opencode")))?;
    let endpoint_value = params.get("endpoint").cloned().unwrap_or(Value::Null);
    let endpoint: EngineEndpointConfig = serde_json::from_value(endpoint_value).map_err(|err| {
        invalid(format!("endpoint is invalid: {err}"))
    })?;
    validate_base_url(&endpoint.base_url).map_err(|err| invalid(err.to_string()))?;
    if endpoint.model.trim().is_empty() {
        return Err(invalid("model is required"));
    }
    if endpoint.api_key.trim().is_empty() {
        return Err(invalid("api_key is required"));
    }
    let prompt = params
        .get("prompt")
        .and_then(Value::as_str)
        .or_else(|| params.get("input").and_then(Value::as_str))
        .unwrap_or("")
        .trim()
        .to_owned();
    if prompt.is_empty() {
        return Err(invalid("prompt is required"));
    }
    let install = match params.get("install") {
        Some(value) if !value.is_null() => serde_json::from_value(value.clone())
            .map_err(|err| invalid(format!("install is invalid: {err}")))?,
        _ => EngineInstallOptions::default(),
    };
    let workspace = match params.get("workspace") {
        Some(value) if !value.is_null() => serde_json::from_value(value.clone())
            .map_err(|err| invalid(format!("workspace is invalid: {err}")))?,
        _ => WorkspaceRunSpec::default(),
    };
    Ok(Some(EngineSpec {
        engine,
        endpoint,
        install,
        workspace,
        prompt,
    }))
}

fn scrub(secrets: &[String], text: &str) -> String {
    Redactor::new(secrets.iter().cloned()).redact(text)
}

fn fail_turn(
    kernel: &RuntimeKernel,
    session: &str,
    turn: &str,
    kind: TurnKind,
    prepared_hash: Option<&str>,
    secrets: &[String],
    message: &str,
) {
    let message = scrub(secrets, message);
    let _ = store(kernel).and_then(|store| {
        store
            .upsert_turn(
                turn,
                session,
                kind,
                TurnStatus::Failed,
                &kernel.boot_id,
                prepared_hash,
            )
            .map_err(internal)
    });
    let _ = kernel.append_event(
        session,
        turn,
        "failed",
        json!({"error": message, "code": "engine_failed"}).to_string(),
    );
}

fn mark_status(
    kernel: &RuntimeKernel,
    session: &str,
    turn: &str,
    kind: TurnKind,
    status: TurnStatus,
    prepared_hash: Option<&str>,
) -> Result<(), (i32, String)> {
    store(kernel)?
        .upsert_turn(
            turn,
            session,
            kind,
            status,
            &kernel.boot_id,
            prepared_hash,
        )
        .map_err(internal)
}

pub fn open_package_manager(
    state_dir: &Path,
    lock_path: Option<&Path>,
    pkg_dir: Option<&Path>,
) -> Result<PackageManager, String> {
    let resolved = if let Some(explicit) = lock_path {
        if !explicit.is_file() {
            return Err(format!(
                "lockfile not found: {}",
                explicit.display()
            ));
        }
        explicit.to_path_buf()
    } else {
        resolve_lock_path(None, state_dir).ok_or_else(|| {
            format!(
                "runtime npm lockfile not found (set --lock or place runtime-npm-lock.json under {})",
                state_dir.display()
            )
        })?
    };
    let lock = woohaa3_pkg::RuntimeNpmLock::from_path(&resolved).map_err(|err| err.to_string())?;
    let data_dir = pkg_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("packages"));
    PackageManager::new(
        PackageStoreConfig {
            data_dir,
            npm_lock_path: Some(resolved),
        },
        lock,
    )
    .map_err(|err| err.to_string())
}

/// 兼容旧的“锁文件缺失则使用空锁”行为，供 `pkg status|list` 在未安装时仍可回答。
pub fn open_package_manager_lenient(
    state_dir: &Path,
    lock_path: Option<&Path>,
    pkg_dir: Option<&Path>,
) -> Result<PackageManager, String> {
    if lock_path.is_some() || resolve_lock_path(lock_path, state_dir).is_some() {
        return open_package_manager(state_dir, lock_path, pkg_dir);
    }
    let data_dir = pkg_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("packages"));
    PackageManager::new(
        PackageStoreConfig {
            data_dir,
            npm_lock_path: Some(state_dir.join("runtime-npm-lock.json")),
        },
        woohaa3_pkg::RuntimeNpmLock {
            schema_version: 1,
            kind: Some("runtime".into()),
            registry: woohaa3_pkg::RegistryConfig {
                default: "https://registry.npmjs.org".into(),
                mirrors: vec![],
            },
            node: woohaa3_pkg::NodeConfig {
                version: "unknown".into(),
            },
            platforms: vec![],
            engines: std::collections::HashMap::new(),
        },
    )
    .map_err(|err| err.to_string())
}

pub async fn pkg_ensure(kernel: &RuntimeKernel, params: &Value) -> Result<Value, (i32, String)> {
    let id = non_empty(params, "id").ok_or_else(|| invalid("id is required"))?;
    if EngineKind::from_wire(id).is_none() {
        return Err(invalid(format!(
            "unknown engine `{id}`, expected codex|claude|dsh|opencode"
        )));
    }
    let auto_install = params
        .get("auto_install")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let lock_path = params
        .get("lock_path")
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let pkg_dir = params
        .get("pkg_dir")
        .and_then(Value::as_str)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let manager = open_package_manager(
        &kernel.state_dir,
        lock_path.as_deref(),
        pkg_dir.as_deref(),
    )
    .map_err(internal)?;
    let installed = manager
        .ensure_engine(id, auto_install, |_, _| {})
        .await
        .map_err(internal)?;
    let value = json!({
        "id": installed.id,
        "version": installed.version,
        "kind": installed.kind,
        "entry": installed.entry,
        "native_node_path": installed.native_node_path,
    });
    drop(installed);
    Ok(value)
}

fn current_cli_bin() -> String {
    std::env::current_exe()
        .ok()
        .map(|path| path.to_string_lossy().into_owned())
        .filter(|path| !path.trim().is_empty())
        .unwrap_or_else(|| "woohaa3-cli".to_owned())
}

fn text_or<'a>(explicit: &'a Option<String>, fallback: &'a str) -> &'a str {
    explicit
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(fallback)
}

fn align_workspace(
    spec: &WorkspaceRunSpec,
    turn_id: &str,
    ws_root: &Path,
) -> Result<PrepareWorkspaceSpec, (i32, String)> {
    let owner = text_or(&spec.owner, "default").to_owned();
    let canvas_id = text_or(&spec.canvas_id, "default").to_owned();
    let manager = CanvasWorkspaceManager::new(ws_root);
    let layout = manager.layout(owner.clone(), canvas_id.clone()).map_err(internal)?;
    let existing = woohaa3_workspace::manifest::read_manifest(&layout.manifest_path())
        .map_err(internal)?;
    let existing = existing.as_ref();

    let request_id = spec
        .request_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.map(|manifest| manifest.request_id.clone()))
        .unwrap_or_else(|| turn_id.to_owned());
    let run_key = spec
        .run_key
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.map(|manifest| manifest.run_key.clone()))
        .unwrap_or_else(|| "default".to_owned());
    let generation = spec
        .generation
        .or_else(|| existing.map(|manifest| manifest.generation))
        .unwrap_or(1);
    let prepared_hash = spec
        .prepared_hash
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .or_else(|| existing.map(|manifest| manifest.prepared_hash.clone()))
        .unwrap_or_else(|| "pending".to_owned());
    let tool_scope = if spec.tool_scope.is_empty() {
        existing
            .map(|manifest| manifest.tool_scope.clone())
            .unwrap_or_default()
    } else {
        spec.tool_scope.clone()
    };
    let role = text_or(&spec.role, "worker");
    let mut prepared = PrepareWorkspaceSpec::new(
        owner,
        canvas_id,
        run_key,
        request_id,
        generation,
        prepared_hash,
    )
    .with_role(role)
    .with_tool_scope(tool_scope)
    .with_cli_bin(current_cli_bin());
    if let Some(socket) = spec
        .turn_socket
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        prepared = prepared.with_turn_socket(socket);
    }
    Ok(prepared)
}

async fn resolve_binary(
    state_dir: &Path,
    engine: EngineKind,
    install: &EngineInstallOptions,
) -> Result<ResolvedBinary, String> {
    if let Some(explicit) = install
        .engine_bin
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
    {
        let path = PathBuf::from(explicit);
        if !path.is_file() {
            return Err(format!("engine binary not found: {}", path.display()));
        }
        let node_bin = install
            .node_bin
            .as_deref()
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from);
        return Ok(ResolvedBinary {
            binary_path: path,
            node_bin,
            native_node_path: None,
            _installed: None,
        });
    }

    if engine == EngineKind::Opencode {
        return Ok(ResolvedBinary {
            binary_path: PathBuf::new(),
            node_bin: None,
            native_node_path: None,
            _installed: None,
        });
    }

    let lock_path = install
        .lock_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let pkg_dir = install
        .pkg_dir
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from);
    let manager = open_package_manager(state_dir, lock_path.as_deref(), pkg_dir.as_deref())?;
    let installed = manager
        .ensure_engine(engine.as_str(), install.auto_install, |_, _| {})
        .await
        .map_err(|err| err.to_string())?;
    let node_bin = install
        .node_bin
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| installed.native_node_path.clone());
    Ok(ResolvedBinary {
        binary_path: installed.entry.clone(),
        native_node_path: installed.native_node_path.clone(),
        node_bin,
        _installed: Some(installed),
    })
}

fn mcp_config(endpoint: &EngineEndpointConfig) -> Option<EngineMcpConfig> {
    let mcp = endpoint.mcp.as_ref()?;
    let bearer = mcp
        .bearer_token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(SecretString::new);
    Some(EngineMcpConfig {
        name: mcp.name.clone(),
        url: mcp.url.clone(),
        bearer_token: bearer,
    })
}

fn workspace_env(prepared: &woohaa3_workspace::PreparedWorkspace) -> Vec<(String, String)> {
    let manifest = &prepared.manifest;
    let mut env = vec![
        (
            "WOOHAA3_WORKSPACE_ROOT".to_owned(),
            prepared.canvas_root().display().to_string(),
        ),
        (
            "WOOHAA3_MANIFEST".to_owned(),
            prepared.manifest_path.display().to_string(),
        ),
        ("WOOHAA3_OWNER".to_owned(), manifest.owner.clone()),
        ("WOOHAA3_CANVAS_ID".to_owned(), manifest.canvas_id.clone()),
        ("WOOHAA3_RUN_KEY".to_owned(), manifest.run_key.clone()),
        ("WOOHAA3_REQUEST_ID".to_owned(), manifest.request_id.clone()),
        (
            "WOOHAA3_GENERATION".to_owned(),
            manifest.generation.to_string(),
        ),
        (
            "WOOHAA3_PREPARED_HASH".to_owned(),
            manifest.prepared_hash.clone(),
        ),
        (
            "WOOHAA3_TOOL_SCOPE".to_owned(),
            manifest.tool_scope.join(":"),
        ),
    ];
    if let Some(socket) = manifest
        .turn_socket
        .as_deref()
        .filter(|socket| !socket.is_empty())
    {
        env.push(("WOOHAA3_TURN_SOCKET".to_owned(), socket.to_owned()));
    }
    env
}

fn secret_candidates(endpoint: &EngineEndpointConfig) -> Vec<String> {
    let mut secrets = vec![endpoint.api_key.clone()];
    if let Some(token) = endpoint
        .mcp
        .as_ref()
        .and_then(|mcp| mcp.bearer_token.clone())
    {
        secrets.push(token);
    }
    secrets
}

async fn drive_engine(
    kernel: Arc<RuntimeKernel>,
    spec: EngineSpec,
    session: String,
    turn: String,
    kind: TurnKind,
    cancel: CancelSignal,
    process: Arc<StdMutex<Option<woohaa3_proc::ProcessIdentity>>>,
) {
    let secrets = secret_candidates(&spec.endpoint);
    let prepared_hash = spec.workspace.prepared_hash.clone();
    let hash_ref = prepared_hash.as_deref();

    if cancel.is_cancelled() {
        let _ = mark_status(
            &kernel,
            &session,
            &turn,
            kind,
            TurnStatus::Cancelled,
            hash_ref,
        );
        let _ = kernel.append_event(&session, &turn, "cancelled", json!({"reason":"cancelled"}).to_string());
        return;
    }

    let _ = mark_status(
        &kernel,
        &session,
        &turn,
        kind,
        TurnStatus::Running,
        hash_ref,
    );

    let resolved = match resolve_binary(&kernel.state_dir, spec.engine, &spec.install).await {
        Ok(resolved) => resolved,
        Err(error) => {
            fail_turn(
                &kernel,
                &session,
                &turn,
                kind,
                hash_ref,
                &secrets,
                &error,
            );
            return;
        }
    };

    let ws_root = spec
        .workspace
        .root
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| kernel.state_dir.join("workspace"));
    let prepare_spec = match align_workspace(&spec.workspace, &turn, &ws_root) {
        Ok(spec) => spec,
        Err((_, error)) => {
            fail_turn(&kernel, &session, &turn, kind, hash_ref, &secrets, &error);
            return;
        }
    };
    let manager = CanvasWorkspaceManager::new(&ws_root);
    let prepared = match manager.prepare_run_workspace(prepare_spec) {
        Ok(prepared) => prepared,
        Err(error) => {
            fail_turn(
                &kernel,
                &session,
                &turn,
                kind,
                hash_ref,
                &secrets,
                &error.to_string(),
            );
            return;
        }
    };
    let hash = prepared.manifest.prepared_hash.clone();
    let _ = mark_status(
        &kernel,
        &session,
        &turn,
        kind,
        TurnStatus::Running,
        Some(hash.as_str()),
    );

    let lease = match manager.acquire_lease(
        LeaseRequest::new(
            prepared.manifest.owner.clone(),
            prepared.manifest.canvas_id.clone(),
            prepared.manifest.run_key.clone(),
            prepared.manifest.generation,
        )
        .with_holder(format!("turn:{turn}")),
    ) {
        Ok(lease) => lease,
        Err(error) => {
            fail_turn(
                &kernel,
                &session,
                &turn,
                kind,
                Some(hash.as_str()),
                &secrets,
                &error.to_string(),
            );
            return;
        }
    };
    let _lease_guard = WorkspaceLeaseGuard {
        manager: manager.clone(),
        lease_id: lease.lease_id.clone(),
    };

    let emitted_terminal = Arc::new(AtomicBool::new(false));
    let terminal_flag = Arc::clone(&emitted_terminal);
    let event_kernel = Arc::clone(&kernel);
    let event_session = session.clone();
    let event_turn = turn.clone();
    let event_secrets = secrets.clone();
    let on_event = Arc::new(move |event: NormalizedTurnEvent| {
        if matches!(
            event,
            NormalizedTurnEvent::Completed { .. }
                | NormalizedTurnEvent::Failed { .. }
                | NormalizedTurnEvent::Cancelled { .. }
        ) {
            terminal_flag.store(true, Ordering::SeqCst);
        }
        let payload = event
            .to_payload_json()
            .unwrap_or_else(|_| "{\"type\":\"failed\",\"code\":\"encode\",\"message\":\"event encode failed\"}".to_owned());
        let payload = scrub(&event_secrets, &payload);
        let _ = event_kernel.append_event(&event_session, &event_turn, event.event_type(), payload);
    });
    let spawn_slot = Arc::clone(&process);
    let on_spawn = Arc::new(move |identity: woohaa3_proc::ProcessIdentity| {
        if let Ok(mut slot) = spawn_slot.lock() {
            *slot = Some(identity);
        }
    });
    let hooks = EngineRunHooks {
        on_event,
        on_spawn: Some(on_spawn),
        cancel: cancel.clone(),
    };
    let binary_path = resolved.binary_path.clone();
    let node_bin = resolved.node_bin.clone();
    let native_node_path = resolved.native_node_path.clone();
    let request = EngineRunRequest {
        turn_id: turn.clone(),
        session_id: session.clone(),
        engine: spec.engine,
        base_url: spec.endpoint.base_url.clone(),
        api_key: SecretString::new(spec.endpoint.api_key.clone()),
        model: spec.endpoint.model.clone(),
        wire_api: spec.endpoint.wire_api,
        reasoning_effort: spec.endpoint.reasoning_effort.clone(),
        mcp: mcp_config(&spec.endpoint),
        prompt: spec.prompt.clone(),
        binary_path,
        node_bin,
        native_node_path,
        state_dir: kernel.state_dir.clone(),
        workspace_dir: prepared.canvas_root().to_path_buf(),
        workspace_bin_dir: prepared.layout.canvas_bin_dir(),
        workspace_env: workspace_env(&prepared),
    };

    match run_engine(request, hooks).await {
        Ok(outcome) => {
            let _ = mark_status(
                &kernel,
                &session,
                &turn,
                kind,
                TurnStatus::Succeeded,
                Some(hash.as_str()),
            );
            if !emitted_terminal.load(Ordering::SeqCst) {
                let payload = scrub(
                    &secrets,
                    &json!({
                        "type": "completed",
                        "final_text": outcome.final_text,
                        "native_session_id": outcome.native_session_id,
                        "exit_code": outcome.exit_code,
                    })
                    .to_string(),
                );
                let _ = kernel.append_event(&session, &turn, "completed", payload);
            }
        }
        Err(EngineError::Cancelled) => {
            let _ = mark_status(
                &kernel,
                &session,
                &turn,
                kind,
                TurnStatus::Cancelled,
                Some(hash.as_str()),
            );
            if !emitted_terminal.load(Ordering::SeqCst) {
                let _ = kernel.append_event(
                    &session,
                    &turn,
                    "cancelled",
                    json!({"type":"cancelled","reason":"cancelled"}).to_string(),
                );
            }
        }
        Err(error) => {
            let _ = mark_status(
                &kernel,
                &session,
                &turn,
                kind,
                TurnStatus::Failed,
                Some(hash.as_str()),
            );
            if !emitted_terminal.load(Ordering::SeqCst) {
                fail_turn(
                    &kernel,
                    &session,
                    &turn,
                    kind,
                    Some(hash.as_str()),
                    &secrets,
                    &error.to_string(),
                );
            }
        }
    }
    drop(resolved);
    drop(_lease_guard);
}

async fn drive_executor(
    kernel: Arc<RuntimeKernel>,
    runtime_herdr: Arc<Mutex<Option<woohaa3_herdr::EmbeddedHerdrDriver>>>,
    state_dir: PathBuf,
    session: String,
    turn: String,
    kind: TurnKind,
    executor: String,
    input: Value,
    argv: Vec<String>,
    cancel: CancelSignal,
) {
    if cancel.is_cancelled() {
        let _ = mark_status(
            &kernel,
            &session,
            &turn,
            kind,
            TurnStatus::Cancelled,
            None,
        );
        let _ = kernel.append_event(&session, &turn, "cancelled", "{}");
        return;
    }
    let _ = mark_status(&kernel, &session, &turn, kind, TurnStatus::Running, None);
    let outcome = if executor == "echo" {
        Ok(json!({"output": input}))
    } else if executor == "process" {
        let mut command = if argv.is_empty() {
            tokio::process::Command::new("true")
        } else {
            let mut command = tokio::process::Command::new(&argv[0]);
            command.args(&argv[1..]);
            command
        };
        match command.output().await {
            Ok(output) => Ok(json!({
                "status": output.status.code(),
                "stdout": String::from_utf8_lossy(&output.stdout),
                "stderr": String::from_utf8_lossy(&output.stderr),
            })),
            Err(error) => Err(error.to_string()),
        }
    } else if executor == "herdr" {
        let mut driver = runtime_herdr.lock().await;
        if driver.is_none() {
            *driver = woohaa3_herdr::EmbeddedHerdrDriver::new(state_dir.join("herdr")).ok();
        }
        match driver.as_ref() {
            Some(driver) => {
                let command = if argv.is_empty() {
                    vec!["sh".to_owned(), "-lc".to_owned(), input.to_string()]
                } else {
                    argv
                };
                let spec = woohaa3_herdr::SessionSpawnSpec {
                    argv: command,
                    cwd: state_dir,
                    session_name: turn.clone(),
                };
                match driver.start_session(spec).await {
                    Ok(handle) => Ok(json!({"session_id": handle.id})),
                    Err(error) => Err(error.to_string()),
                }
            }
            None => Err("herdr-core executable is unavailable".to_owned()),
        }
    } else {
        Err(format!("unsupported executor: {executor}"))
    };

    if cancel.is_cancelled() {
        let _ = mark_status(
            &kernel,
            &session,
            &turn,
            kind,
            TurnStatus::Cancelled,
            None,
        );
        let _ = kernel.append_event(&session, &turn, "cancelled", "{}");
        return;
    }
    match outcome {
        Ok(value) => {
            let _ = mark_status(
                &kernel,
                &session,
                &turn,
                kind,
                TurnStatus::Succeeded,
                None,
            );
            let _ = kernel.append_event(&session, &turn, "completed", value.to_string());
        }
        Err(error) => {
            let _ = mark_status(&kernel, &session, &turn, kind, TurnStatus::Failed, None);
            let _ = kernel.append_event(
                &session,
                &turn,
                "failed",
                json!({"error": error}).to_string(),
            );
        }
    }
}

pub async fn run_turn(
    kernel: Arc<RuntimeKernel>,
    active: Arc<ActiveMap>,
    herdr: Arc<Mutex<Option<woohaa3_herdr::EmbeddedHerdrDriver>>>,
    params: Value,
) -> Result<Value, (i32, String)> {
    let session = params
        .get("session_id")
        .or_else(|| params.get("sessionId"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .unwrap_or("default")
        .to_owned();
    let turn = params
        .get("turn_id")
        .or_else(|| params.get("turnId"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let kind = if params.get("kind").and_then(Value::as_str) == Some("generation") {
        TurnKind::Generation
    } else {
        TurnKind::Agent
    };

    {
        let inflight = active.lock().await.contains_key(&turn);
        if let Some(existing) = store(&kernel)?.turn(&turn).map_err(internal)? {
            if existing.status.is_terminal() || inflight {
                return Ok(json!({
                    "turn_id": existing.turn_id,
                    "session_id": existing.session_id,
                    "status": existing.status.as_str(),
                    "idempotent": true,
                }));
            }
        }
    }

    let engine = parse_engine_spec(&params)?;
    let executor = params
        .get("executor")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .unwrap_or("echo")
        .to_owned();
    let prepared_hash = engine
        .as_ref()
        .and_then(|spec| spec.workspace.prepared_hash.clone());

    store(&kernel)?
        .upsert_turn(
            &turn,
            &session,
            kind,
            TurnStatus::Queued,
            &kernel.boot_id,
            prepared_hash.as_deref(),
        )
        .map_err(internal)?;

    let accepted = if let Some(spec) = engine.as_ref() {
        json!({"engine": spec.engine.as_str(), "model": spec.endpoint.model})
    } else {
        json!({"executor": executor})
    };
    kernel
        .append_event(&session, &turn, "accepted", accepted.to_string())
        .map_err(internal)?;

    let cancel = CancelSignal::new();
    let process = Arc::new(StdMutex::new(None));
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let task_kernel = Arc::clone(&kernel);
    let task_active = Arc::clone(&active);
    let task_turn = turn.clone();
    let task_session = session.clone();
    let task_cancel = cancel.clone();
    let task_process = Arc::clone(&process);
    let handle = tokio::spawn(async move {
        let _ = ready_rx.await;
        if let Some(spec) = engine {
            drive_engine(
                task_kernel.clone(),
                spec,
                task_session,
                task_turn.clone(),
                kind,
                task_cancel,
                task_process,
            )
            .await;
        } else {
            let input = params
                .get("input")
                .cloned()
                .or_else(|| params.get("prompt").cloned())
                .unwrap_or(Value::Null);
            let argv = params
                .get("argv")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            drive_executor(
                task_kernel.clone(),
                herdr,
                task_kernel.state_dir.clone(),
                task_session,
                task_turn.clone(),
                kind,
                executor,
                input,
                argv,
                task_cancel,
            )
            .await;
        }
        task_active.lock().await.remove(&task_turn);
    });
    active.lock().await.insert(
        turn.clone(),
        ActiveTurn {
            handle,
            cancel,
            process,
        },
    );
    let _ = ready_tx.send(());
    Ok(json!({"turn_id": turn, "session_id": session, "status": "queued"}))
}

pub async fn cancel_turn(
    kernel: &RuntimeKernel,
    active: &ActiveMap,
    params: &Value,
) -> Result<Value, (i32, String)> {
    let turn_id = non_empty(params, "turn_id")
        .or_else(|| non_empty(params, "turnId"))
        .ok_or_else(|| invalid("turn_id is required"))?;
    let session = params
        .get("session_id")
        .or_else(|| params.get("sessionId"))
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .unwrap_or("default");
    let removed = active.lock().await.remove(turn_id);
    let Some(active_turn) = removed else {
        return Ok(json!({"turn_id": turn_id, "cancelled": false}));
    };
    active_turn.cancel.cancel();
    let pgid = active_turn
        .process
        .lock()
        .ok()
        .and_then(|slot| slot.as_ref().map(|identity| identity.pgid))
        .filter(|pgid| *pgid > 0);
    if let Some(pgid) = pgid {
        let _ = tokio::task::spawn_blocking(move || {
            woohaa3_proc::terminate_process_group(pgid, Duration::from_millis(500))
        })
        .await;
    }
    let mut handle = active_turn.handle;
    tokio::select! {
        _ = &mut handle => {}
        _ = tokio::time::sleep(Duration::from_secs(3)) => {
            handle.abort();
            let _ = handle.await;
        }
    }
    if let Some(existing) = store(kernel)?.turn(turn_id).map_err(internal)? {
        if !existing.status.is_terminal() {
            let _ = store(kernel)?.upsert_turn(
                turn_id,
                session,
                existing.kind,
                TurnStatus::Cancelled,
                &kernel.boot_id,
                existing.prepared_hash.as_deref(),
            );
            let _ = kernel.append_event(session, turn_id, "cancelled", "{}");
        }
    } else {
        let _ = kernel.append_event(session, turn_id, "cancelled", "{}");
    }
    Ok(json!({"turn_id": turn_id, "cancelled": true}))
}

/// 供 CLI `--wait` 判断查询结果是否已进入终态。
pub fn status_is_terminal(value: &Value) -> bool {
    matches!(
        value.get("status").and_then(Value::as_str),
        Some("succeeded" | "failed" | "cancelled")
    )
}
