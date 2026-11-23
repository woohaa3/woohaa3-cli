mod canvas_cmd;
mod credentials_rpc;
mod engine_turn;
mod host_bridge;
mod ipc;
mod pkg_rpc;
mod proc_rpc;
mod terminal_rpc;
mod workspace_rpc;

use clap::{ArgAction, Args, Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::{self, BufRead},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    sync::{Mutex, Notify},
};
use uuid::Uuid;
use woohaa3_kernel::RuntimeKernel;
use woohaa3_pkg::PackageManager;
use woohaa3_protocol::{
    DaemonIdentityV2, EngineKind, JsonRpcError, JsonRpcRequest, JsonRpcResponse, RequestId,
    RpcErrorCode, TurnAdoptParams, TurnAdoptResult, TurnDrainParams, TurnDrainResult,
    TurnListParams, TurnListResult, TurnSummary, WireApi,
};
use woohaa3_provider_host::{ProviderHost, ProviderPluginDescriptor, scan_provider_plugins};
use woohaa3_workspace::{CanvasWorkspaceManager, PrepareWorkspaceSpec};

#[derive(Parser)]
#[command(name = "woohaa3-cli", version, about = "Woohaa3 runtime CLI")]
struct Cli {
    #[command(subcommand)]
    command: CommandLine,
}
#[derive(Subcommand)]
enum CommandLine {
    #[command(hide = true)]
    Hold {
        #[arg(long)]
        socket: PathBuf,
    },
    Serve(ServeArgs),
    Daemon(DaemonCommand),
    Agent(AgentCommand),
    Pkg(PkgCommand),
    Provider(ProviderCommand),
    Media(MediaCommand),
    Canvas(CanvasCommand),
}
#[derive(Args, Clone)]
struct RuntimeArgs {
    #[arg(long, global = true, default_value = ".woohaa3-state")]
    state: PathBuf,
    #[arg(long, global = true, default_value = "default")]
    workspace_key: String,
    #[arg(long = "ext-dir", global = true)]
    ext_dir: Vec<PathBuf>,
    #[arg(long = "canvas-workspace-root", global = true)]
    canvas_workspace_root: Option<PathBuf>,
    #[arg(long = "profile-key", global = true)]
    profile_key: Option<String>,
    #[arg(long = "protected-path", global = true)]
    protected_path: Vec<PathBuf>,
    #[arg(long = "host-bridge-identity", global = true)]
    host_bridge_identity: Option<PathBuf>,
}
#[derive(Args)]
struct ServeArgs {
    #[arg(long)]
    stdio: bool,
    #[command(flatten)]
    runtime: RuntimeArgs,
}
#[derive(Subcommand)]
enum DaemonAction {
    Start(RuntimeArgs),
    Status(RuntimeArgs),
    Stop(RuntimeArgs),
}
#[derive(Args)]
struct DaemonCommand {
    #[command(subcommand)]
    action: DaemonAction,
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
}
#[derive(Subcommand)]
enum AgentAction {
    Run(AgentRun),
    Events {
        session: String,
        turn: String,
        #[arg(long, default_value_t = 0)]
        since: u64,
    },
    Ls,
}
#[derive(Args)]
struct AgentCommand {
    #[command(subcommand)]
    action: AgentAction,
    #[command(flatten)]
    runtime: RuntimeArgs,
}
#[derive(Args)]
struct AgentRun {
    #[arg(long)]
    session: Option<String>,
    #[arg(long)]
    turn: Option<String>,
    #[arg(long, default_value = "echo")]
    executor: String,
    #[arg(long)]
    prompt: Option<String>,
    /// 指定后走 SDK 引擎路径，而不是 `--executor`。
    #[arg(long, value_parser = ["codex", "claude", "dsh", "opencode"])]
    engine: Option<String>,
    #[arg(long)]
    base_url: Option<String>,
    #[arg(long)]
    api_key: Option<String>,
    #[arg(long)]
    api_key_env: Option<String>,
    #[arg(long, action = ArgAction::SetTrue)]
    api_key_stdin: bool,
    #[arg(long)]
    model: Option<String>,
    #[arg(long, default_value = "responses")]
    wire_api: String,
    #[arg(long)]
    reasoning_effort: Option<String>,
    #[arg(long)]
    lock: Option<PathBuf>,
    #[arg(long)]
    pkg_dir: Option<PathBuf>,
    /// 未安装时自动安装。可写 `--auto-install=false`。默认开启。
    #[arg(
        long,
        action = ArgAction::Set,
        num_args = 0..=1,
        default_missing_value = "true",
        default_value_t = true
    )]
    auto_install: bool,
    #[arg(long, action = ArgAction::SetTrue)]
    no_auto_install: bool,
    #[arg(long)]
    engine_bin: Option<PathBuf>,
    #[arg(long)]
    node_bin: Option<PathBuf>,
    #[arg(long)]
    workspace_root: Option<PathBuf>,
    #[arg(long, default_value = "default")]
    owner: String,
    #[arg(long, default_value = "default")]
    canvas_id: String,
    #[arg(long)]
    request_id: Option<String>,
    #[arg(long)]
    run_key: Option<String>,
    #[arg(long, default_value = "worker")]
    role: String,
    #[arg(long)]
    tool_scope: Vec<String>,
    #[arg(long, action = ArgAction::SetTrue)]
    wait: bool,
    #[arg(long, action = ArgAction::SetTrue)]
    no_wait: bool,
    #[arg(trailing_var_arg = true)]
    argv: Vec<String>,
}
#[derive(Subcommand)]
enum PkgAction {
    Status { id: String },
    List,
    Install { id: String },
    Verify { id: String },
    Remove { id: String },
}
#[derive(Args)]
struct PkgCommand {
    #[command(subcommand)]
    action: PkgAction,
    #[command(flatten)]
    runtime: RuntimeArgs,
    /// 未传时解析 `WOOHAA3_RUNTIME_NPM_LOCK_FILE` 或 `<state>/runtime-npm-lock.json`。
    #[arg(long, global = true)]
    lock: Option<PathBuf>,
    /// 未传时使用 `<state>/packages`。
    #[arg(long, global = true)]
    pkg_dir: Option<PathBuf>,
}
#[derive(Subcommand)]
enum ProviderAction {
    List,
    Check { id: String },
    Reload,
    /// 列出已保存在加密金库中的 Provider 凭据（不含明文密钥）。
    Credentials {
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        provider_id: Option<String>,
    },
    /// 保存或更新一个 Provider 的地址与加密 API 密钥。
    Set {
        #[arg(long)]
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        provider_id: Option<String>,
        #[arg(long, default_value = "site")]
        scope: String,
        #[arg(long)]
        base_url: Option<String>,
        #[arg(long, default_value = "chat-completions")]
        protocol: String,
        #[arg(long)]
        default_model: Option<String>,
        #[arg(long)]
        api_key_env: Option<String>,
        #[arg(long, action = ArgAction::SetTrue)]
        api_key_stdin: bool,
        #[arg(long, action = ArgAction::SetTrue)]
        clear_api_key: bool,
    },
    /// 测试金库中指定 Provider 凭据连通性。
    Test {
        id: String,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        base_url: Option<String>,
    },
    /// 从加密金库移除并擦除指定 Provider 凭据。
    Remove { id: String },
}
#[derive(Args)]
struct ProviderCommand {
    #[command(subcommand)]
    action: ProviderAction,
    #[command(flatten)]
    runtime: RuntimeArgs,
}
#[derive(Subcommand)]
enum MediaAction {
    Catalog {
        provider: String,
        #[arg(default_value = "{}")]
        config: String,
    },
    Generate {
        provider: String,
        model: String,
        #[arg(default_value = "{}")]
        input: String,
    },
    Status {
        job: String,
    },
    Cancel {
        provider: String,
        operation: String,
    },
}
#[derive(Args)]
struct MediaCommand {
    #[command(subcommand)]
    action: MediaAction,
    #[command(flatten)]
    runtime: RuntimeArgs,
}
#[derive(Subcommand)]
enum CanvasAction {
    Context,
    Resource {
        path: Option<String>,
    },
    Operation {
        name: String,
        #[arg(default_value = "{}")]
        params: String,
    },
}
#[derive(Args)]
struct CanvasCommand {
    #[command(subcommand)]
    action: CanvasAction,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

struct AppState {
    kernel: Arc<RuntimeKernel>,
    providers: Arc<ProviderHost>,
    roots: Vec<PathBuf>,
    herdr: Arc<Mutex<Option<woohaa3_herdr::EmbeddedHerdrDriver>>>,
    active: Arc<engine_turn::ActiveMap>,
    workspaces: Option<Arc<woohaa3_workspace::service::CanvasWorkspacesService>>,
    procs: Arc<proc_rpc::ProcSupervisor>,
    pkg: Arc<pkg_rpc::PkgRpcController>,
    vault: Arc<woohaa3_secrets::CredentialVault>,
    terminals: Arc<terminal_rpc::TerminalManager>,
    host_bridge: Option<Arc<host_bridge::HostBridgeClient>>,
    workspace_key: String,
    auth_token: String,
    started_at: u64,
    runtime_version: String,
    runtime_build: String,
    shutting_down: AtomicBool,
    shutdown: Notify,
}

fn generate_auth_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn compute_runtime_build() -> String {
    if let Ok(over) = std::env::var("WOOHAA3_RUNTIME_BUILD")
        && !over.trim().is_empty()
    {
        return over.trim().to_owned();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Ok(bytes) = std::fs::read(&exe)
    {
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        return hex;
    }
    env!("CARGO_PKG_VERSION").to_owned()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn write_identity_file(state_dir: &Path, ident: &DaemonIdentityV2) -> Result<(), String> {
    let runtime_dir = state_dir.join("runtime");
    std::fs::create_dir_all(&runtime_dir).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&runtime_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let final_path = runtime_dir.join("identity.json");
    let tmp_path = runtime_dir.join(format!("identity.json.tmp.{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(ident).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        file.write_all(&bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp_path, &bytes).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&tmp_path, &final_path).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_identity_file(state_dir: &Path) -> Result<DaemonIdentityV2, String> {
    let bytes = std::fs::read(state_dir.join("runtime/identity.json"))
        .map_err(|e| e.to_string())?;
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
}

impl AppState {
    fn open(a: &RuntimeArgs) -> Result<Arc<Self>, String> {
        let kernel = RuntimeKernel::open(&a.state, &a.workspace_key).map_err(|e| e.to_string())?;
        let mut roots = a.ext_dir.clone();
        if roots.is_empty()
            && let Ok(raw_dirs) = std::env::var("WOOHAA3_EXTENSION_DIRS")
        {
            for item in raw_dirs.split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    roots.push(PathBuf::from(trimmed));
                }
            }
        }
        let ds = if roots.is_empty() {
            vec![]
        } else {
            scan_provider_plugins(&roots).map_err(|e| e.to_string())?
        };
        let auth_token = std::env::var("WOOHAA3_DAEMON_TOKEN")
            .ok()
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(generate_auth_token);
        let canvas_workspace_root = a.canvas_workspace_root.clone().or_else(|| {
            std::env::var_os("WOOHAA3_CANVAS_WORKSPACE_ROOT")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let workspaces = match canvas_workspace_root {
            Some(default_root) => {
                let profile_key = a
                    .profile_key
                    .clone()
                    .or_else(|| std::env::var("WOOHAA3_PROFILE_KEY").ok())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| a.workspace_key.clone());
                let svc = woohaa3_workspace::service::CanvasWorkspacesService::open(
                    woohaa3_workspace::service::CanvasWorkspacesOptions {
                        state_dir: a.state.clone(),
                        default_root,
                        profile_key,
                        protected_paths: a.protected_path.clone(),
                    },
                )
                .map_err(|e| e.message)?;
                Some(Arc::new(svc))
            }
            None => None,
        };
        let state_store = kernel
            .state_store()
            .ok_or_else(|| "kernel state store unavailable".to_owned())?
            .clone();
        let procs = Arc::new(proc_rpc::ProcSupervisor::with_stdio_dir(
            state_store,
            kernel.boot_id.clone(),
            a.state.join("stdio"),
        ));
        let pkg = Arc::new(pkg_rpc::PkgRpcController::new(a.state.clone(), None, None));
        let vault = Arc::new(
            woohaa3_secrets::CredentialVault::open(&a.state).map_err(|e| e.to_string())?,
        );
        let terminals = Arc::new(
            terminal_rpc::TerminalManager::new(a.state.clone())
                .with_pkg(pkg.clone())
                .with_vault(vault.clone()),
        );
        let host_bridge_identity = a.host_bridge_identity.clone().or_else(|| {
            std::env::var_os("WOOHAA3_HOST_BRIDGE_IDENTITY")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        });
        let host_bridge = host_bridge_identity
            .as_deref()
            .and_then(|p| {
                host_bridge::HostBridgeConfig::from_identity_file(p, &a.workspace_key, None).ok()
            })
            .or_else(host_bridge::HostBridgeConfig::from_env)
            .or_else(|| {
                let fallback = a.state.join("runtime/host-bridge.json");
                fallback.is_file().then_some(fallback).and_then(|p| {
                    host_bridge::HostBridgeConfig::from_identity_file(&p, &a.workspace_key, None)
                        .ok()
                })
            })
            .map(|cfg| Arc::new(host_bridge::HostBridgeClient::new(cfg)));
        Ok(Arc::new(Self {
            kernel: Arc::new(kernel),
            providers: Arc::new(ProviderHost::new(ds)),
            roots,
            herdr: Arc::new(Mutex::new(None)),
            active: Arc::new(Mutex::new(HashMap::new())),
            workspaces,
            procs,
            pkg,
            vault,
            terminals,
            host_bridge,
            workspace_key: a.workspace_key.clone(),
            auth_token,
            started_at: woohaa3_kernel::now_ms(),
            runtime_version: env!("CARGO_PKG_VERSION").to_owned(),
            runtime_build: compute_runtime_build(),
            shutting_down: AtomicBool::new(false),
            shutdown: Notify::new(),
        }))
    }
    async fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        for (_, turn) in self.active.lock().await.drain() {
            turn.cancel.cancel();
            turn.handle.abort();
        }
        self.procs.shutdown_all().await;
        if let Some(ws) = self.workspaces.as_ref() {
            ws.close().await;
        }
        if let Some(herdr) = self.herdr.lock().await.take() {
            let _ = herdr.shutdown().await;
        }
        self.terminals.shutdown().await;
        self.providers.shutdown_all().await;
        self.shutdown.notify_waiters();
    }
}
fn err(id: RequestId, code: i32, msg: impl Into<String>) -> JsonRpcResponse {
    JsonRpcResponse::failure(id, JsonRpcError::new(RpcErrorCode(code), msg))
}
fn good(id: RequestId, v: Value) -> JsonRpcResponse {
    JsonRpcResponse::success(id, v)
}
fn p(req: &JsonRpcRequest) -> Value {
    req.params.clone().unwrap_or_else(|| json!({}))
}
fn internal<E: ToString>(e: E) -> (i32, String) {
    (-32603, e.to_string())
}
fn need<'a>(p: &'a Value, k: &str) -> Result<&'a str, (i32, String)> {
    p.get(k)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or((-32602, format!("{k} is required")))
}

async fn route(s: Arc<AppState>, req: JsonRpcRequest, require_auth: bool) -> JsonRpcResponse {
    let id = req.id.clone();
    if let Err(e) = req.validate() {
        return err(id, -32600, e.to_string());
    }
    if require_auth {
        match req.token.as_deref() {
            Some(tok) if constant_time_eq(tok, &s.auth_token) => {}
            _ => {
                return JsonRpcResponse::failure(
                    id,
                    JsonRpcError::unauthorized("missing or invalid daemon token"),
                );
            }
        }
        match req.workspace_key.as_deref() {
            Some(wk) if wk == s.workspace_key => {}
            _ => {
                return JsonRpcResponse::failure(
                    id,
                    JsonRpcError::workspace_mismatch(format!(
                        "workspaceKey mismatch (expected `{}`)",
                        s.workspace_key
                    )),
                );
            }
        }
    } else {
        if let Some(tok) = req.token.as_deref()
            && !constant_time_eq(tok, &s.auth_token)
        {
            return JsonRpcResponse::failure(
                id,
                JsonRpcError::unauthorized("invalid daemon token"),
            );
        }
        if let Some(wk) = req.workspace_key.as_deref()
            && wk != s.workspace_key
        {
            return JsonRpcResponse::failure(
                id,
                JsonRpcError::workspace_mismatch(format!(
                    "workspaceKey mismatch (expected `{}`)",
                    s.workspace_key
                )),
            );
        }
    }
    let q = p(&req);
    let r = match req.method.as_str() {
        "runtime.ping" | "daemon.ping" => Ok(json!({
            "ok": true,
            "boot_id": s.kernel.boot_id,
            "workspaceKey": s.workspace_key,
            "runtimeVersion": s.runtime_version,
            "runtimeBuild": s.runtime_build,
        })),
        "runtime.status" | "daemon.health" => {
            let active_turns = s.active.lock().await.len();
            Ok(json!({
                "ok": true,
                "boot_id": s.kernel.boot_id,
                "state_dir": s.kernel.state_dir,
                "workspaceKey": s.workspace_key,
                "startedAt": s.started_at,
                "runtimeVersion": s.runtime_version,
                "runtimeBuild": s.runtime_build,
                "activeTurns": active_turns,
                "shutting_down": s.shutting_down.load(Ordering::SeqCst),
            }))
        }
        "runtime.shutdown" | "daemon.stop" => {
            s.shutdown().await;
            Ok(json!({"ok": true}))
        }
        "turn.run" => {
            engine_turn::run_turn(s.kernel.clone(), s.active.clone(), s.herdr.clone(), q).await
        }
        "turn.events" => events(&s, &q),
        "turn.query" => engine_turn::query_turn(&s.kernel, &q),
        "turn.cancel" => engine_turn::cancel_turn(&s.kernel, &s.active, &q).await,
        "turn.adopt" => turn_adopt(&s, &q),
        "turn.drain" => turn_drain(&s, &q).await,
        "turn.list" => turn_list(&s, &q),
        "pkg.ensure" => {
            if q.get("engine").is_some() && q.get("id").is_none() {
                engine_turn::pkg_ensure(&s.kernel, &q).await
            } else {
                pkg_rpc::dispatch_pkg_rpc(&s.pkg, "pkg.ensure", &q).await
            }
        }
        m if pkg_rpc::is_pkg_rpc_method(m) => pkg_rpc::dispatch_pkg_rpc(&s.pkg, m, &q).await,
        "workspace.prepare" => workspace(&s, &q),
        m if workspace_rpc::is_workspace_rpc_method(m) => {
            return match workspace_rpc::dispatch_workspace_rpc(s.workspaces.as_ref(), m, &q).await
            {
                Ok(v) => good(id, v),
                Err((c, msg, data)) => {
                    let mut rpc_err = JsonRpcError::new(RpcErrorCode(c), msg);
                    if let Some(d) = data {
                        rpc_err = rpc_err.with_data(d);
                    }
                    JsonRpcResponse::failure(id, rpc_err)
                }
            };
        }
        m if m.starts_with("proc.") => proc_rpc::dispatch_proc_rpc(&s.procs, m, &q).await,
        m if m.starts_with("terminal.") => {
            return match terminal_rpc::dispatch_terminal_rpc(&s.terminals, m, &q).await {
                Ok(v) => good(id, v),
                Err((c, msg, data)) => {
                    let mut rpc_err = JsonRpcError::new(RpcErrorCode(c), msg);
                    if let Some(d) = data {
                        rpc_err = rpc_err.with_data(d);
                    }
                    JsonRpcResponse::failure(id, rpc_err)
                }
            };
        }
        "canvas.context" | "canvas.resource" | "canvas.operation" => {
            let lease_id = q
                .get("leaseId")
                .or_else(|| q.get("lease_id"))
                .and_then(Value::as_str)
                .or_else(|| {
                    s.host_bridge
                        .as_deref()
                        .and_then(|b| b.config().lease_id.as_deref())
                });
            canvas_cmd::handle_turn_canvas_rpc(s.host_bridge.as_deref(), lease_id, &req.method, &q)
                .await
        }
        "provider.list" => provider_list(&s).await,
        "provider.reload" => provider_reload(&s).await,
        "provider.manifest" => provider_manifest(&s, &q).await,
        "provider.catalog" => provider_catalog(&s, &q).await,
        "provider.submit" => provider_submit(&s, &q).await,
        "provider.status" => provider_status(&s, &q).await,
        "provider.cancel" => provider_cancel(&s, &q).await,
        m if credentials_rpc::is_credentials_rpc_method(m) => {
            credentials_rpc::dispatch_credentials_rpc(&s.vault, m, &q).await
        }
        _ => Err((-32601, format!("method not found: {}", req.method))),
    };
    match r {
        Ok(v) => good(id, v),
        Err((c, m)) => err(id, c, m),
    }
}

fn turn_adopt(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let params: TurnAdoptParams =
        serde_json::from_value(q.clone()).map_err(|e| (-32602, e.to_string()))?;
    if params.turn_id.trim().is_empty() || params.owner_id.trim().is_empty() {
        return Err((-32602, "turn_id and owner_id are required".into()));
    }
    let store = s
        .kernel
        .state_store()
        .ok_or((-32603, "kernel is not opened".into()))?;
    let ttl_ms = params.ttl_ms.unwrap_or(30_000).max(1);
    let now = woohaa3_kernel::now_ms();
    let adopted = store
        .acquire_adoption_lease(&params.turn_id, &params.owner_id, now, ttl_ms)
        .map_err(internal)?;
    let lease = store.adoption_lease(&params.turn_id).map_err(internal)?;
    let turn = store.turn(&params.turn_id).map_err(internal)?;
    let result = TurnAdoptResult {
        adopted,
        turn_id: params.turn_id,
        owner_id: lease.as_ref().map(|(owner, _)| owner.clone()),
        lease_until_ms: lease.map(|(_, until)| until),
        status: turn.as_ref().map(|t| t.status),
        last_cursor: turn.map(|t| t.last_cursor),
    };
    serde_json::to_value(result).map_err(internal)
}

async fn turn_drain(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let params: TurnDrainParams =
        serde_json::from_value(q.clone()).map_err(|e| (-32602, e.to_string()))?;
    let store = s
        .kernel
        .state_store()
        .ok_or((-32603, "kernel is not opened".into()))?;
    let timeout = Duration::from_millis(params.timeout_ms.unwrap_or(15_000));
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(turn_id) = params.turn_id.as_deref() {
            let turn = store.turn(turn_id).map_err(internal)?;
            let active_in_mem = s.active.lock().await.contains_key(turn_id);
            let done = match &turn {
                Some(t) => t.status.is_terminal() && !active_in_mem,
                None => !active_in_mem,
            };
            if done || std::time::Instant::now() >= deadline {
                let remaining = s.active.lock().await.len();
                let res = TurnDrainResult {
                    drained: done,
                    turn_id: Some(turn_id.to_owned()),
                    status: turn.map(|t| t.status),
                    remaining_active: remaining,
                };
                return serde_json::to_value(res).map_err(internal);
            }
        } else {
            let active_mem = s.active.lock().await.len();
            let active_db = store.list_active_turns().map_err(internal)?.len();
            let remaining = active_mem.max(active_db);
            if remaining == 0 || std::time::Instant::now() >= deadline {
                let res = TurnDrainResult {
                    drained: remaining == 0,
                    turn_id: None,
                    status: None,
                    remaining_active: remaining,
                };
                return serde_json::to_value(res).map_err(internal);
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn turn_list(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let params: TurnListParams =
        serde_json::from_value(q.clone()).map_err(|e| (-32602, e.to_string()))?;
    let store = s
        .kernel
        .state_store()
        .ok_or((-32603, "kernel is not opened".into()))?;
    let rows = store
        .list_turns(params.session_id.as_deref(), params.status, params.limit)
        .map_err(internal)?;
    let turns = rows
        .into_iter()
        .map(|t| TurnSummary {
            turn_id: t.turn_id,
            session_id: t.session_id,
            kind: t.kind,
            status: t.status,
            boot_id: t.boot_id,
            last_cursor: t.last_cursor,
            prepared_hash: t.prepared_hash,
            created_at: t.created_at,
            updated_at: t.updated_at,
        })
        .collect();
    serde_json::to_value(TurnListResult { turns }).map_err(internal)
}
async fn run_turn(s: Arc<AppState>, q: Value) -> Result<Value, (i32, String)> {
    engine_turn::run_turn(s.kernel.clone(), s.active.clone(), s.herdr.clone(), q).await
}
fn events(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let tt = q
        .get("turn_id")
        .or_else(|| q.get("turnId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or((-32602, "turn_id is required".to_owned()))?;
    let looked_up_session = s
        .kernel
        .state_store()
        .and_then(|st| st.turn(tt).ok().flatten())
        .map(|t| t.session_id);
    let ss = q
        .get("session_id")
        .or_else(|| q.get("sessionId"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or(looked_up_session.as_deref())
        .unwrap_or("default");
    let since = q
        .get("since")
        .or_else(|| q.get("after"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let e = s
        .kernel
        .rollout_log()
        .ok_or((-32603, "kernel is not opened".into()))?
        .replay_since(ss, tt, since)
        .map_err(internal)?;
    let cursor = e.last().map(|ev| ev.cursor).unwrap_or(since);
    Ok(json!({"events": e, "cursor": cursor}))
}
fn workspace(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let spec: PrepareWorkspaceSpec =
        serde_json::from_value(q.clone()).map_err(|e| (-32602, e.to_string()))?;
    let m = CanvasWorkspaceManager::new(s.kernel.state_dir.join("workspace"));
    serde_json::to_value(m.prepare_run_workspace(spec).map_err(internal)?.manifest)
        .map_err(internal)
}
fn manager(state: &Path, lock: Option<&Path>, pkg_dir: Option<&Path>) -> Result<PackageManager, String> {
    engine_turn::open_package_manager_lenient(state, lock, pkg_dir)
}
fn desc(d: &ProviderPluginDescriptor) -> Value {
    let provider_id = d
        .config_prefix
        .strip_prefix("providers.")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| d.extension_id.strip_suffix("-provider").unwrap_or(&d.extension_id));
    json!({
        "extension_id": d.extension_id,
        "extensionId": d.extension_id,
        "provider_id": provider_id,
        "providerId": provider_id,
        "version": d.version,
        "runtime": format!("{:?}", d.runtime),
        "entry": d.entry,
        "revision": d.revision,
        "config_prefix": d.config_prefix,
        "configPrefix": d.config_prefix,
    })
}
async fn provider_list(s: &AppState) -> Result<Value, (i32, String)> {
    Ok(
        json!({"providers":scan_provider_plugins(&s.roots).map_err(internal)?.iter().map(desc).collect::<Vec<_>>() }),
    )
}
async fn provider_reload(s: &AppState) -> Result<Value, (i32, String)> {
    let d = s.providers.reload(&s.roots).await.map_err(internal)?;
    Ok(json!({"providers":d.iter().map(desc).collect::<Vec<_>>() }))
}
async fn provider_manifest(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    serde_json::to_value(
        s.providers
            .manifest(need(q, "provider")?)
            .await
            .map_err(internal)?,
    )
    .map_err(internal)
}
fn inject_provider_vault_config(
    s: &AppState,
    provider: &str,
    q: &Value,
) -> (Value, Vec<String>) {
    let mut cfg = q.get("config").cloned().unwrap_or_else(|| json!({}));
    let mut secrets = Vec::new();
    let Some(map) = cfg.as_object_mut() else {
        return (cfg, secrets);
    };
    let existing_key = map
        .get("apiKey")
        .or_else(|| map.get("api_key"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);
    if let Some(k) = existing_key.as_ref() {
        secrets.push(k.clone());
    }
    let has_base = map
        .get("baseUrl")
        .or_else(|| map.get("baseURL"))
        .and_then(Value::as_str)
        .is_some_and(|v| !v.trim().is_empty());

    let short = provider.strip_suffix("-provider").unwrap_or(provider);
    let lookup = q
        .get("credentialId")
        .or_else(|| q.get("serviceConnectionId"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(short);
    let provider_proto = format!("provider:{short}");
    if let Ok(Some((resolved, _, matched_url))) =
        s.vault
            .resolve_endpoint_and_secret(lookup, &[provider_proto.as_str(), "chat-completions"])
    {
        let secret = resolved.api_key().to_owned();
        if !secret.trim().is_empty() {
            secrets.push(secret.clone());
            if existing_key.is_none() {
                map.insert("apiKey".to_owned(), Value::String(secret));
            }
        }
        if !has_base
            && let Some(url) = matched_url
            && !url.trim().is_empty()
        {
            map.insert("baseUrl".to_owned(), Value::String(url));
        }
    }
    (cfg, secrets)
}

fn scrub_provider_err(err: impl std::fmt::Display, secrets: &[String]) -> (i32, String) {
    let mut msg = err.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            msg = msg.replace(secret, "[REDACTED]");
        }
    }
    (-32603, msg)
}

async fn provider_catalog(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let provider = need(q, "provider")?;
    let (config, secrets) = inject_provider_vault_config(s, provider, q);
    s.providers
        .catalog(provider, config)
        .await
        .map_err(|e| scrub_provider_err(e, &secrets))
}

async fn provider_submit(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let provider = need(q, "provider")?;
    let (config, secrets) = inject_provider_vault_config(s, provider, q);
    let req: woohaa3_protocol::ProviderSubmitRequest =
        serde_json::from_value(q.get("request").cloned().unwrap_or_else(|| q.clone()))
            .map_err(|e| (-32602, e.to_string()))?;
    let model_id = req.model.clone();
    let submitted = s
        .providers
        .submit(provider, config, req)
        .await
        .map_err(|e| scrub_provider_err(e, &secrets))?;
    let value = serde_json::to_value(&submitted).map_err(internal)?;
    if let (Some(store), Some(job_id)) = (
        s.kernel.state_store(),
        q.get("jobId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned),
    ) {
        let job = woohaa3_kernel::MediaJob {
            job_id,
            turn_id: submitted.turn_id.clone(),
            provider_id: provider.to_owned(),
            model_id,
            status: format!("{:?}", submitted.status).to_lowercase(),
            media_state: "submitted".to_owned(),
            upstream_operation_json: Some(value.to_string()),
            storage_key: None,
            artifact_path: None,
            checksum: None,
            media_type: None,
            size_bytes: None,
            error_json: None,
            updated_at: woohaa3_kernel::now_ms(),
        };
        let _ = store.upsert_media_job(&job);
    }
    Ok(value)
}

async fn provider_status(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let stored_job = q
        .get("jobId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .and_then(|job_id| s.kernel.state_store()?.media_job(job_id).ok().flatten());
    let provider = q
        .get("provider")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| stored_job.as_ref().map(|j| j.provider_id.clone()))
        .ok_or((-32602, "missing provider".to_owned()))?;
    let operation = q
        .get("operation")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            stored_job.as_ref().and_then(|j| {
                j.upstream_operation_json
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
                    .and_then(|v| {
                        v.get("external_job_id")
                            .or_else(|| v.get("turn_id"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .or_else(|| Some(j.turn_id.clone()))
            })
        })
        .ok_or((-32602, "missing operation".to_owned()))?;

    let (config, secrets) = inject_provider_vault_config(s, &provider, q);
    let d = s.kernel.state_dir.join("media-staging");
    tokio::fs::create_dir_all(&d).await.map_err(internal)?;
    let status = s
        .providers
        .status(&provider, config, &operation, &d)
        .await
        .map_err(|e| scrub_provider_err(e, &secrets))?;
    if let (Some(store), Some(mut job)) = (s.kernel.state_store(), stored_job) {
        job.status = format!("{:?}", status.status).to_lowercase();
        if let Some(first) = status.artifacts.first() {
            job.artifact_path = Some(first.path.clone());
            job.checksum = Some(first.checksum.clone());
            job.media_type = Some(first.media_type.clone());
            job.size_bytes = Some(first.size);
        }
        job.updated_at = woohaa3_kernel::now_ms();
        let _ = store.upsert_media_job(&job);
    }
    let mut value = serde_json::to_value(status).map_err(internal)?;
    if let Some(obj) = value.as_object_mut() {
        let dir_str = d.to_string_lossy().into_owned();
        obj.insert("staging_dir".to_owned(), Value::String(dir_str.clone()));
        obj.insert("stagingDir".to_owned(), Value::String(dir_str));
    }
    Ok(value)
}

async fn provider_cancel(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let provider = need(q, "provider")?;
    let operation = need(q, "operation")?;
    let (config, secrets) = inject_provider_vault_config(s, provider, q);
    let res = s
        .providers
        .cancel(provider, config, operation)
        .await
        .map_err(|e| scrub_provider_err(e, &secrets))?;
    if let Some(store) = s.kernel.state_store()
        && let Ok(Some(mut job)) = store.media_job_by_turn(operation)
    {
        job.status = "cancelled".to_owned();
        job.media_state = "cancelled".to_owned();
        job.updated_at = woohaa3_kernel::now_ms();
        let _ = store.upsert_media_job(&job);
    }
    Ok(res)
}

async fn stream<R: tokio::io::AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    s: Arc<AppState>,
    r: R,
    mut w: W,
    shutdown_on_eof: bool,
    require_auth: bool,
) -> io::Result<()> {
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let res = match serde_json::from_str::<JsonRpcRequest>(&line) {
            Ok(x) => route(s.clone(), x, require_auth).await,
            Err(e) => JsonRpcResponse::failure("0", JsonRpcError::parse_error(e.to_string())),
        };
        w.write_all(
            serde_json::to_string(&res)
                .map_err(io::Error::other)?
                .as_bytes(),
        )
        .await?;
        w.write_all(b"\n").await?;
        w.flush().await?;
        if s.shutting_down.load(Ordering::SeqCst) {
            break;
        }
    }
    if shutdown_on_eof {
        s.shutdown().await;
    }
    Ok(())
}
async fn socket_server(s: Arc<AppState>, l: ipc::IpcListener) -> io::Result<()> {
    loop {
        tokio::select! {
            _ = s.shutdown.notified() => break,
            _ = shutdown_signal() => { s.shutdown().await; break },
            a = l.accept() => {
                let st = a?;
                let ss = s.clone();
                tokio::spawn(async move {
                    let (r, w) = tokio::io::split(st);
                    let _ = stream(ss, r, w, false, true).await;
                });
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let _ = term.recv().await;
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
async fn socket_rpc(endpoint: &ipc::IpcEndpoint, r: JsonRpcRequest) -> Result<Value, String> {
    let mut s = ipc::IpcStream::connect(endpoint)
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(b"\n").await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;
    let mut l = String::new();
    BufReader::new(s)
        .read_line(&mut l)
        .await
        .map_err(|e| e.to_string())?;
    serde_json::from_str(l.trim()).map_err(|e| e.to_string())
}
async fn daemon(d: DaemonCommand) -> Result<(), String> {
    let a = match &d.action {
        DaemonAction::Start(a) | DaemonAction::Status(a) | DaemonAction::Stop(a) => a.clone(),
    };
    match d.action {
        DaemonAction::Start(_) => {
            // 先拿到 WriterLock，避免二次启动误删仍被存活 daemon 占用的 socket。
            let s = AppState::open(&a)?;
            let endpoint =
                ipc::resolve_daemon_endpoint(&a.state, &a.workspace_key, d.socket.as_deref());
            ipc::cleanup_stale_endpoint(&endpoint).map_err(|e| e.to_string())?;
            let listener = ipc::IpcListener::bind(&endpoint).map_err(|e| e.to_string())?;
            let ident = DaemonIdentityV2::new(
                &s.workspace_key,
                std::process::id(),
                ipc::endpoint_display(&endpoint),
                &s.auth_token,
                s.started_at,
                &s.runtime_version,
                &s.runtime_build,
                &s.kernel.boot_id,
                s.kernel.state_dir.to_string_lossy(),
            );
            write_identity_file(&a.state, &ident)?;
            let result = socket_server(s, listener).await.map_err(|e| e.to_string());
            let _ = ipc::cleanup_stale_endpoint(&endpoint);
            result
        }
        DaemonAction::Status(_) => {
            let ident = read_identity_file(&a.state)?;
            let endpoint = match d.socket.as_deref() {
                Some(override_sock) => {
                    ipc::resolve_daemon_endpoint(&a.state, &a.workspace_key, Some(override_sock))
                }
                None => ipc::endpoint_from_str(&ident.socket_path),
            };
            let req = JsonRpcRequest::new("status", "runtime.ping")
                .with_auth(&ident.token, &a.workspace_key);
            let r = socket_rpc(&endpoint, req).await?;
            println!("{}", json!({"identity": ident, "response": r}));
            Ok(())
        }
        DaemonAction::Stop(_) => {
            let ident = read_identity_file(&a.state)?;
            let endpoint = match d.socket.as_deref() {
                Some(override_sock) => {
                    ipc::resolve_daemon_endpoint(&a.state, &a.workspace_key, Some(override_sock))
                }
                None => ipc::endpoint_from_str(&ident.socket_path),
            };
            let req = JsonRpcRequest::new("stop", "runtime.shutdown")
                .with_auth(&ident.token, &a.workspace_key);
            println!("{}", socket_rpc(&endpoint, req).await?);
            Ok(())
        }
    }
}
fn out(v: impl Serialize) -> Result<(), String> {
    println!("{}", serde_json::to_string(&v).map_err(|e| e.to_string())?);
    Ok(())
}
fn should_wait(run: &AgentRun) -> bool {
    if run.no_wait {
        return false;
    }
    if run.wait {
        return true;
    }
    run.engine.is_some()
}

fn resolve_cli_api_key(run: &AgentRun) -> Result<Option<String>, String> {
    if run.api_key_stdin {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|err| err.to_string())?;
        return Ok(Some(line.trim().to_owned()));
    }
    if let Some(name) = run.api_key_env.as_deref().filter(|name| !name.is_empty()) {
        let value = std::env::var(name).map_err(|_| format!("environment variable {name} is unset"))?;
        return Ok(Some(value));
    }
    if let Some(key) = run.api_key.as_ref() {
        return Ok(Some(key.clone()));
    }
    Ok(None)
}

fn agent_run_params(run: &AgentRun) -> Result<Value, String> {
    if let Some(engine) = run.engine.as_deref() {
        if EngineKind::from_wire(engine).is_none() {
            return Err(format!(
                "unknown engine `{engine}`, expected codex|claude|dsh|opencode"
            ));
        }
        let base_url = run
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "--base-url is required when --engine is set".to_owned())?;
        let model = run
            .model
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "--model is required when --engine is set".to_owned())?;
        let prompt = run
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "--prompt is required when --engine is set".to_owned())?;
        let api_key = resolve_cli_api_key(run)?
            .filter(|key| !key.trim().is_empty())
            .ok_or_else(|| {
                "--api-key, --api-key-env, or --api-key-stdin is required when --engine is set"
                    .to_owned()
            })?;
        let wire_api: WireApi = run.wire_api.parse().map_err(|err: woohaa3_protocol::ParseWireApiError| err.to_string())?;
        let mut workspace = serde_json::Map::new();
        if let Some(root) = run.workspace_root.as_ref() {
            workspace.insert("root".into(), json!(root));
        }
        workspace.insert("owner".into(), json!(run.owner));
        workspace.insert("canvas_id".into(), json!(run.canvas_id));
        if let Some(request_id) = run.request_id.as_ref().filter(|id| !id.is_empty()) {
            workspace.insert("request_id".into(), json!(request_id));
        }
        if let Some(run_key) = run.run_key.as_ref().filter(|key| !key.is_empty()) {
            workspace.insert("run_key".into(), json!(run_key));
        }
        workspace.insert("role".into(), json!(run.role));
        if !run.tool_scope.is_empty() {
            workspace.insert("tool_scope".into(), json!(run.tool_scope));
        }
        return Ok(json!({
            "session_id": run.session,
            "turn_id": run.turn,
            "engine": engine,
            "prompt": prompt,
            "endpoint": {
                "base_url": base_url,
                "api_key": api_key,
                "model": model,
                "wire_api": wire_api.as_str(),
                "reasoning_effort": run.reasoning_effort,
            },
            "install": {
                "auto_install": run.auto_install && !run.no_auto_install,
                "lock_path": run.lock,
                "pkg_dir": run.pkg_dir,
                "engine_bin": run.engine_bin,
                "node_bin": run.node_bin,
            },
            "workspace": workspace,
        }));
    }
    Ok(json!({
        "session_id": run.session,
        "turn_id": run.turn,
        "executor": run.executor,
        "prompt": run.prompt,
        "argv": run.argv,
    }))
}

struct LiveDaemonClient {
    endpoint: ipc::IpcEndpoint,
    token: String,
    workspace_key: String,
}

async fn discover_live_daemon(state_dir: &Path, workspace_key: &str) -> Option<LiveDaemonClient> {
    let ident = read_identity_file(state_dir).ok()?;
    if ident.workspace_key != workspace_key {
        return None;
    }
    let endpoint = ipc::endpoint_from_str(&ident.socket_path);
    if let ipc::IpcEndpoint::UnixSocket(ref path) = endpoint
        && !path.exists()
    {
        return None;
    }
    let ping = JsonRpcRequest::new("ping", "runtime.ping")
        .with_auth(&ident.token, &ident.workspace_key);
    match tokio::time::timeout(Duration::from_millis(750), socket_rpc(&endpoint, ping)).await {
        Ok(Ok(value))
            if value
                .get("result")
                .and_then(|result| result.get("ok"))
                .and_then(Value::as_bool)
                .unwrap_or(false) =>
        {
            Some(LiveDaemonClient {
                endpoint,
                token: ident.token,
                workspace_key: ident.workspace_key,
            })
        }
        _ => None,
    }
}

async fn rpc_result(
    client: &LiveDaemonClient,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let response = socket_rpc(
        &client.endpoint,
        JsonRpcRequest::new(method, method)
            .with_params(params)
            .with_auth(&client.token, &client.workspace_key),
    )
    .await?;
    if let Some(error) = response.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("json-rpc error");
        return Err(message.to_owned());
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

async fn poll_remote_turn(client: &LiveDaemonClient, turn_id: &str) -> Result<Value, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let queried = rpc_result(client, "turn.query", json!({"turn_id": turn_id})).await?;
        if engine_turn::status_is_terminal(&queried) {
            return Ok(queried);
        }
        if std::time::Instant::now() >= deadline {
            if queried.is_null() {
                return Ok(queried);
            }
            return Err(format!("timed out waiting for turn {turn_id}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn poll_local_turn(state: &AppState, turn_id: &str) -> Result<Value, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let queried = engine_turn::query_turn(&state.kernel, &json!({"turn_id": turn_id}))
            .map_err(|(_, err)| err)?;
        if engine_turn::status_is_terminal(&queried) {
            return Ok(queried);
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for turn {turn_id}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn direct_agent(a: AgentCommand) -> Result<(), String> {
    let live = discover_live_daemon(&a.runtime.state, &a.runtime.workspace_key).await;
    match a.action {
        AgentAction::Run(run) => {
            let wait = should_wait(&run);
            let params = agent_run_params(&run)?;
            if let Some(client) = live.as_ref() {
                let accepted = rpc_result(client, "turn.run", params).await?;
                if !wait {
                    return out(accepted);
                }
                let turn_id = accepted
                    .get("turn_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let session_id = accepted
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or("default")
                    .to_owned();
                let queried = poll_remote_turn(client, &turn_id).await?;
                let events = rpc_result(
                    client,
                    "turn.events",
                    json!({"session_id": session_id, "turn_id": turn_id}),
                )
                .await?;
                return out(json!({
                    "turn_id": turn_id,
                    "session_id": session_id,
                    "status": queried.get("status").cloned().unwrap_or(Value::Null),
                    "turn": queried,
                    "events": events.get("events").cloned().unwrap_or(json!([])),
                }));
            }
            let state = AppState::open(&a.runtime)?;
            let accepted = run_turn(state.clone(), params).await.map_err(|(_, err)| err)?;
            if !wait {
                return out(accepted);
            }
            let turn_id = accepted
                .get("turn_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let session_id = accepted
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("default")
                .to_owned();
            let queried = poll_local_turn(&state, &turn_id).await?;
            let events = events(
                &state,
                &json!({"session_id": session_id, "turn_id": turn_id}),
            )
            .map_err(|(_, err)| err)?;
            out(json!({
                "turn_id": turn_id,
                "session_id": session_id,
                "status": queried.get("status").cloned().unwrap_or(Value::Null),
                "turn": queried,
                "events": events.get("events").cloned().unwrap_or(json!([])),
            }))
        }
        AgentAction::Events { session, turn, since } => {
            let params = json!({"session_id": session, "turn_id": turn, "since": since});
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "turn.events", params).await?)
            } else {
                let state = AppState::open(&a.runtime)?;
                out(events(&state, &params).map_err(|(_, err)| err)?)
            }
        }
        AgentAction::Ls => {
            if let Some(client) = live.as_ref() {
                let list = rpc_result(client, "turn.list", json!({})).await?;
                out(list.get("turns").cloned().unwrap_or_else(|| json!([])))
            } else {
                let state = AppState::open(&a.runtime)?;
                let list = turn_list(&state, &json!({})).map_err(|(_, err)| err)?;
                out(list.get("turns").cloned().unwrap_or_else(|| json!([])))
            }
        }
    }
}
async fn direct_pkg(a: PkgCommand) -> Result<(), String> {
    let m = manager(&a.runtime.state, a.lock.as_deref(), a.pkg_dir.as_deref())?;
    match a.action {
        PkgAction::Status { id } => out(m.status(&id).map_err(|e| e.to_string())?)?,
        PkgAction::List => out(m.list_engines())?,
        PkgAction::Verify { id } => out(m.verify_engine(&id).map_err(|e| e.to_string())?)?,
        PkgAction::Remove { id } => {
            m.remove_engine(&id).map_err(|e| e.to_string())?;
            out(json!({"removed":id}))?
        }
        PkgAction::Install { id } => out(m
            .install_engine(&id, |_, _| {})
            .await
            .map_err(|e| e.to_string())?)?,
    }
    Ok(())
}
async fn direct_provider(a: ProviderCommand) -> Result<(), String> {
    let live = discover_live_daemon(&a.runtime.state, &a.runtime.workspace_key).await;
    match a.action {
        ProviderAction::List => {
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "provider.list", json!({})).await?)?;
            } else {
                let s = AppState::open(&a.runtime)?;
                out(provider_list(&s).await.map_err(|(_, e)| e)?)?;
            }
        }
        ProviderAction::Reload => {
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "provider.reload", json!({})).await?)?;
            } else {
                let s = AppState::open(&a.runtime)?;
                out(provider_reload(&s).await.map_err(|(_, e)| e)?)?;
            }
        }
        ProviderAction::Check { id } => {
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "provider.manifest", json!({ "provider": id })).await?)?;
            } else {
                let s = AppState::open(&a.runtime)?;
                out(s.providers.manifest(&id).await.map_err(|e| e.to_string())?)?;
            }
        }
        ProviderAction::Credentials { scope, provider_id } => {
            let params = json!({
                "scope": scope,
                "providerId": provider_id,
                "includeDisabled": true
            });
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "credentials.list", params).await?)?;
            } else {
                let vault = woohaa3_secrets::CredentialVault::open(&a.runtime.state)
                    .map_err(|e| e.to_string())?;
                out(
                    credentials_rpc::dispatch_credentials_rpc(&vault, "credentials.list", &params)
                        .await
                        .map_err(|(_, e)| e)?,
                )?;
            }
        }
        ProviderAction::Set {
            id,
            name,
            provider_id,
            scope,
            base_url,
            protocol,
            default_model,
            api_key_env,
            api_key_stdin,
            clear_api_key,
        } => {
            let api_key = if api_key_stdin {
                let mut line = String::new();
                io::stdin()
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| format!("failed to read api key from stdin: {e}"))?;
                let trimmed = line.trim().to_owned();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            } else if let Some(env_name) = api_key_env.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                let val = std::env::var(env_name)
                    .map_err(|_| format!("environment variable `{env_name}` is not set"))?;
                let trimmed = val.trim().to_owned();
                if trimmed.is_empty() { None } else { Some(trimmed) }
            } else {
                None
            };
            let endpoints = base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|url| vec![json!({ "protocol": protocol, "baseUrl": url })]);
            let params = json!({
                "id": id,
                "scope": scope,
                "providerId": provider_id,
                "name": name,
                "endpoints": endpoints,
                "defaultModel": default_model,
                "apiKey": api_key,
                "clearApiKey": clear_api_key
            });
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "credentials.save", params).await?)?;
            } else {
                let vault = woohaa3_secrets::CredentialVault::open(&a.runtime.state)
                    .map_err(|e| e.to_string())?;
                out(
                    credentials_rpc::dispatch_credentials_rpc(&vault, "credentials.save", &params)
                        .await
                        .map_err(|(_, e)| e)?,
                )?;
            }
        }
        ProviderAction::Test {
            id,
            protocol,
            base_url,
        } => {
            let params = json!({
                "id": id,
                "protocol": protocol,
                "baseUrl": base_url
            });
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "credentials.test", params).await?)?;
            } else {
                let vault = woohaa3_secrets::CredentialVault::open(&a.runtime.state)
                    .map_err(|e| e.to_string())?;
                out(
                    credentials_rpc::dispatch_credentials_rpc(&vault, "credentials.test", &params)
                        .await
                        .map_err(|(_, e)| e)?,
                )?;
            }
        }
        ProviderAction::Remove { id } => {
            let params = json!({ "id": id });
            if let Some(client) = live.as_ref() {
                out(rpc_result(client, "credentials.delete", params).await?)?;
            } else {
                let vault = woohaa3_secrets::CredentialVault::open(&a.runtime.state)
                    .map_err(|e| e.to_string())?;
                out(
                    credentials_rpc::dispatch_credentials_rpc(&vault, "credentials.delete", &params)
                        .await
                        .map_err(|(_, e)| e)?,
                )?;
            }
        }
    }
    Ok(())
}
async fn direct_media(a: MediaCommand) -> Result<(), String> {
    let s = AppState::open(&a.runtime)?;
    match a.action {
        MediaAction::Catalog { provider, config } => out(provider_catalog(
            &s,
            &json!({"provider":provider,"config":serde_json::from_str::<Value>(&config).unwrap_or(json!({}))}),
        ).await.map_err(|(_, e)| e)?)?,
        MediaAction::Generate { provider, model, input } => {
            let provider_id = provider.clone();
            let model_id = model.clone();
            let result = provider_submit(&s, &json!({
                "provider": provider,
                "request": {"model": model, "kind": "generation", "input": serde_json::from_str::<Value>(&input).unwrap_or(json!({}))}
            })).await.map_err(|(_, e)| e)?;
            let job_id = Uuid::new_v4().to_string();
            let turn_id = result.get("turn_id").and_then(Value::as_str).unwrap_or(&job_id).to_owned();
            let job = woohaa3_kernel::MediaJob {
                job_id: job_id.clone(), turn_id, provider_id, model_id, status: "queued".into(), media_state: "submitted".into(),
                upstream_operation_json: Some(result.to_string()), storage_key: None, artifact_path: None, checksum: None, media_type: None, size_bytes: None, error_json: None,
                updated_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or_default(),
            };
            s.kernel.state_store().unwrap().upsert_media_job(&job).map_err(|e| e.to_string())?;
            out(json!({"job_id": job_id, "provider_result": result}))?
        },
        MediaAction::Status { job } => out(s.kernel.state_store().unwrap().media_job(&job).map_err(|e| e.to_string())?)?,
        MediaAction::Cancel { provider, operation } => {
            let result = provider_cancel(
                &s,
                &json!({"provider":provider,"operation":operation}),
            )
            .await
            .map_err(|(_, e)| e)?;
            if let Some(mut job) = s
                .kernel
                .state_store()
                .unwrap()
                .media_job_by_turn(&operation)
                .map_err(|e| e.to_string())?
            {
                job.status = "cancelled".into();
                job.media_state = "cancelled".into();
                job.updated_at = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis() as u64)
                    .unwrap_or_default();
                s.kernel
                    .state_store()
                    .unwrap()
                    .upsert_media_job(&job)
                    .map_err(|e| e.to_string())?;
            }
            out(result)?
        },
    }
    Ok(())
}
async fn direct_canvas(a: CanvasCommand) -> Result<(), String> {
    let v = match a.action {
        CanvasAction::Context => canvas_cmd::execute_canvas_command("context", None, None).await,
        CanvasAction::Resource { path } => {
            canvas_cmd::execute_canvas_command("resource", path.as_deref(), None).await
        }
        CanvasAction::Operation { name, params } => {
            canvas_cmd::execute_canvas_command("operation", Some(&name), Some(&params)).await
        }
    };
    out(v)
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let c = Cli::parse();
    let r = match c.command {
        CommandLine::Hold { socket } => woohaa3_herdr::run_holder(socket).map_err(|e| e.to_string()),
        CommandLine::Serve(a) => {
            if !a.stdio {
                Err("serve requires --stdio".into())
            } else {
                match AppState::open(&a.runtime) {
                    Ok(s) => {
                        let i = tokio::io::stdin();
                        let o = tokio::io::stdout();
                        stream(s, i, o, true, false).await.map_err(|e| e.to_string())
                    }
                    Err(e) => Err(e),
                }
            }
        }
        CommandLine::Daemon(d) => daemon(d).await,
        CommandLine::Agent(a) => direct_agent(a).await,
        CommandLine::Pkg(a) => direct_pkg(a).await,
        CommandLine::Provider(a) => direct_provider(a).await,
        CommandLine::Media(a) => direct_media(a).await,
        CommandLine::Canvas(a) => direct_canvas(a).await,
    };
    if let Err(e) = r {
        eprintln!("woohaa3-cli: {e}");
        std::process::ExitCode::from(1)
    } else {
        std::process::ExitCode::SUCCESS
    }
}
