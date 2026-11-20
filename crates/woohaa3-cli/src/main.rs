mod engine_turn;

use clap::{ArgAction, Args, Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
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
    net::{UnixListener, UnixStream},
    sync::{Mutex, Notify},
};
use uuid::Uuid;
use woohaa3_kernel::RuntimeKernel;
use woohaa3_pkg::PackageManager;
use woohaa3_protocol::{
    EngineKind, JsonRpcError, JsonRpcRequest, JsonRpcResponse, RequestId, RpcErrorCode, WireApi,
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
    shutting_down: AtomicBool,
    shutdown: Notify,
}
impl AppState {
    fn open(a: &RuntimeArgs) -> Result<Arc<Self>, String> {
        let kernel = RuntimeKernel::open(&a.state, &a.workspace_key).map_err(|e| e.to_string())?;
        let roots = a.ext_dir.clone();
        let ds = if roots.is_empty() {
            vec![]
        } else {
            scan_provider_plugins(&roots).map_err(|e| e.to_string())?
        };
        Ok(Arc::new(Self {
            kernel: Arc::new(kernel),
            providers: Arc::new(ProviderHost::new(ds)),
            roots,
            herdr: Arc::new(Mutex::new(None)),
            active: Arc::new(Mutex::new(HashMap::new())),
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

async fn route(s: Arc<AppState>, req: JsonRpcRequest) -> JsonRpcResponse {
    let id = req.id.clone();
    if let Err(e) = req.validate() {
        return err(id, -32600, e.to_string());
    }
    let q = p(&req);
    let r = match req.method.as_str() {
        "runtime.ping" => Ok(json!({"ok":true,"boot_id":s.kernel.boot_id})),
        "runtime.status" => Ok(
            json!({"ok":true,"boot_id":s.kernel.boot_id,"state_dir":s.kernel.state_dir,"shutting_down":s.shutting_down.load(Ordering::SeqCst)}),
        ),
        "runtime.shutdown" => {
            s.shutdown().await;
            Ok(json!({"ok":true}))
        }
        "turn.run" => {
            engine_turn::run_turn(s.kernel.clone(), s.active.clone(), s.herdr.clone(), q).await
        }
        "turn.events" => events(&s, &q),
        "turn.query" => engine_turn::query_turn(&s.kernel, &q),
        "turn.cancel" => engine_turn::cancel_turn(&s.kernel, &s.active, &q).await,
        "pkg.ensure" => engine_turn::pkg_ensure(&s.kernel, &q).await,
        "workspace.prepare" => workspace(&s, &q),
        "pkg.status" => pkg_status(&s, &q),
        "provider.list" => provider_list(&s).await,
        "provider.reload" => provider_reload(&s).await,
        "provider.manifest" => provider_manifest(&s, &q).await,
        "provider.catalog" => provider_catalog(&s, &q).await,
        "provider.submit" => provider_submit(&s, &q).await,
        "provider.status" => provider_status(&s, &q).await,
        "provider.cancel" => provider_cancel(&s, &q).await,
        _ => Err((-32601, format!("method not found: {}", req.method))),
    };
    match r {
        Ok(v) => good(id, v),
        Err((c, m)) => err(id, c, m),
    }
}
async fn run_turn(s: Arc<AppState>, q: Value) -> Result<Value, (i32, String)> {
    engine_turn::run_turn(s.kernel.clone(), s.active.clone(), s.herdr.clone(), q).await
}
fn events(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let ss = q
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let tt = need(q, "turn_id")?;
    let since = q.get("since").and_then(Value::as_u64).unwrap_or(0);
    let e = s
        .kernel
        .rollout_log()
        .ok_or((-32603, "kernel is not opened".into()))?
        .replay_since(ss, tt, since)
        .map_err(internal)?;
    Ok(json!({"events":e}))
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
fn pkg_status(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let id = q.get("id").and_then(Value::as_str).unwrap_or_default();
    serde_json::to_value(
        manager(&s.kernel.state_dir, None, None)
            .map_err(internal)?
            .status(id)
            .map_err(internal)?,
    )
    .map_err(internal)
}
fn desc(d: &ProviderPluginDescriptor) -> Value {
    json!({"extension_id":d.extension_id,"version":d.version,"runtime":format!("{:?}",d.runtime),"entry":d.entry,"revision":d.revision,"config_prefix":d.config_prefix})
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
async fn provider_catalog(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    s.providers
        .catalog(
            need(q, "provider")?,
            q.get("config").cloned().unwrap_or_else(|| json!({})),
        )
        .await
        .map_err(internal)
}
async fn provider_submit(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let req = serde_json::from_value(q.get("request").cloned().unwrap_or_else(|| q.clone()))
        .map_err(|e| (-32602, e.to_string()))?;
    serde_json::to_value(
        s.providers
            .submit(
                need(q, "provider")?,
                q.get("config").cloned().unwrap_or_else(|| json!({})),
                req,
            )
            .await
            .map_err(internal)?,
    )
    .map_err(internal)
}
async fn provider_status(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let d = s.kernel.state_dir.join("media-staging");
    tokio::fs::create_dir_all(&d).await.map_err(internal)?;
    serde_json::to_value(
        s.providers
            .status(
                need(q, "provider")?,
                q.get("config").cloned().unwrap_or_else(|| json!({})),
                need(q, "operation")?,
                &d,
            )
            .await
            .map_err(internal)?,
    )
    .map_err(internal)
}
async fn provider_cancel(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    s.providers
        .cancel(
            need(q, "provider")?,
            q.get("config").cloned().unwrap_or_else(|| json!({})),
            need(q, "operation")?,
        )
        .await
        .map_err(internal)
}

async fn stream<R: tokio::io::AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    s: Arc<AppState>,
    r: R,
    mut w: W,
    shutdown_on_eof: bool,
) -> io::Result<()> {
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let res = match serde_json::from_str::<JsonRpcRequest>(&line) {
            Ok(x) => route(s.clone(), x).await,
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
async fn socket_server(s: Arc<AppState>, l: UnixListener) -> io::Result<()> {
    loop {
        tokio::select! {
            _=s.shutdown.notified()=>break,
            _=shutdown_signal()=>{s.shutdown().await;break},
            a=l.accept()=>{let(st,_)=a?;let ss=s.clone();tokio::spawn(async move{let(r,w)=st.into_split();let _=stream(ss,r,w,false).await;});}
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
async fn socket_rpc(p: &Path, r: JsonRpcRequest) -> Result<Value, String> {
    let mut s = UnixStream::connect(p).await.map_err(|e| e.to_string())?;
    s.write_all(serde_json::to_string(&r).unwrap().as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    s.write_all(b"\n").await.map_err(|e| e.to_string())?;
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
    let sock = d
        .socket
        .unwrap_or_else(|| a.state.join("runtime/daemon.sock"));
    match d.action {
        DaemonAction::Start(_) => {
            // 先拿到 WriterLock，避免二次启动误删仍被存活 daemon 占用的 socket。
            let s = AppState::open(&a)?;
            tokio::fs::create_dir_all(sock.parent().unwrap_or(Path::new(".")))
                .await
                .map_err(|e| e.to_string())?;
            let _ = tokio::fs::remove_file(&sock).await;
            let ident = json!({"pid":std::process::id(),"boot_id":s.kernel.boot_id,"socket":sock,"state_dir":s.kernel.state_dir});
            tokio::fs::write(
                a.state.join("runtime/identity.json"),
                serde_json::to_vec_pretty(&ident).unwrap(),
            )
            .await
            .map_err(|e| e.to_string())?;
            socket_server(s, UnixListener::bind(sock).map_err(|e| e.to_string())?)
                .await
                .map_err(|e| e.to_string())
        }
        DaemonAction::Status(_) => {
            let i: Value = serde_json::from_slice(
                &tokio::fs::read(a.state.join("runtime/identity.json"))
                    .await
                    .map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            let r = socket_rpc(&sock, JsonRpcRequest::new("status", "runtime.ping")).await?;
            println!("{}", json!({"identity":i,"response":r}));
            Ok(())
        }
        DaemonAction::Stop(_) => {
            println!(
                "{}",
                socket_rpc(&sock, JsonRpcRequest::new("stop", "runtime.shutdown")).await?
            );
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

async fn daemon_alive(sock: &Path) -> bool {
    if !sock.exists() {
        return false;
    }
    let ping = JsonRpcRequest::new("ping", "runtime.ping");
    match tokio::time::timeout(Duration::from_millis(750), socket_rpc(sock, ping)).await {
        Ok(Ok(value)) => value
            .get("result")
            .and_then(|result| result.get("ok"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
        _ => false,
    }
}

async fn rpc_result(sock: &Path, method: &str, params: Value) -> Result<Value, String> {
    let response = socket_rpc(
        sock,
        JsonRpcRequest::new(method, method).with_params(params),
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

async fn poll_remote_turn(sock: &Path, turn_id: &str) -> Result<Value, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        let queried = rpc_result(sock, "turn.query", json!({"turn_id": turn_id})).await?;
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
    let sock = a.runtime.state.join("runtime/daemon.sock");
    let alive = daemon_alive(&sock).await;
    match a.action {
        AgentAction::Run(run) => {
            let wait = should_wait(&run);
            let params = agent_run_params(&run)?;
            if alive {
                let accepted = rpc_result(&sock, "turn.run", params).await?;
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
                let queried = poll_remote_turn(&sock, &turn_id).await?;
                let events = rpc_result(
                    &sock,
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
            if alive {
                out(rpc_result(&sock, "turn.events", params).await?)
            } else {
                let state = AppState::open(&a.runtime)?;
                out(events(&state, &params).map_err(|(_, err)| err)?)
            }
        }
        AgentAction::Ls => {
            if !alive {
                let _ = AppState::open(&a.runtime)?;
            }
            out(Vec::<Value>::new())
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
    let s = AppState::open(&a.runtime)?;
    match a.action {
        ProviderAction::List => out(provider_list(&s).await.map_err(|(_, e)| e)?)?,
        ProviderAction::Reload => out(provider_reload(&s).await.map_err(|(_, e)| e)?)?,
        ProviderAction::Check { id } => {
            out(s.providers.manifest(&id).await.map_err(|e| e.to_string())?)?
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
    let manifest_path = std::env::var_os("WOOHAA3_MANIFEST")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("WOOHAA3_CANVAS_MANIFEST"))
        .map(PathBuf::from);
    let manifest = manifest_path.as_ref().map(|path| {
        std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string()))
    });
    let offline = || {
        json!({
            "ok": false,
            "error": {"code": "canvas_offline", "message": "canvas host manifest is unavailable"}
        })
    };
    let v = match a.action {
        CanvasAction::Context => match manifest {
            Some(Ok(value)) => json!({"ok": true, "manifest": value}),
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
        CanvasAction::Resource { path } => match manifest {
            Some(Ok(value)) => json!({"ok": true, "path": path, "manifest": value}),
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
        CanvasAction::Operation { name, params } => match manifest {
            Some(Ok(value)) => {
                json!({"ok": true, "operation": name, "params": serde_json::from_str::<Value>(&params).unwrap_or(json!({})), "manifest": value})
            }
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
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
                        stream(s, i, o, true).await.map_err(|e| e.to_string())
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
