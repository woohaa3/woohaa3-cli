use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    process::Command,
    sync::{Mutex, Notify},
};
use uuid::Uuid;
use woohaa3_kernel::RuntimeKernel;
use woohaa3_pkg::{NodeConfig, PackageManager, PackageStoreConfig, RegistryConfig, RuntimeNpmLock};
use woohaa3_protocol::{
    JsonRpcError, JsonRpcRequest, JsonRpcResponse, RequestId, RpcErrorCode, TurnKind, TurnStatus,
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
    herdr: Mutex<Option<woohaa3_herdr::EmbeddedHerdrDriver>>,
    active: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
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
            herdr: Mutex::new(None),
            active: Mutex::new(HashMap::new()),
            shutting_down: AtomicBool::new(false),
            shutdown: Notify::new(),
        }))
    }
    async fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        for (_, h) in self.active.lock().await.drain() {
            h.abort()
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
        "turn.run" => run_turn(s.clone(), q).await,
        "turn.events" => events(&s, &q),
        "turn.cancel" => cancel_turn(&s, &q).await,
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
    let session = q
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_owned();
    let turn = q
        .get("turn_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let ex = q
        .get("executor")
        .and_then(Value::as_str)
        .unwrap_or("echo")
        .to_owned();
    let kind = if q.get("kind").and_then(Value::as_str) == Some("generation") {
        TurnKind::Generation
    } else {
        TurnKind::Agent
    };
    s.kernel
        .state_store()
        .ok_or((-32603, "kernel is not opened".into()))?
        .upsert_turn(
            &turn,
            &session,
            kind,
            TurnStatus::Queued,
            &s.kernel.boot_id,
            None,
        )
        .map_err(internal)?;
    s.kernel
        .append_event(
            &session,
            &turn,
            "accepted",
            json!({"executor":ex}).to_string(),
        )
        .map_err(internal)?;
    let input = q
        .get("input")
        .cloned()
        .or_else(|| q.get("prompt").cloned())
        .unwrap_or(Value::Null);
    let argv = q
        .get("argv")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let k = s.kernel.clone();
    let runtime = s.clone();
    let ss = session.clone();
    let tt = turn.clone();
    let h = tokio::spawn(async move {
        let out = if ex == "echo" {
            Ok(json!({"output":input}))
        } else if ex == "process" {
            let mut c = if argv.is_empty() {
                Command::new("true")
            } else {
                let mut c = Command::new(&argv[0]);
                c.args(&argv[1..]);
                c
            };
            match c.output().await {
                Ok(o) => Ok(
                    json!({"status":o.status.code(),"stdout":String::from_utf8_lossy(&o.stdout),"stderr":String::from_utf8_lossy(&o.stderr)}),
                ),
                Err(e) => Err(e.to_string()),
            }
        } else if ex == "herdr" {
            let mut driver = runtime.herdr.lock().await;
            if driver.is_none() {
                *driver =
                    woohaa3_herdr::EmbeddedHerdrDriver::new(runtime.kernel.state_dir.join("herdr"))
                        .ok();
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
                        cwd: runtime.kernel.state_dir.clone(),
                        session_name: tt.clone(),
                    };
                    match driver.start_session(spec).await {
                        Ok(handle) => Ok(json!({"session_id": handle.id})),
                        Err(error) => Err(error.to_string()),
                    }
                }
                None => Err("herdr-core executable is unavailable".to_owned()),
            }
        } else {
            Err(format!("unsupported executor: {ex}"))
        };
        match out {
            Ok(v) => {
                let _ = k.append_event(&ss, &tt, "completed", v.to_string());
            }
            Err(e) => {
                let _ = k.append_event(&ss, &tt, "failed", json!({"error":e}).to_string());
            }
        }
        runtime.active.lock().await.remove(&tt);
    });
    s.active.lock().await.insert(turn.clone(), h);
    Ok(json!({"turn_id":turn,"session_id":session,"status":"queued"}))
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
async fn cancel_turn(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let t = need(q, "turn_id")?;
    let h = s.active.lock().await.remove(t);
    let cancelled = h.is_some();
    if let Some(h) = h {
        h.abort();
        let _ = s.kernel.append_event(
            q.get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("default"),
            t,
            "cancelled",
            "{}",
        );
    }
    Ok(json!({"turn_id":t,"cancelled":cancelled}))
}
fn workspace(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let spec: PrepareWorkspaceSpec =
        serde_json::from_value(q.clone()).map_err(|e| (-32602, e.to_string()))?;
    let m = CanvasWorkspaceManager::new(s.kernel.state_dir.join("workspace"));
    serde_json::to_value(m.prepare_run_workspace(spec).map_err(internal)?.manifest)
        .map_err(internal)
}
fn lock(s: &Path) -> Result<RuntimeNpmLock, String> {
    let p = s.join("runtime-npm-lock.json");
    if p.exists() {
        return RuntimeNpmLock::from_path(p).map_err(|e| e.to_string());
    }
    Ok(RuntimeNpmLock {
        schema_version: 1,
        kind: Some("runtime".into()),
        registry: RegistryConfig {
            default: "https://registry.npmjs.org".into(),
            mirrors: vec![],
        },
        node: NodeConfig {
            version: "unknown".into(),
        },
        platforms: vec![],
        engines: HashMap::new(),
    })
}
fn manager(s: &Path) -> Result<PackageManager, String> {
    PackageManager::new(
        PackageStoreConfig {
            data_dir: s.join("packages"),
            npm_lock_path: Some(s.join("runtime-npm-lock.json")),
        },
        lock(s)?,
    )
    .map_err(|e| e.to_string())
}
fn pkg_status(s: &AppState, q: &Value) -> Result<Value, (i32, String)> {
    let id = q.get("id").and_then(Value::as_str).unwrap_or_default();
    serde_json::to_value(
        manager(&s.kernel.state_dir)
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
            tokio::fs::create_dir_all(sock.parent().unwrap_or(Path::new(".")))
                .await
                .map_err(|e| e.to_string())?;
            let _ = tokio::fs::remove_file(&sock).await;
            let s = AppState::open(&a)?;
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
async fn direct_agent(a: AgentCommand) -> Result<(), String> {
    let s = AppState::open(&a.runtime)?;
    match a.action{AgentAction::Run(r)=>out(run_turn(s,json!({"session_id":r.session,"turn_id":r.turn,"executor":r.executor,"prompt":r.prompt,"argv":r.argv})).await.map_err(|(_,e)|e)?)?,AgentAction::Events{session,turn,since}=>out(events(&s,&json!({"session_id":session,"turn_id":turn,"since":since})).map_err(|(_,e)|e)?)?,AgentAction::Ls=>out(Vec::<Value>::new())?}
    Ok(())
}
async fn direct_pkg(a: PkgCommand) -> Result<(), String> {
    let m = manager(&a.runtime.state)?;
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
    let manifest_path = std::env::var_os("WOOHAA3_CANVAS_MANIFEST").map(PathBuf::from);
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
