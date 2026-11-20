#![cfg(unix)]

//! Wave 4：SDK 引擎自动安装、密钥隔离、校验拒绝，以及 daemon 转发 / 幂等 / 真取消。
//!
//! 每个用例都拉起本进程内的 mock LLM 与 mock npm registry，再以子进程运行
//! `woohaa3-cli`。CLI 的 `output()` 放在 `spawn_blocking` 里，避免堵住调度 mock
//! HTTP 服务的 runtime。

mod support;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use support::mock_sdk_env::{
    MockLlmServer, MockNpmRegistry, assert_no_secret_on_disk, build_mock_sdk_lockfile,
};
use tokio::time::timeout;

const BIN: &str = env!("CARGO_BIN_EXE_woohaa3-cli");
const CLI_TIMEOUT: Duration = Duration::from_secs(90);
const SECRET_ENV: &str = "TEST_SDK_API_KEY";

/// Locate a real `node` without hard-coding an install prefix: explicit override,
/// then `PATH`, then a couple of common nvm/system fallbacks.
fn node_bin() -> &'static Path {
    static NODE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    NODE.get_or_init(|| {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(explicit) = std::env::var_os("WOOHAA3_TEST_NODE_BIN") {
            candidates.push(PathBuf::from(explicit));
        }
        if let Some(path) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path) {
                candidates.push(dir.join("node"));
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            let nvm = PathBuf::from(home).join(".nvm/versions/node");
            if let Ok(entries) = fs::read_dir(&nvm) {
                for entry in entries.flatten() {
                    candidates.push(entry.path().join("bin/node"));
                }
            }
        }
        candidates.push(PathBuf::from("/usr/local/bin/node"));
        candidates.push(PathBuf::from("/usr/bin/node"));
        candidates
            .into_iter()
            .find(|candidate| candidate.is_file())
            .unwrap_or_else(|| panic!("no `node` executable found for the dsh engine test"))
    })
}

fn node_bin_dir() -> PathBuf {
    node_bin().parent().expect("node has a parent").to_path_buf()
}

static SECRET_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_secret(label: &str) -> String {
    let n = SECRET_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("sk-w4-{label}-{n}-do-not-leak-9f3c")
}

fn child_path() -> String {
    format!("{}:/usr/local/bin:/usr/bin:/bin", node_bin_dir().display())
}

fn child_env(extra: &[(&str, &str)]) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("PATH".to_owned(), child_path());
    env.insert(
        "WOOHAA3_NODE_BIN".to_owned(),
        node_bin().display().to_string(),
    );
    for (key, value) in extra {
        env.insert((*key).to_owned(), (*value).to_owned());
    }
    env
}

struct CliOutput {
    status_code: Option<i32>,
    success: bool,
    stdout: String,
    stderr: String,
}

impl CliOutput {
    fn json(&self, what: &str) -> Value {
        let line = self
            .stdout
            .lines()
            .find(|line| line.trim_start().starts_with('{'))
            .unwrap_or("");
        serde_json::from_str(line).unwrap_or_else(|err| {
            panic!(
                "{what}: stdout is not JSON ({err})\nstdout:\n{}\nstderr:\n{}",
                self.stdout, self.stderr
            )
        })
    }
}

async fn run_cli(args: &[String], env: &HashMap<String, String>) -> CliOutput {
    let mut command = Command::new(BIN);
    command
        .args(args)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn().unwrap_or_else(|err| {
        panic!("spawn woohaa3-cli failed: {err}\nargs: {args:?}")
    });
    let pid = child.id();
    let joined = timeout(CLI_TIMEOUT, tokio::task::spawn_blocking(move || child.wait_with_output())).await;
    let output = match joined {
        Ok(Ok(Ok(output))) => output,
        Ok(Ok(Err(err))) => panic!("wait_with_output failed: {err}"),
        Ok(Err(err)) => panic!("spawn_blocking join failed: {err}"),
        Err(_) => {
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
            panic!("woohaa3-cli timed out after {CLI_TIMEOUT:?}; killed pid {pid}\nargs: {args:?}");
        }
    };
    CliOutput {
        status_code: output.status.code(),
        success: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn expect_success(output: &CliOutput, what: &str) -> Value {
    assert!(
        output.success,
        "{what}: exit {:?} \nstdout:\n{}\nstderr:\n{}",
        output.status_code, output.stdout, output.stderr
    );
    output.json(what)
}

struct FlowEnv {
    _temp: tempfile::TempDir,
    state: PathBuf,
    workspace: PathBuf,
    fake_home: PathBuf,
    lock: PathBuf,
    llm: MockLlmServer,
    registry: MockNpmRegistry,
}

impl FlowEnv {
    async fn start() -> Self {
        let llm = MockLlmServer::start().await;
        let registry = MockNpmRegistry::start().await;
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let workspace = temp.path().join("workspace");
        let fake_home = temp.path().join("home");
        fs::create_dir_all(fake_home.join(".codex")).expect("fake codex home");
        fs::write(fake_home.join(".codex/config.toml"), "GLOBAL_UNTOUCHED\n")
            .expect("sentinel");
        let lock = build_mock_sdk_lockfile(
            &registry.base_url(),
            &temp.path().join("runtime-npm-lock.json"),
        );
        Self {
            _temp: temp,
            state,
            workspace,
            fake_home,
            lock,
            llm,
            registry,
        }
    }

    fn base_env(&self, secret: &str) -> HashMap<String, String> {
        child_env(&[
            ("HOME", &self.fake_home.to_string_lossy()),
            (SECRET_ENV, secret),
        ])
    }
}

struct RunSpec<'a> {
    engine: &'a str,
    turn: &'a str,
    session: &'a str,
    owner: &'a str,
    canvas_id: &'a str,
    request_id: &'a str,
    run_key: &'a str,
    prompt: &'a str,
    no_wait: bool,
    no_auto_install: bool,
    base_url: Option<&'a str>,
    node_bin: Option<&'a str>,
}

fn agent_args(env: &FlowEnv, spec: &RunSpec<'_>) -> Vec<String> {
    let mut args = vec![
        "agent".to_owned(),
        "run".to_owned(),
        "--state".to_owned(),
        env.state.display().to_string(),
        "--engine".to_owned(),
        spec.engine.to_owned(),
        "--base-url".to_owned(),
        spec.base_url
            .unwrap_or(&env.llm.base_url())
            .to_owned(),
        "--model".to_owned(),
        format!("mock-{}", spec.engine),
        "--prompt".to_owned(),
        spec.prompt.to_owned(),
        "--api-key-env".to_owned(),
        SECRET_ENV.to_owned(),
        "--lock".to_owned(),
        env.lock.display().to_string(),
        "--workspace-root".to_owned(),
        env.workspace.display().to_string(),
        "--owner".to_owned(),
        spec.owner.to_owned(),
        "--canvas-id".to_owned(),
        spec.canvas_id.to_owned(),
        "--request-id".to_owned(),
        spec.request_id.to_owned(),
        "--run-key".to_owned(),
        spec.run_key.to_owned(),
        "--session".to_owned(),
        spec.session.to_owned(),
        "--turn".to_owned(),
        spec.turn.to_owned(),
    ];
    if spec.no_wait {
        args.push("--no-wait".to_owned());
    }
    if spec.no_auto_install {
        args.push("--no-auto-install".to_owned());
    }
    if let Some(node_bin) = spec.node_bin {
        args.push("--node-bin".to_owned());
        args.push(node_bin.to_owned());
    }
    args
}

fn canvas_root(env: &FlowEnv, owner: &str, canvas_id: &str) -> PathBuf {
    env.workspace.join(owner).join(canvas_id)
}

fn assert_workspace_layout(root: &Path, owner: &str, canvas_id: &str, request_id: &str, run_key: &str, draft_name: &str, prompt: &str) {
    assert!(root.join("AGENTS.md").is_file(), "missing AGENTS.md");
    assert!(root.join(".woohaa3/canvas.md").is_file(), "missing canvas.md");
    let bin = root.join(".woohaa3/bin/woohaa3-canvas");
    assert!(bin.is_file(), "missing woohaa3-canvas wrapper");
    assert!(root.join("shared").is_dir(), "missing shared/");
    assert!(
        root.join("runs").join(run_key).join("media-staging").is_dir(),
        "missing media-staging"
    );
    let draft = fs::read_to_string(root.join("runs").join(run_key).join("drafts").join(draft_name))
        .unwrap_or_else(|err| panic!("missing draft {draft_name}: {err}"));
    assert!(
        draft.contains(prompt),
        "draft {draft_name} does not echo the prompt:\n{draft}"
    );
    let manifest: Value = serde_json::from_slice(
        &fs::read(root.join(".woohaa3/manifest.json")).expect("manifest"),
    )
    .expect("manifest json");
    assert_eq!(manifest["owner"], json!(owner));
    assert_eq!(manifest["canvas_id"], json!(canvas_id));
    assert_eq!(manifest["request_id"], json!(request_id));
    assert_eq!(manifest["run_key"], json!(run_key));
}

fn assert_engine_homes_clear(state: &Path) {
    let homes = state.join("engine-homes");
    if !homes.exists() {
        return;
    }
    let leftovers: Vec<_> = fs::read_dir(&homes)
        .expect("read engine-homes")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(
        leftovers.is_empty(),
        "isolated engine homes were not removed: {leftovers:?}"
    );
}

fn assert_redacted(value: &Value, secret: &str) {
    let rendered = value.to_string();
    assert!(
        !rendered.contains(secret),
        "plaintext secret leaked into CLI JSON:\n{rendered}"
    );
    assert!(
        rendered.contains("***REDACTED***"),
        "expected ***REDACTED*** in CLI JSON:\n{rendered}"
    );
}

fn llm_request<'a>(llm: &'a MockLlmServer, suffix: &str) -> support::mock_sdk_env::CapturedRequest {
    llm.requests()
        .into_iter()
        .find(|request| {
            let path = request.path.split('?').next().unwrap_or(&request.path);
            request.method == "POST" && path.ends_with(suffix)
        })
        .unwrap_or_else(|| panic!("mock llm saw no POST ending with {suffix}: {:?}", llm.requests()))
}

fn assert_no_active_leases(workspace: &Path) {
    let path = workspace.join(".leases.json");
    if !path.exists() {
        return;
    }
    let store: Value = serde_json::from_slice(&fs::read(&path).expect("leases")).expect("leases json");
    let active: Vec<_> = store["leases"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|lease| lease["state"] == json!("active"))
        .collect();
    assert!(
        active.is_empty(),
        "workspace still has active leases: {active:?}"
    );
}

fn processes_with_token(token: &str) -> Vec<(u32, i32)> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|text| text.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if !cmdline.windows(token.len()).any(|window| window == token.as_bytes()) {
            continue;
        }
        if let Some(pgid) = read_pgid(pid) {
            found.push((pid, pgid));
        }
    }
    found
}

fn read_pgid(pid: u32) -> Option<i32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit_once(')')?.1.trim();
    // state ppid pgrp
    rest.split_whitespace().nth(2)?.parse().ok()
}

fn group_alive(pgid: i32) -> bool {
    woohaa3_proc::process_group_has_live_members(pgid)
}

async fn socket_rpc(socket: &Path, method: &str, params: Value) -> Value {
    let ident_path = socket
        .parent()
        .expect("socket parent")
        .join("identity.json");
    let ident: Value = serde_json::from_slice(&fs::read(&ident_path).unwrap_or_else(|e| {
        panic!("read {}: {e}", ident_path.display())
    }))
    .expect("parse identity.json");
    let token = ident["token"].as_str().expect("identity.token");
    let workspace_key = ident["workspaceKey"]
        .as_str()
        .expect("identity.workspaceKey");
    let request = json!({
        "jsonrpc": "2.0",
        "id": method,
        "method": method,
        "params": params,
        "token": token,
        "workspaceKey": workspace_key,
    });
    let payload = serde_json::to_string(&request).expect("serialize rpc");
    let socket = socket.to_path_buf();
    let method = method.to_owned();
    let method_for_wait = method.clone();
    let method_for_read = method.clone();
    let method_for_parse = method.clone();
    timeout(Duration::from_secs(15), tokio::task::spawn_blocking(move || {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(&socket).unwrap_or_else(|err| {
            panic!("connect {}: {err}", socket.display())
        });
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .expect("read timeout");
        stream
            .write_all(payload.as_bytes())
            .and_then(|()| stream.write_all(b"\n"))
            .and_then(|()| stream.flush())
            .unwrap_or_else(|err| panic!("write {method_for_wait}: {err}"));
        let mut line = String::new();
        BufReader::new(stream)
            .read_line(&mut line)
            .unwrap_or_else(|err| panic!("read {method_for_read}: {err}"));
        serde_json::from_str::<Value>(line.trim()).unwrap_or_else(|err| {
            panic!("{method_for_parse}: invalid JSON-RPC ({err}): {line}")
        })
    }))
    .await
    .unwrap_or_else(|_| panic!("{method}: socket rpc timed out"))
    .unwrap_or_else(|err| panic!("socket rpc join: {err}"))
}

fn rpc_result(response: &Value, method: &str) -> Value {
    if let Some(error) = response.get("error") {
        panic!("{method} failed: {error}");
    }
    response.get("result").cloned().unwrap_or(Value::Null)
}

struct DaemonChild {
    child: std::process::Child,
}

impl DaemonChild {
    fn start(state: &Path, env: &HashMap<String, String>) -> Self {
        let mut command = Command::new(BIN);
        command
            .args(["daemon", "start", "--state"])
            .arg(state)
            .env_clear()
            .envs(env)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("spawn daemon");
        Self { child }
    }

    fn wait_ready(&mut self, socket: &Path) {
        let deadline = Instant::now() + Duration::from_secs(20);
        let ident_path = socket
            .parent()
            .expect("socket parent")
            .join("identity.json");
        loop {
            if socket.exists()
                && ident_path.exists()
                && std::os::unix::net::UnixStream::connect(socket).is_ok()
            {
                return;
            }
            if let Some(status) = self.child.try_wait().expect("try_wait daemon") {
                panic!("daemon exited before ready: {status}");
            }
            assert!(
                Instant::now() < deadline,
                "daemon never bound {}",
                socket.display()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_exit(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match self.child.try_wait().expect("try_wait daemon") {
                Some(status) => {
                    assert!(status.success(), "daemon stop exited {status}");
                    return;
                }
                None if Instant::now() >= deadline => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    panic!("daemon did not exit after stop");
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn codex_auto_install_isolated_config_workspace_and_zero_secret_on_disk() {
    let env = FlowEnv::start().await;
    let secret = unique_secret("codex");
    let cli_env = env.base_env(&secret);
    let spec = RunSpec {
        engine: "codex",
        turn: "codex-turn-1",
        session: "codex-session",
        owner: "acct",
        canvas_id: "canvas-codex",
        request_id: "req-codex-stable",
        run_key: "run-codex-stable",
        prompt: "codex isolated install please",
        no_wait: false,
        no_auto_install: false,
        base_url: None,
        node_bin: None,
    };
    let output = run_cli(&agent_args(&env, &spec), &cli_env).await;
    let body = expect_success(&output, "codex first run");
    assert_eq!(body["status"], json!("succeeded"));
    assert_eq!(body["turn_id"], json!("codex-turn-1"));
    assert_eq!(body["session_id"], json!("codex-session"));
    assert_redacted(&body, &secret);

    let request = llm_request(&env.llm, "/responses");
    assert_eq!(
        request.header("authorization"),
        Some(format!("Bearer {secret}").as_str())
    );

    let root = canvas_root(&env, spec.owner, spec.canvas_id);
    assert_workspace_layout(
        &root,
        spec.owner,
        spec.canvas_id,
        spec.request_id,
        spec.run_key,
        "codex-out.txt",
        spec.prompt,
    );
    assert_eq!(
        fs::read_to_string(env.fake_home.join(".codex/config.toml")).unwrap(),
        "GLOBAL_UNTOUCHED\n",
        "global CODEX home was touched"
    );
    assert_no_secret_on_disk(&env.state, &secret);
    assert_no_secret_on_disk(&env.workspace, &secret);
    assert_no_secret_on_disk(&env.fake_home, &secret);
    assert_engine_homes_clear(&env.state);

    let downloads = env.registry.get_count();
    assert!(downloads >= 1, "first codex run should download a tarball");

    let second = RunSpec {
        turn: "codex-turn-2",
        prompt: "codex reuse installed package",
        ..spec
    };
    let again = run_cli(&agent_args(&env, &second), &cli_env).await;
    let again_body = expect_success(&again, "codex reuse run");
    assert_eq!(again_body["status"], json!("succeeded"));
    assert_redacted(&again_body, &secret);
    assert_eq!(
        env.registry.get_count(),
        downloads,
        "second run must reuse the installed package"
    );
    assert_eq!(
        fs::read_to_string(env.fake_home.join(".codex/config.toml")).unwrap(),
        "GLOBAL_UNTOUCHED\n"
    );
    assert_workspace_layout(
        &root,
        spec.owner,
        spec.canvas_id,
        spec.request_id,
        spec.run_key,
        "codex-out.txt",
        second.prompt,
    );
    assert_no_secret_on_disk(&env.state, &secret);
    assert_no_secret_on_disk(&env.workspace, &secret);
    assert_engine_homes_clear(&env.state);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claude_and_dsh_auto_install_and_workspace_parity() {
    let env = FlowEnv::start().await;
    let secret = unique_secret("parity");
    let cli_env = env.base_env(&secret);

    let claude = RunSpec {
        engine: "claude",
        turn: "claude-turn-1",
        session: "parity-session",
        owner: "acct",
        canvas_id: "canvas-shared",
        request_id: "req-parity",
        run_key: "run-parity",
        prompt: "claude workspace parity",
        no_wait: false,
        no_auto_install: false,
        base_url: None,
        node_bin: None,
    };
    let claude_out = run_cli(&agent_args(&env, &claude), &cli_env).await;
    let claude_body = expect_success(&claude_out, "claude run");
    assert_eq!(claude_body["status"], json!("succeeded"));
    assert_redacted(&claude_body, &secret);
    let claude_req = llm_request(&env.llm, "/messages");
    assert_eq!(claude_req.header("x-api-key"), Some(secret.as_str()));

    let downloads = env.registry.get_count();
    let dsh = RunSpec {
        engine: "dsh",
        turn: "dsh-turn-1",
        prompt: "dsh workspace parity",
        // Installed native_node_path is a directory; an explicit file avoids
        // treating node_modules as the Node executable.
        node_bin: Some("/root/.nvm/versions/node/v24.14.1/bin/node"),
        ..claude
    };
    let dsh_out = run_cli(&agent_args(&env, &dsh), &cli_env).await;
    let dsh_body = expect_success(&dsh_out, "dsh run");
    assert_eq!(
        dsh_body["status"],
        json!("succeeded"),
        "dsh turn failed: {dsh_body}"
    );
    assert_redacted(&dsh_body, &secret);
    let dsh_req = env
        .llm
        .requests()
        .into_iter()
        .find(|request| request.method == "POST" && request.header("authorization").is_some() && !request.path.contains("responses") && !request.path.contains("messages"))
        .unwrap_or_else(|| panic!("dsh did not POST the base URL: {:?}", env.llm.requests()));
    assert_eq!(
        dsh_req.header("authorization"),
        Some(format!("Bearer {secret}").as_str())
    );
    assert!(
        env.registry.get_count() > downloads,
        "dsh should install its own package"
    );

    let root = canvas_root(&env, claude.owner, claude.canvas_id);
    assert_workspace_layout(
        &root,
        claude.owner,
        claude.canvas_id,
        claude.request_id,
        claude.run_key,
        "dsh-out.txt",
        "mock dsh draft",
    );
    let claude_draft = fs::read_to_string(root.join("runs/run-parity/drafts/claude-out.txt"))
        .expect("claude draft");
    assert!(claude_draft.contains(claude.prompt));
    let manifest: Value = serde_json::from_slice(
        &fs::read(root.join(".woohaa3/manifest.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["request_id"], json!(claude.request_id));
    assert_eq!(manifest["run_key"], json!(claude.run_key));
    assert_no_secret_on_disk(&env.state, &secret);
    assert_no_secret_on_disk(&env.workspace, &secret);
    assert_engine_homes_clear(&env.state);
    assert_no_active_leases(&env.workspace);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn validation_rejects_bad_base_url_and_no_auto_install() {
    let env = FlowEnv::start().await;
    let secret = unique_secret("reject");
    let cli_env = env.base_env(&secret);
    let base = RunSpec {
        engine: "codex",
        turn: "reject-turn",
        session: "reject-session",
        owner: "acct",
        canvas_id: "canvas-reject",
        request_id: "req-reject",
        run_key: "run-reject",
        prompt: "should never install",
        no_wait: false,
        no_auto_install: false,
        base_url: Some("http://example.com/v1"),
        node_bin: None,
    };

    let remote_http = run_cli(&agent_args(&env, &base), &cli_env).await;
    assert!(
        !remote_http.success,
        "non-loopback http must fail, stdout:\n{}",
        remote_http.stdout
    );
    assert!(
        remote_http.stderr.contains("http base URL 只允许 loopback"),
        "stderr:\n{}",
        remote_http.stderr
    );
    assert!(
        !remote_http.stderr.contains("example.com"),
        "rejected URL was echoed: {}",
        remote_http.stderr
    );
    assert_eq!(env.registry.get_count(), 0);
    assert_engine_homes_clear(&env.state);
    assert!(!canvas_root(&env, base.owner, base.canvas_id).exists());

    let userinfo = RunSpec {
        turn: "reject-userinfo",
        base_url: Some("https://u:p@example.com/v1"),
        ..base
    };
    let embedded = run_cli(&agent_args(&env, &userinfo), &cli_env).await;
    assert!(!embedded.success, "userinfo URL must fail");
    assert!(
        embedded.stderr.contains("base URL 禁止内嵌用户名或密码"),
        "stderr:\n{}",
        embedded.stderr
    );
    assert!(!embedded.stderr.contains("example.com"));
    assert!(!embedded.stderr.contains("u:p"));
    assert_eq!(env.registry.get_count(), 0);
    assert_engine_homes_clear(&env.state);

    let missing = RunSpec {
        turn: "reject-missing",
        no_auto_install: true,
        base_url: None,
        ..base
    };
    let not_installed = run_cli(&agent_args(&env, &missing), &cli_env).await;
    let body = expect_success(&not_installed, "no-auto-install");
    assert_eq!(body["status"], json!("failed"));
    let rendered = body.to_string();
    assert!(
        rendered.contains("engine_not_installed: codex"),
        "expected engine_not_installed, got {rendered}"
    );
    assert!(!rendered.contains(&secret));
    assert_eq!(env.registry.get_count(), 0);
    assert_engine_homes_clear(&env.state);
    assert_no_secret_on_disk(&env.state, &secret);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn daemon_auto_forward_idempotency_and_cancel_kills_process_group() {
    let env = FlowEnv::start().await;
    let secret = unique_secret("daemon");
    let cli_env = env.base_env(&secret);
    let socket = env.state.join("runtime/daemon.sock");
    let mut daemon = DaemonChild::start(&env.state, &cli_env);
    daemon.wait_ready(&socket);

    let spec = RunSpec {
        engine: "codex",
        turn: "daemon-turn-1",
        session: "daemon-session",
        owner: "acct",
        canvas_id: "canvas-daemon",
        request_id: "req-daemon",
        run_key: "run-daemon",
        prompt: "daemon forwarded turn",
        no_wait: false,
        no_auto_install: false,
        base_url: None,
        node_bin: None,
    };
    let forwarded = run_cli(&agent_args(&env, &spec), &cli_env).await;
    assert!(
        !forwarded.stderr.contains("writer lock is already held"),
        "CLI opened the kernel instead of forwarding:\n{}",
        forwarded.stderr
    );
    let body = expect_success(&forwarded, "daemon auto-forward");
    assert_eq!(body["status"], json!("succeeded"));
    assert_eq!(body["turn_id"], json!(spec.turn));
    let identity: Value = serde_json::from_slice(
        &fs::read(env.state.join("runtime/identity.json")).expect("identity.json"),
    )
    .expect("identity json");
    assert_eq!(body["turn"]["boot_id"], identity["bootId"]);
    assert_redacted(&body, &secret);
    let downloads = env.registry.get_count();
    assert!(downloads >= 1);

    let replay = socket_rpc(
        &socket,
        "turn.run",
        json!({
            "session_id": spec.session,
            "turn_id": spec.turn,
            "engine": "codex",
            "prompt": "replay must not parse",
            "endpoint": {
                "base_url": "http://example.com/v1",
                "api_key": secret,
                "model": "mock-codex",
                "wire_api": "responses"
            }
        }),
    )
    .await;
    let replayed = rpc_result(&replay, "turn.run");
    assert_eq!(replayed["idempotent"], json!(true));
    assert_eq!(replayed["status"], json!("succeeded"));
    assert_eq!(replayed["turn_id"], json!(spec.turn));
    assert_eq!(
        env.registry.get_count(),
        downloads,
        "idempotent replay must not reinstall"
    );

    let token = format!("SLEEP_FOREVER-{}", unique_secret("cancel"));
    let cancel = RunSpec {
        turn: "daemon-cancel-1",
        canvas_id: "canvas-cancel",
        request_id: "req-cancel",
        run_key: "run-cancel",
        prompt: &token,
        no_wait: true,
        ..spec
    };
    let accepted = run_cli(&agent_args(&env, &cancel), &cli_env).await;
    let accepted_body = expect_success(&accepted, "cancel accept");
    assert_eq!(accepted_body["turn_id"], json!(cancel.turn));
    assert_eq!(accepted_body["status"], json!("queued"));

    let deadline = Instant::now() + Duration::from_secs(30);
    let pgid = loop {
        if let Some((_, pgid)) = processes_with_token(&token).into_iter().next() {
            break pgid;
        }
        assert!(
            Instant::now() < deadline,
            "SLEEP_FOREVER process never appeared"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    };
    // status flips to running before spawn; the cmdline token means the child
    // exists, and a short settle lets the daemon record its process group.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        group_alive(pgid),
        "process group {pgid} vanished before cancel"
    );

    let cancelled = rpc_result(
        &socket_rpc(
            &socket,
            "turn.cancel",
            json!({"turn_id": cancel.turn, "session_id": cancel.session}),
        )
        .await,
        "turn.cancel",
    );
    assert_eq!(cancelled["cancelled"], json!(true));
    let queried = rpc_result(
        &socket_rpc(&socket, "turn.query", json!({"turn_id": cancel.turn}))
            .await,
        "turn.query",
    );
    assert_eq!(queried["status"], json!("cancelled"));
    assert!(
        !group_alive(pgid),
        "process group {pgid} still has members after cancel"
    );
    assert!(
        processes_with_token(&token).is_empty(),
        "SLEEP_FOREVER process still running"
    );
    assert!(!env.state.join("engine-homes").join(cancel.turn).exists());
    assert_engine_homes_clear(&env.state);
    assert_no_active_leases(&env.workspace);
    assert_no_secret_on_disk(&env.state, &secret);
    assert_no_secret_on_disk(&env.workspace, &secret);

    let stop = run_cli(
        &[
            "daemon".to_owned(),
            "stop".to_owned(),
            "--state".to_owned(),
            env.state.display().to_string(),
        ],
        &cli_env,
    )
    .await;
    let stop_body = expect_success(&stop, "daemon stop");
    assert_eq!(stop_body["result"]["ok"], json!(true));
    daemon.wait_exit();
}
