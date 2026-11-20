//! Wave 4 集成测试辅具：本地 mock LLM 网关、mock npm registry、伪 SDK 引擎包。
//!
//! 本模块只依赖 `std`、`tokio`、`serde_json`、`tempfile` 与 workspace 内
//! `woohaa3-pkg`（都已在 `woohaa3-cli/Cargo.toml` 声明），不引入任何新的第三方
//! dev-dependency：
//!
//! * tarball 用系统 `tar`（固定 mtime/owner/sort，保证可复现）打包，
//!   `gzip -n` 压缩；
//! * `sha512-<base64>` integrity 用 `python3` / `sha512sum` / `openssl` 计算。
//!
//! 典型的 Wave 4 用法：
//!
//! ```ignore
//! mod support;
//! use support::mock_sdk_env::{MockLlmServer, MockNpmRegistry, build_mock_sdk_lockfile, assert_no_secret_on_disk};
//!
//! # async fn demo() {
//! let llm = MockLlmServer::start().await;
//! let registry = MockNpmRegistry::start().await; // 已托管 codex/claude/dsh 伪包
//! let lock = build_mock_sdk_lockfile(&registry.base_url(), &tmp.join("runtime-npm-lock.json"));
//! // ... 用 `llm.base_url()` 作为 `--base-url`，用 `llm.requests()` 断言上游请求 ...
//! assert_no_secret_on_disk(&canvas_root, "sk-test-secret");
//! # }
//! ```
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use woohaa3_pkg::{
    DependencyEdge, LockedPackage, NodeConfig, PlatformPackages, RegistryConfig, RuntimeEngine,
    RuntimeNpmLock,
};

// ---------------------------------------------------------------------------
// HTTP 捕获
// ---------------------------------------------------------------------------

/// 一条被 mock 服务端观察到的原始 HTTP 请求。
#[derive(Debug, Clone)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: String,
}

impl CapturedRequest {
    /// 是否带有指定 header（大小写不敏感，header 名统一小写保存）。
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

struct RawRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> std::io::Result<Option<RawRequest>> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        if let Some(position) = find_subsequence(&buffer, b"\r\n\r\n") {
            break position + 4;
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > 8 * 1024 * 1024 {
            return Ok(None);
        }
    };

    let head = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_ascii_uppercase();
    let path = parts.next().unwrap_or_default().to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end..].to_vec();
    while body.len() < content_length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read]);
    }
    body.truncate(content_length);
    Ok(Some(RawRequest {
        method,
        path,
        headers,
        body,
    }))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    include_body: bool,
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if include_body {
        head.extend_from_slice(body);
    }
    let _ = stream.write_all(&head).await;
    let _ = stream.flush().await;
}

// ---------------------------------------------------------------------------
// MockLlmServer
// ---------------------------------------------------------------------------

/// 固定的 mock LLM 网关响应体。
pub const MOCK_LLM_REPLY: &[u8] = br#"{"ok":true,"echo":"mock-llm-reply"}"#;

/// 记录所有入站请求并统一返回 `200 OK` JSON 的本地 OpenAI/Anthropic 风格网关。
pub struct MockLlmServer {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<CapturedRequest>>>,
    task: JoinHandle<()>,
}

impl MockLlmServer {
    /// 绑定 `127.0.0.1:0` 并启动后台监听任务。
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock llm: bind 127.0.0.1:0");
        let address = listener.local_addr().expect("mock llm: local_addr");
        let requests: Arc<Mutex<Vec<CapturedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    if let Ok(Some(request)) = read_http_request(&mut stream).await {
                        sink.lock().unwrap().push(CapturedRequest {
                            method: request.method,
                            path: request.path,
                            headers: request.headers,
                            body: String::from_utf8_lossy(&request.body).into_owned(),
                        });
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            MOCK_LLM_REPLY,
                            true,
                        )
                        .await;
                    }
                });
            }
        });
        Self {
            address,
            requests,
            task,
        }
    }

    /// 例如 `http://127.0.0.1:54321/v1`。
    pub fn base_url(&self) -> String {
        format!("http://{}/v1", self.address)
    }

    /// mock 网关监听地址。
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// 目前捕获到的全部请求（按到达顺序）。
    pub fn requests(&self) -> Vec<CapturedRequest> {
        self.requests.lock().unwrap().clone()
    }

    /// 捕获到的请求条数。
    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    /// 是否存在路径以 `suffix` 结尾（忽略查询串）的请求。
    pub fn saw_path_ending_with(&self, suffix: &str) -> bool {
        self.requests().iter().any(|request| {
            let path = request.path.split('?').next().unwrap_or(&request.path);
            path.ends_with(suffix)
        })
    }
}

impl Drop for MockLlmServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------
// MockNpmRegistry
// ---------------------------------------------------------------------------

/// 只服务内存 tarball 的本地 npm registry（支持 `HEAD` 探活与 `GET` 下载）。
pub struct MockNpmRegistry {
    address: SocketAddr,
    bodies: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    head_count: Arc<AtomicU32>,
    get_count: Arc<AtomicU32>,
    task: JoinHandle<()>,
}

impl MockNpmRegistry {
    /// 绑定 `127.0.0.1:0`，启动后台监听任务并立即托管全部伪 SDK 引擎 tarball。
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock registry: bind 127.0.0.1:0");
        let address = listener.local_addr().expect("mock registry: local_addr");
        let bodies: Arc<Mutex<HashMap<String, Vec<u8>>>> = Arc::new(Mutex::new(HashMap::new()));
        let head_count = Arc::new(AtomicU32::new(0));
        let get_count = Arc::new(AtomicU32::new(0));
        let store = Arc::clone(&bodies);
        let heads = Arc::clone(&head_count);
        let gets = Arc::clone(&get_count);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let store = Arc::clone(&store);
                let heads = Arc::clone(&heads);
                let gets = Arc::clone(&gets);
                tokio::spawn(async move {
                    let Ok(Some(request)) = read_http_request(&mut stream).await else {
                        return;
                    };
                    let path = request
                        .path
                        .split('?')
                        .next()
                        .unwrap_or_default()
                        .replace("%40", "@");
                    match request.method.as_str() {
                        "HEAD" => {
                            heads.fetch_add(1, Ordering::SeqCst);
                            let body = store.lock().unwrap().get(&path).cloned();
                            match body {
                                Some(body) => {
                                    write_http_response(
                                        &mut stream,
                                        "200 OK",
                                        "application/octet-stream",
                                        &body,
                                        false,
                                    )
                                    .await;
                                }
                                None => {
                                    write_http_response(
                                        &mut stream,
                                        "404 Not Found",
                                        "text/plain",
                                        b"not found",
                                        true,
                                    )
                                    .await;
                                }
                            }
                        }
                        "GET" => {
                            gets.fetch_add(1, Ordering::SeqCst);
                            let body = store.lock().unwrap().get(&path).cloned();
                            match body {
                                Some(body) => {
                                    write_http_response(
                                        &mut stream,
                                        "200 OK",
                                        "application/octet-stream",
                                        &body,
                                        true,
                                    )
                                    .await;
                                }
                                None => {
                                    write_http_response(
                                        &mut stream,
                                        "404 Not Found",
                                        "text/plain",
                                        b"not found",
                                        true,
                                    )
                                    .await;
                                }
                            }
                        }
                        _ => {
                            write_http_response(
                                &mut stream,
                                "405 Method Not Allowed",
                                "text/plain",
                                b"method not allowed",
                                true,
                            )
                            .await;
                        }
                    }
                });
            }
        });
        let registry = Self {
            address,
            bodies,
            head_count,
            get_count,
            task,
        };
        registry.host_mock_sdk_tarballs();
        registry
    }

    /// 启动并托管伪 SDK 引擎 tarball（与 [`MockNpmRegistry::start`] 等价）。
    pub async fn start_with_sdk() -> Self {
        Self::start().await
    }

    /// 例如 `http://127.0.0.1:54321/`。
    pub fn base_url(&self) -> String {
        format!("http://{}/", self.address)
    }

    /// mock registry 监听地址。
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// 注册一个 tarball。`path` 形如 `/@openai/codex/-/codex-0.161.0.tgz`。
    pub fn add_tarball(&self, path: &str, bytes: Vec<u8>) {
        self.bodies.lock().unwrap().insert(path.to_owned(), bytes);
    }

    /// 托管 [`mock_sdk_tarballs`] 返回的全部包。
    pub fn host_mock_sdk_tarballs(&self) {
        for tarball in mock_sdk_tarballs() {
            self.add_tarball(&tarball.path, tarball.bytes.clone());
        }
    }

    /// 某个包在本 registry 上的绝对 tarball URL。
    pub fn tarball_url(&self, name: &str, version: &str) -> String {
        format!(
            "{}{}",
            self.base_url(),
            mock_tarball_path(name, version).trim_start_matches('/')
        )
    }

    /// 收到的 `HEAD`（registry 测速）次数。
    pub fn head_count(&self) -> u32 {
        self.head_count.load(Ordering::SeqCst)
    }

    /// 收到的 `GET`（tarball 下载）次数。
    pub fn get_count(&self) -> u32 {
        self.get_count.load(Ordering::SeqCst)
    }
}

impl Drop for MockNpmRegistry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ---------------------------------------------------------------------------
// 伪 SDK 引擎 tarball
// ---------------------------------------------------------------------------

/// 一个内存中的 npm tarball 及其 integrity。
#[derive(Debug, Clone)]
pub struct MockTarball {
    pub package: String,
    pub version: String,
    /// registry 路径，例如 `/@openai/codex-linux-x64/-/codex-linux-x64-0.161.0.tgz`。
    pub path: String,
    /// `sha512-<base64>` token。
    pub integrity: String,
    pub bytes: Vec<u8>,
}

/// npm registry tarball 路径规则（与 `woohaa3_pkg::registry_tarball_url` 对齐）。
pub fn mock_tarball_path(name: &str, version: &str) -> String {
    let basename = name.rsplit('/').next().unwrap_or(name);
    format!("/{name}/-/{basename}-{version}.tgz")
}

static MOCK_SDK_TARBALLS: OnceLock<Vec<MockTarball>> = OnceLock::new();

/// 三个伪引擎（`codex` / `claude` / `dsh`）在当前平台上的全部 tarball。
///
/// 只构建一次（`OnceLock` 缓存），因此 [`MockNpmRegistry`] 托管的字节与
/// [`build_mock_sdk_lockfile`] 写入的 integrity 永远一一对应。
pub fn mock_sdk_tarballs() -> &'static [MockTarball] {
    MOCK_SDK_TARBALLS.get_or_init(build_mock_sdk_tarballs)
}

fn pkg_json(name: &str, version: &str, esm: bool) -> (String, Vec<u8>, u32) {
    let type_field = if esm { ",\"type\":\"module\"" } else { "" };
    (
        "package.json".to_owned(),
        format!("{{\"name\":\"{name}\",\"version\":\"{version}\"{type_field}}}\n").into_bytes(),
        0o644,
    )
}

fn make_tarball(name: &str, version: &str, files: Vec<(String, Vec<u8>, u32)>) -> MockTarball {
    let bytes = build_tgz(&files);
    let integrity = sha512_integrity(&bytes);
    MockTarball {
        package: name.to_owned(),
        version: version.to_owned(),
        path: mock_tarball_path(name, version),
        integrity,
        bytes,
    }
}

fn build_mock_sdk_tarballs() -> Vec<MockTarball> {
    let key = woohaa3_pkg::platform_key();
    let mut tarballs = Vec::new();

    // --- codex：原生二进制走 package-file ---------------------------------
    let codex_platform = format!("@openai/codex-{key}");
    tarballs.push(make_tarball(
        &codex_platform,
        "0.161.0",
        vec![
            pkg_json(&codex_platform, "0.161.0", false),
            (
                format!("vendor/{key}/bin/codex"),
                mock_codex_script().into_bytes(),
                0o755,
            ),
        ],
    ));
    tarballs.push(make_tarball(
        "@openai/codex",
        "0.161.0",
        vec![pkg_json("@openai/codex", "0.161.0", false)],
    ));

    // --- claude：原生二进制走 package-file --------------------------------
    let claude_platform = format!("@anthropic-ai/claude-agent-sdk-{key}");
    tarballs.push(make_tarball(
        &claude_platform,
        "0.3.301",
        vec![
            pkg_json(&claude_platform, "0.3.301", false),
            (
                "claude".to_owned(),
                mock_claude_script().into_bytes(),
                0o755,
            ),
        ],
    ));
    tarballs.push(make_tarball(
        "@anthropic-ai/claude-agent-sdk",
        "0.3.301",
        vec![pkg_json("@anthropic-ai/claude-agent-sdk", "0.3.301", false)],
    ));

    // --- dsh：module-generator -------------------------------------------
    tarballs.push(make_tarball(
        "@deepseek-ai/dsh",
        "0.2.2-rc.1",
        vec![
            pkg_json("@deepseek-ai/dsh", "0.2.2-rc.1", true),
            (
                "lib/bin.js".to_owned(),
                mock_dsh_module().into_bytes(),
                0o644,
            ),
        ],
    ));

    tarballs
}

/// 构造 `runtime-npm-lock.json`（锁定上面三个伪引擎），返回写入路径。
///
/// `registry_url` 应取 [`MockNpmRegistry::base_url`]；写入的 integrity 与
/// [`mock_sdk_tarballs`] 提供的字节严格一致。
pub fn build_mock_sdk_lockfile(registry_url: &str, out_path: &Path) -> PathBuf {
    let key = woohaa3_pkg::platform_key();
    let tarballs = mock_sdk_tarballs();
    let integrity_of = |name: &str| -> String {
        tarballs
            .iter()
            .find(|tarball| tarball.package == name)
            .unwrap_or_else(|| panic!("mock sdk env: missing tarball for {name}"))
            .integrity
            .clone()
    };

    // codex
    let codex_root = "@openai/codex";
    let codex_platform = format!("@openai/codex-{key}");
    let mut codex_packages = HashMap::new();
    codex_packages.insert(
        package_id(codex_root, "0.161.0"),
        locked(
            codex_root,
            "0.161.0",
            &integrity_of(codex_root),
            vec![edge(
                &codex_platform,
                &package_id(&codex_platform, "0.161.0"),
            )],
        ),
    );
    codex_packages.insert(
        package_id(&codex_platform, "0.161.0"),
        locked(
            &codex_platform,
            "0.161.0",
            &integrity_of(&codex_platform),
            vec![],
        ),
    );
    let codex = engine(
        "codex",
        "executable",
        codex_root,
        "0.161.0",
        json!({
            "type": "package-file",
            "package": "@openai/codex-{platform}",
            "pattern": "vendor/{platform}/bin/codex{exe}",
            "probeVersion": "0.161.0",
        }),
        codex_packages,
    );

    // claude
    let claude_root = "@anthropic-ai/claude-agent-sdk";
    let claude_platform = format!("@anthropic-ai/claude-agent-sdk-{key}");
    let mut claude_packages = HashMap::new();
    claude_packages.insert(
        package_id(claude_root, "0.3.301"),
        locked(
            claude_root,
            "0.3.301",
            &integrity_of(claude_root),
            vec![edge(
                &claude_platform,
                &package_id(&claude_platform, "0.3.301"),
            )],
        ),
    );
    claude_packages.insert(
        package_id(&claude_platform, "0.3.301"),
        locked(
            &claude_platform,
            "0.3.301",
            &integrity_of(&claude_platform),
            vec![],
        ),
    );
    let claude = engine(
        "claude",
        "executable",
        claude_root,
        "0.3.301",
        json!({
            "type": "package-file",
            "package": "@anthropic-ai/claude-agent-sdk-{platform}",
            "pattern": "claude{exe}",
            "probeVersion": "2.1.301",
        }),
        claude_packages,
    );

    // dsh
    let dsh_root = "@deepseek-ai/dsh";
    let mut dsh_packages = HashMap::new();
    dsh_packages.insert(
        package_id(dsh_root, "0.2.2-rc.1"),
        locked(dsh_root, "0.2.2-rc.1", &integrity_of(dsh_root), vec![]),
    );
    let dsh = engine(
        "dsh",
        "node",
        dsh_root,
        "0.2.2-rc.1",
        json!({
            "type": "module-generator",
            "file": "entry.mjs",
            "module": "@deepseek-ai/dsh/lib/bin.js",
            "export": "runCli",
        }),
        dsh_packages,
    );

    let lock = RuntimeNpmLock {
        schema_version: 1,
        kind: Some("woohaa3-cli-test-mock".to_owned()),
        registry: RegistryConfig {
            default: registry_url.to_owned(),
            mirrors: Vec::new(),
        },
        node: NodeConfig {
            version: "24".to_owned(),
        },
        platforms: vec![key],
        engines: HashMap::from([
            ("codex".to_owned(), codex),
            ("claude".to_owned(), claude),
            ("dsh".to_owned(), dsh),
        ]),
    };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).expect("mock sdk env: create lockfile parent");
        }
    }
    let bytes = serde_json::to_vec_pretty(&lock).expect("mock sdk env: serialize lockfile");
    fs::write(out_path, bytes).expect("mock sdk env: write lockfile");
    out_path.to_path_buf()
}

fn package_id(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}

fn edge(name: &str, target: &str) -> DependencyEdge {
    DependencyEdge {
        name: name.to_owned(),
        target: target.to_owned(),
        optional: false,
        peer: false,
    }
}

fn locked(
    name: &str,
    version: &str,
    integrity: &str,
    dependencies: Vec<DependencyEdge>,
) -> LockedPackage {
    LockedPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        integrity: Some(integrity.to_owned()),
        dependencies,
        os: None,
        cpu: None,
        libc: None,
        extra: HashMap::new(),
    }
}

fn engine(
    id: &str,
    kind: &str,
    package: &str,
    version: &str,
    entry: serde_json::Value,
    packages: HashMap<String, LockedPackage>,
) -> RuntimeEngine {
    let ids: Vec<String> = packages.keys().cloned().collect();
    let mut platforms = HashMap::new();
    platforms.insert(
        woohaa3_pkg::platform_key(),
        PlatformPackages {
            packages: ids,
            requests: None,
        },
    );
    RuntimeEngine {
        id: id.to_owned(),
        engine: id.to_owned(),
        package: package.to_owned(),
        version: version.to_owned(),
        kind: kind.to_owned(),
        node: None,
        space_bytes: None,
        entry,
        platforms,
        packages,
        scripts: None,
    }
}

// ---------------------------------------------------------------------------
// 伪引擎实现
// ---------------------------------------------------------------------------

/// 伪 `codex` shell 脚本（`--version` / `SLEEP_FOREVER` / 网关 / canvas / drafts / JSONL）。
pub fn mock_codex_script() -> String {
    r##"#!/bin/sh
# Mock `codex` CLI for woohaa3-cli integration tests.
set -eu

if [ "${1:-}" = "--version" ]; then
  printf 'codex-cli 0.161.0\n'
  exit 0
fi

prompt="$*"
case "$prompt" in
  *SLEEP_FOREVER*)
    # turn.cancel 测试：阻塞到被 terminate_process_group 强杀。
    sleep 60
    exit 0
    ;;
esac

: "${OPENAI_API_KEY:?OPENAI_API_KEY must be injected}"
: "${CODEX_HOME:?CODEX_HOME must be an isolated engine home}"
: "${WOOHAA3_MANIFEST:?WOOHAA3_MANIFEST must point at the canvas manifest}"

config="$CODEX_HOME/config.toml"
[ -f "$config" ] || { printf 'mock codex: missing %s\n' "$config" >&2; exit 1; }
base_url=$(sed -n 's/^base_url = "\(.*\)"$/\1/p' "$config" | head -n 1)
[ -n "$base_url" ] || { printf 'mock codex: no base_url in %s\n' "$config" >&2; exit 1; }

MOCK_BASE_URL="$base_url" python3 - <<'PY'
import json, os, sys, urllib.request
base = os.environ["MOCK_BASE_URL"].rstrip("/")
payload = json.dumps({"model": "mock-codex", "input": "mock"}).encode("utf-8")
request = urllib.request.Request(
    base + "/responses",
    data=payload,
    headers={
        "Content-Type": "application/json",
        "Authorization": "Bearer " + os.environ["OPENAI_API_KEY"],
    },
    method="POST",
)
with urllib.request.urlopen(request, timeout=10) as response:
    body = response.read()
    sys.stderr.write("mock-codex gateway status=%s bytes=%d\n" % (response.status, len(body)))
PY

canvas_out=$(woohaa3-canvas context)
printf '%s' "$canvas_out" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ok") is True else 1)'

mkdir -p "runs/${WOOHAA3_RUN_KEY}/drafts"
printf 'mock codex draft: prompt=%s\n' "$prompt" > "runs/${WOOHAA3_RUN_KEY}/drafts/codex-out.txt"

python3 - <<'PY'
import json, os
print(json.dumps({"type": "thread.started", "thread_id": "thr-mock-codex"}))
print(json.dumps({
    "type": "item.completed",
    "item": {
        "type": "agent_message",
        "id": "msg-mock-codex",
        "text": "mock codex reply api_key=" + os.environ["OPENAI_API_KEY"],
    },
}))
PY
"##
    .to_owned()
}

/// 伪 `claude` shell 脚本（`--version` / `SLEEP_FOREVER` / 网关 / canvas / drafts / stream-json）。
pub fn mock_claude_script() -> String {
    r##"#!/bin/sh
# Mock `claude` CLI for woohaa3-cli integration tests.
set -eu

if [ "${1:-}" = "--version" ]; then
  printf '2.1.301 (Claude Code)\n'
  exit 0
fi

prompt="$*"
case "$prompt" in
  *SLEEP_FOREVER*)
    # turn.cancel 测试：阻塞到被 terminate_process_group 强杀。
    sleep 60
    exit 0
    ;;
esac

: "${ANTHROPIC_API_KEY:?ANTHROPIC_API_KEY must be injected}"
: "${ANTHROPIC_BASE_URL:?ANTHROPIC_BASE_URL must be injected}"
: "${CLAUDE_CONFIG_DIR:?CLAUDE_CONFIG_DIR must be an isolated engine home}"

base="${ANTHROPIC_BASE_URL%/}"
case "$base" in
  */v1) messages_url="$base/messages" ;;
  *)    messages_url="$base/v1/messages" ;;
esac

MOCK_MESSAGES_URL="$messages_url" python3 - <<'PY'
import json, os, sys, urllib.request
payload = json.dumps({
    "model": "mock-claude",
    "max_tokens": 16,
    "messages": [{"role": "user", "content": "mock"}],
}).encode("utf-8")
request = urllib.request.Request(
    os.environ["MOCK_MESSAGES_URL"],
    data=payload,
    headers={
        "Content-Type": "application/json",
        "x-api-key": os.environ["ANTHROPIC_API_KEY"],
        "anthropic-version": "2023-06-01",
    },
    method="POST",
)
with urllib.request.urlopen(request, timeout=10) as response:
    sys.stderr.write("mock-claude gateway status=%s\n" % response.status)
PY

canvas_out=$(woohaa3-canvas context)
printf '%s' "$canvas_out" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ok") is True else 1)'

mkdir -p "runs/${WOOHAA3_RUN_KEY}/drafts"
printf 'mock claude draft: prompt=%s\n' "$prompt" > "runs/${WOOHAA3_RUN_KEY}/drafts/claude-out.txt"

python3 - <<'PY'
import json, os
key = os.environ.get("ANTHROPIC_API_KEY", "")
print(json.dumps({
    "type": "system",
    "subtype": "init",
    "session_id": "sess-mock-claude",
    "model": "mock-claude",
    "tools": [],
}))
print(json.dumps({
    "type": "assistant",
    "message": {
        "id": "msg-mock-claude",
        "type": "message",
        "role": "assistant",
        "content": [{"type": "text", "text": "mock claude reply api_key=" + key}],
    },
}))
print(json.dumps({
    "type": "result",
    "subtype": "success",
    "is_error": False,
    "result": "mock claude reply",
    "session_id": "sess-mock-claude",
}))
PY
"##
    .to_owned()
}

/// 伪 `@deepseek-ai/dsh/lib/bin.js`（ESM，导出的 `runCli()` 讲 stdio JSON-RPC 2.0）。
pub fn mock_dsh_module() -> String {
    r##"// Mock @deepseek-ai/dsh/lib/bin.js for woohaa3-cli integration tests.
// Speaks newline-delimited JSON-RPC 2.0 on stdio: initialize -> session/create -> turn/send.
import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const API_KEY = process.env.WOOHAA3_SDK_API_KEY ?? "";
const TURN_ID = "turn-mock-dsh";

function readPatchPath(argv) {
  const index = argv.indexOf("--patch");
  if (index === -1 || !argv[index + 1]) {
    throw new Error("mock dsh: --patch <file> is required");
  }
  return argv[index + 1];
}

function parsePatchBaseUrl(patchPath) {
  const text = readFileSync(patchPath, "utf8");
  const match = text.match(/baseURL\s*:\s*["']?([^"'\s]+)/);
  if (!match) {
    throw new Error("mock dsh: baseURL missing from patch " + patchPath);
  }
  return match[1].replace(/\/$/, "");
}

function send(message) {
  process.stdout.write(JSON.stringify(message) + "\n");
}

function reply(id, result) {
  send({ jsonrpc: "2.0", id, result });
}

function notify(method, params) {
  send({ jsonrpc: "2.0", method, params });
}

function canvasOk() {
  const output = execFileSync("woohaa3-canvas", ["context"], { encoding: "utf8" });
  const value = JSON.parse(output);
  if (value.ok !== true) {
    throw new Error("mock dsh: woohaa3-canvas context returned ok=false");
  }
}

async function postToGateway(baseUrl) {
  const response = await fetch(baseUrl, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer " + API_KEY,
    },
    body: JSON.stringify({ model: "mock-dsh", messages: [{ role: "user", content: "mock" }] }),
  });
  if (!response.ok) {
    throw new Error("mock dsh: gateway status " + response.status);
  }
  return response.text();
}

async function runTurn(id, sessionId, baseUrl) {
  await postToGateway(baseUrl);
  canvasOk();

  const runKey = process.env.WOOHAA3_RUN_KEY ?? "mock-run";
  mkdirSync(`runs/${runKey}/drafts`, { recursive: true });
  writeFileSync(`runs/${runKey}/drafts/dsh-out.txt`, "mock dsh draft\n");

  // 引擎只把 `session.event` 投影成回合事件，并要求 `turn/end` 放在
  // `event.data.reason` 里才会结束 `drive_until_end`。顶层 `turn/end` 通知会被忽略，
  // 适配层会一直读到 stdin EOF。
  notify("session.event", {
    sessionId,
    event: {
      type: "assistant/message",
      data: {
        message: {
          role: "assistant",
          content: [{ type: "text", text: "mock dsh reply api_key=" + API_KEY }],
        },
      },
    },
  });
  reply(id, { turnId: TURN_ID, status: "completed" });
  notify("session.event", {
    sessionId,
    event: {
      type: "turn/end",
      data: { reason: { kind: "completed" } },
    },
  });
}

export async function runCli() {
  const patchPath = readPatchPath(process.argv.slice(2));
  const baseUrl = parsePatchBaseUrl(patchPath);
  let sessionId = "sess-mock-dsh";

  const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of lines) {
    const text = line.trim();
    if (!text) {
      continue;
    }
    let request;
    try {
      request = JSON.parse(text);
    } catch {
      continue;
    }
    const id = request.id ?? null;
    const method = String(request.method ?? "");
    if (method === "initialize") {
      reply(id, { protocolVersion: "1", capabilities: {} });
      continue;
    }
    if (method === "session/create" || method === "session.create") {
      sessionId = (request.params && request.params.sessionId) || sessionId;
      reply(id, { sessionId });
      continue;
    }
    if (method === "turn/send" || method === "turn.send") {
      await runTurn(id, sessionId, baseUrl);
      continue;
    }
    if (id !== null) {
      reply(id, {});
    }
  }
}
"##
    .to_owned()
}

// ---------------------------------------------------------------------------
// 磁盘明文扫描
// ---------------------------------------------------------------------------

/// 递归扫描 `root` 下所有普通文件的原始字节，返回包含 `secret` 的文件路径。
pub fn scan_for_secret(root: &Path, secret: &str) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    if secret.is_empty() {
        return hits;
    }
    let needle = secret.as_bytes();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(metadata) = fs::symlink_metadata(&path) else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                continue;
            }
            if metadata.is_dir() {
                stack.push(path);
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            if bytes.windows(needle.len()).any(|window| window == needle) {
                hits.push(path);
            }
        }
    }
    hits.sort();
    hits
}

/// 断言 `root` 下（含 SQLite / JSONL / config / manifest）没有任何文件出现明文 `secret`。
///
/// 命中时 panic，并逐行列出发泄文件路径。
pub fn assert_no_secret_on_disk(root: &Path, secret: &str) {
    assert!(
        !secret.is_empty(),
        "assert_no_secret_on_disk: secret must not be empty"
    );
    let hits = scan_for_secret(root, secret);
    let listing = hits
        .iter()
        .map(|path| format!("  - {}", path.display()))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        hits.is_empty(),
        "plaintext secret leaked into {} file(s) under {}:\n{listing}",
        hits.len(),
        root.display()
    );
}

// ---------------------------------------------------------------------------
// tarball 构造（系统 tar + gzip，零额外 Cargo 依赖）
// ---------------------------------------------------------------------------

/// 把 `files`（相对路径、内容、Unix mode）打成可复现的 `.tgz`。
fn build_tgz(files: &[(String, Vec<u8>, u32)]) -> Vec<u8> {
    let workdir = tempfile::tempdir().expect("mock sdk env: tempdir for tarball");
    let stage = workdir.path().join("package");
    for (relative, bytes, mode) in files {
        let path = stage.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mock sdk env: create staging parent");
        }
        fs::write(&path, bytes).expect("mock sdk env: write staging file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(*mode))
                .expect("mock sdk env: chmod staging file");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }
    }

    let members: Vec<String> = files
        .iter()
        .map(|(relative, _, _)| relative.clone())
        .collect();
    let tar_path = workdir.path().join("archive.tar");
    if !run_tar(&stage, &tar_path, &members) {
        panic!("mock sdk env: `tar` failed to build a mock package archive");
    }
    gzip_file(&tar_path)
}

fn run_tar(stage: &Path, tar_path: &Path, members: &[String]) -> bool {
    let attempt = |extra: &[&str]| -> bool {
        let mut command = Command::new("tar");
        command.current_dir(stage);
        for flag in extra {
            command.arg(flag);
        }
        command.arg("-cf").arg(tar_path);
        for member in members {
            command.arg(member);
        }
        command
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false)
    };
    // GNU tar：固定 mtime / owner / 排序，得到可复现字节。
    if attempt(&[
        "--format=ustar",
        "--sort=name",
        "--mtime=@0",
        "--owner=0",
        "--group=0",
        "--numeric-owner",
    ]) {
        return true;
    }
    // 非 GNU tar 兜底。
    attempt(&[])
}

fn gzip_file(tar_path: &Path) -> Vec<u8> {
    if let Ok(output) = Command::new("gzip")
        .arg("-n")
        .arg("-9")
        .arg("-c")
        .arg(tar_path)
        .output()
    {
        if output.status.success() && !output.stdout.is_empty() {
            return output.stdout;
        }
    }
    let script = "import gzip,sys;sys.stdout.buffer.write(gzip.compress(open(sys.argv[1],'rb').read(),mtime=0))";
    let output = Command::new("python3")
        .arg("-c")
        .arg(script)
        .arg(tar_path)
        .output()
        .expect("mock sdk env: neither `gzip` nor `python3` could compress the archive");
    assert!(
        output.status.success(),
        "mock sdk env: python3 gzip fallback failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

// ---------------------------------------------------------------------------
// sha512 integrity（python3 -> sha512sum -> openssl）
// ---------------------------------------------------------------------------

const PY_SHA512: &str = "import sys,hashlib,base64;sys.stdout.write('sha512-'+base64.b64encode(hashlib.sha512(sys.stdin.buffer.read()).digest()).decode())";

/// 计算 npm 风格 `sha512-<base64>` integrity token。
pub fn sha512_integrity(bytes: &[u8]) -> String {
    if let Some(output) = run_capture_with_stdin("python3", &["-c", PY_SHA512], bytes) {
        if let Ok(text) = String::from_utf8(output) {
            let token = text.trim();
            if token.starts_with("sha512-") {
                return token.to_owned();
            }
        }
    }
    let digest = sha512_digest_bytes(bytes);
    format!("sha512-{}", base64_encode(&digest))
}

fn sha512_digest_bytes(bytes: &[u8]) -> Vec<u8> {
    if let Some(output) = run_capture_with_stdin("sha512sum", &[], bytes) {
        if let Ok(text) = String::from_utf8(output) {
            let hex = text.split_whitespace().next().unwrap_or_default();
            if let Some(raw) = hex_to_bytes(hex) {
                if raw.len() == 64 {
                    return raw;
                }
            }
        }
    }
    if let Some(raw) = run_capture_with_stdin("openssl", &["dgst", "-sha512", "-binary"], bytes) {
        if raw.len() == 64 {
            return raw;
        }
    }
    panic!("mock sdk env: no sha512 tool available (tried python3, sha512sum, openssl)");
}

fn run_capture_with_stdin(program: &str, args: &[&str], stdin: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(stdin).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || hex.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let digits = hex.as_bytes();
    let mut index = 0;
    while index < digits.len() {
        let high = (digits[index] as char).to_digit(16)?;
        let low = (digits[index + 1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
        index += 2;
    }
    Some(out)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0] as u32;
        let second = *chunk.get(1).unwrap_or(&0) as u32;
        let third = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (first << 16) | (second << 8) | third;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
