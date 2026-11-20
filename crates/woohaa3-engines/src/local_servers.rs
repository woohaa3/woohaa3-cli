//! `local-agent` 三套本机引擎驱动：
//!
//! 1. **`codex-appserver`**（stdio JSON-RPC 2.0 协议）：
//!    `initialize` → `initialized` → `thread/start` 或 `thread/resume` → `turn/start`，
//!    流式投影助手增量文本、公开推理摘要（`item/reasoning/summaryTextDelta`）、工具调用与
//!    内建生图产物（`generated-image` / `imageGeneration`），取消时发送 `turn/interrupt`
//!    并经 [`woohaa3_proc::terminate_process_group`] 清理整棵进程树。
//! 2. **`opencode-server`**（本机回环 HTTP + SSE 协议）：
//!    校验 loopback HTTP URL，支持创建/复用会话（`POST /session`）、订阅 SSE 事件流
//!    （`GET /event`）与提交消息（`POST /session/{id}/message`，兼容直出 SSE 与 JSON），
//!    取消时调用 `POST /session/{id}/abort`。
//! 3. **`codebuddy-server`**（本机回环 HTTP / ACP stdio 双模协议）：
//!    HTTP 模式支持 OpenAI-compatible SSE（`/v1/chat/completions`）与 `/sessions/{id}/turns`；
//!    stdio 模式支持 ACP JSON-RPC 2.0（`initialize` → `session/new` / `session/load` →
//!    `session/set_model` → `session/prompt`），取消时发送取消指令并回收子进程组。
//!
//! 所有对外事件、最终文本与错误信息均经 [`Redactor`] 脱敏，不泄露凭据或原始隐式推理正文。

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use woohaa3_proc::ProcessIdentity;
use woohaa3_protocol::NormalizedTurnEvent;

use crate::redact::{Redactor, validate_base_url};
use crate::{EngineError, EngineRunHooks, EngineRunOutcome};

/// 失败信息里 stderr 尾部保留的最大字节数。
const STDERR_TAIL_BYTES: usize = 8 * 1024;
/// 单次 JSON-RPC 握手请求默认超时。
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(30);
/// 取消时等待子进程自行退出的宽限期，超时后升级进程组终止。
const INTERRUPT_WAIT_GRACE: Duration = Duration::from_millis(250);
/// `terminate_process_group` 的 SIGTERM → SIGKILL 宽限期。
const TERMINATE_GROUP_GRACE: Duration = Duration::from_millis(500);
/// 正常结束后等待持久子进程在 stdin EOF 后自行退出的宽限期。
const SHUTDOWN_EOF_GRACE: Duration = Duration::from_millis(300);
/// 取消通知 HTTP 请求的短超时，避免取消路径被无响应服务卡死。
const ABORT_HTTP_TIMEOUT: Duration = Duration::from_secs(2);
/// 工具失败摘要最大字符数。
const TOOL_DETAIL_LIMIT: usize = 400;

// ===========================================================================
// 公开请求结构
// ===========================================================================

/// `codex-appserver`（stdio JSON-RPC 2.0）单次 turn 请求。
#[derive(Clone, Default)]
pub struct CodexAppServerRequest {
    /// `codex` 可执行文件路径（支持测试注入 mock binary）。
    pub binary: PathBuf,
    /// 子进程与线程的工作目录。
    pub cwd: PathBuf,
    /// 用户提示词。
    pub prompt: String,
    /// 可选已有线程 id；非空时发送 `thread/resume`，否则发送 `thread/start`。
    pub thread_id: Option<String>,
    /// 可选模型名；为空时沿用 App Server 默认模型。
    pub model: String,
    /// 可选推理强度（如 `"low"` / `"medium"` / `"high"`）。
    pub reasoning_effort: Option<String>,
    /// 附加环境变量。
    pub env: Vec<(String, String)>,
    /// 追加在 `app-server` 之后的额外命令行参数。
    pub extra_args: Vec<String>,
}

impl fmt::Debug for CodexAppServerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodexAppServerRequest")
            .field("binary", &self.binary)
            .field("cwd", &self.cwd)
            .field("prompt_len", &self.prompt.len())
            .field("thread_id", &self.thread_id)
            .field("model", &self.model)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("env", &redacted_pairs_for_debug(&self.env))
            .field("extra_args", &self.extra_args)
            .finish()
    }
}

/// `opencode-server`（本机回环 HTTP server）单次 turn 请求。
#[derive(Clone, Default)]
pub struct OpenCodeServerRequest {
    /// `proc.ensure` 提供的 loopback HTTP base URL。
    pub base_url: String,
    /// 可选已有会话 id；非空时复用，否则调用 `POST /session` 创建。
    pub session_id: Option<String>,
    /// 用户提示词。
    pub prompt: String,
    /// 模型名（可为 `modelID` 或 `providerID/modelID`）。
    pub model: String,
    /// 可选 provider id；为空时尝试从 `model` 的 `providerID/modelID` 中拆分。
    pub provider_id: Option<String>,
    /// 附加 HTTP 请求头（敏感值在 Debug 与事件中自动脱敏）。
    pub headers: Vec<(String, String)>,
    /// 工作目录。
    pub cwd: PathBuf,
}

impl fmt::Debug for OpenCodeServerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenCodeServerRequest")
            .field("base_url", &self.base_url)
            .field("session_id", &self.session_id)
            .field("prompt_len", &self.prompt.len())
            .field("model", &self.model)
            .field("provider_id", &self.provider_id)
            .field("headers", &redacted_pairs_for_debug(&self.headers))
            .field("cwd", &self.cwd)
            .finish()
    }
}

/// `codebuddy-server`（本机回环 HTTP / ACP stdio 双模）单次 turn 请求。
#[derive(Clone, Default)]
pub struct CodeBuddyServerRequest {
    /// 本机回环 HTTP base URL；提供时优先走 HTTP 模式。
    pub base_url: Option<String>,
    /// ACP stdio 可执行文件路径；`base_url` 为空时走 stdio JSON-RPC 模式。
    pub binary: Option<PathBuf>,
    /// 可选已有会话 id。
    pub session_id: Option<String>,
    /// 用户提示词。
    pub prompt: String,
    /// 模型名；为空时沿用默认模型。
    pub model: String,
    /// 附加 HTTP 请求头（HTTP 模式使用）。
    pub headers: Vec<(String, String)>,
    /// 工作目录。
    pub cwd: PathBuf,
    /// 附加环境变量（stdio 模式使用）。
    pub env: Vec<(String, String)>,
}

impl fmt::Debug for CodeBuddyServerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeBuddyServerRequest")
            .field("base_url", &self.base_url)
            .field("binary", &self.binary)
            .field("session_id", &self.session_id)
            .field("prompt_len", &self.prompt.len())
            .field("model", &self.model)
            .field("headers", &redacted_pairs_for_debug(&self.headers))
            .field("cwd", &self.cwd)
            .field("env", &redacted_pairs_for_debug(&self.env))
            .finish()
    }
}

// ===========================================================================
// 公共校验与工具函数
// ===========================================================================

/// 校验本机服务回环 HTTP URL。
///
/// 复用 [`validate_base_url`] 拒绝空串、非法 URL 与内嵌 userinfo，并进一步限定
/// scheme 必须为 `http` 且 host 必须为 loopback（`127.0.0.1` / `localhost` / `[::1]` / `::1`）。
pub fn validate_loopback_url(raw: &str) -> Result<String, EngineError> {
    let normalized = validate_base_url(raw)?;
    let url = reqwest::Url::parse(&normalized)
        .map_err(|err| EngineError::InvalidBaseUrl(format!("loopback URL 无法解析: {err}")))?;
    if url.scheme() != "http" {
        return Err(EngineError::InvalidBaseUrl(
            "本地服务仅允许 loopback http URL".to_owned(),
        ));
    }
    if !matches!(
        url.host_str(),
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    ) {
        return Err(EngineError::InvalidBaseUrl(
            "本地服务仅允许 loopback host（127.0.0.1、localhost、[::1]、::1）".to_owned(),
        ));
    }
    Ok(normalized.trim_end_matches('/').to_owned())
}

fn build_loopback_client() -> Result<reqwest::Client, EngineError> {
    reqwest::Client::builder()
        .no_proxy()
        .build()
        .map_err(|err| EngineError::Protocol(format!("初始化 HTTP 客户端失败: {err}")))
}

fn build_header_map(headers: &[(String, String)]) -> Result<HeaderMap, EngineError> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let header_name = HeaderName::from_bytes(name.trim().as_bytes())
            .map_err(|err| EngineError::InvalidConfig(format!("非法 HTTP header 名 `{name}`: {err}")))?;
        let header_value = HeaderValue::from_str(value)
            .map_err(|err| EngineError::InvalidConfig(format!("非法 HTTP header 值 `{name}`: {err}")))?;
        map.insert(header_name, header_value);
    }
    Ok(map)
}

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("key")
        || lower.contains("password")
        || lower.contains("cookie")
        || lower.contains("credential")
}

fn redacted_pairs_for_debug(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
    pairs
        .iter()
        .map(|(k, v)| {
            if is_sensitive_key(k) {
                (k.as_str(), "[REDACTED]")
            } else {
                (k.as_str(), v.as_str())
            }
        })
        .collect()
}

/// 从请求头/环境变量中提取敏感值，构造附加脱敏器与调用方 [`Redactor`] 叠加使用。
fn build_request_redactor(pairs: &[(String, String)]) -> Redactor {
    let mut secrets = Vec::new();
    for (key, value) in pairs {
        if is_sensitive_key(key) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                secrets.push(trimmed.to_owned());
                if let Some(rest) = trimmed
                    .strip_prefix("Bearer ")
                    .or_else(|| trimmed.strip_prefix("bearer "))
                    .or_else(|| trimmed.strip_prefix("Basic "))
                {
                    let rest = rest.trim();
                    if !rest.is_empty() {
                        secrets.push(rest.to_owned());
                    }
                }
            }
        }
    }
    Redactor::new(secrets)
}

fn redact_text(primary: &Redactor, extra: &Redactor, text: &str) -> String {
    let first = primary.redact(text);
    extra.redact(&first)
}

fn redact_event(
    primary: &Redactor,
    extra: &Redactor,
    event: NormalizedTurnEvent,
) -> NormalizedTurnEvent {
    extra.redact_event(primary.redact_event(event))
}

fn emit_redacted(
    hooks: &EngineRunHooks,
    primary: &Redactor,
    extra: &Redactor,
    event: NormalizedTurnEvent,
) {
    hooks.emit(redact_event(primary, extra, event));
}

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn is_injectable_env(key: &str, value: &str) -> bool {
    !key.is_empty()
        && !key.contains('=')
        && !key.contains('\0')
        && !value.contains('\0')
        && !key.contains('\n')
        && !key.contains('\r')
}

fn resolve_binary(path: &Path) -> Result<PathBuf, EngineError> {
    if path.as_os_str().is_empty() {
        return Err(EngineError::BinaryNotFound(String::new()));
    }
    if path.is_file() {
        return Ok(path.to_path_buf());
    }
    if path.components().count() == 1
        && let Some(name) = path.file_name()
        && let Some(found) = find_executable_in_path(name, std::env::var_os("PATH").as_deref())
    {
        return Ok(found);
    }
    Err(EngineError::BinaryNotFound(path.display().to_string()))
}

fn find_executable_in_path(name: &OsStr, search_path: Option<&OsStr>) -> Option<PathBuf> {
    let search_path = search_path?;
    std::env::split_paths(search_path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(name))
        .find(|candidate| is_executable_file(candidate))
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = std::fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn spawn_isolated_stdio(
    binary: &Path,
    args: &[String],
    cwd: &Path,
    env: &[(String, String)],
    hooks: &EngineRunHooks,
) -> Result<(Child, i32), EngineError> {
    let mut std_cmd = std::process::Command::new(binary);
    woohaa3_proc::configure_isolated_group(&mut std_cmd);
    for arg in args {
        std_cmd.arg(arg);
    }
    if !cwd.as_os_str().is_empty() && cwd.exists() {
        std_cmd.current_dir(cwd);
    }
    std_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in env {
        if is_injectable_env(key, value) {
            std_cmd.env(key, value);
        }
    }

    let child = Command::from(std_cmd).spawn()?;
    let pid = child.id().unwrap_or(0);
    let pgid = woohaa3_proc::read_process_pgid(pid).unwrap_or(pid as i32);
    let identity = ProcessIdentity {
        pid,
        pgid,
        start_ticks: woohaa3_proc::read_process_start_ticks(pid),
        boot_id: woohaa3_proc::read_boot_id().unwrap_or_default(),
    };
    hooks.spawned(identity);
    Ok((child, pgid))
}

async fn drain_stderr(mut stderr: ChildStderr) -> String {
    let mut raw = Vec::new();
    if let Err(err) = stderr.read_to_end(&mut raw).await {
        tracing::debug!(error = %err, "读取本地引擎 stderr 失败");
    }
    tail(&String::from_utf8_lossy(&raw), STDERR_TAIL_BYTES)
}

fn tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let mut start = text.len() - max_bytes;
    while start < text.len() && !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

async fn terminate_group_async(pgid: i32, grace: Duration) {
    if pgid <= 0 {
        return;
    }
    let result = tokio::task::spawn_blocking(move || {
        woohaa3_proc::terminate_process_group(pgid, grace)
    })
    .await;
    match result {
        Ok(Ok(outcome)) => tracing::debug!(pgid, outcome = ?outcome, "已回收本地引擎进程组"),
        Ok(Err(err)) => tracing::debug!(pgid, error = %err, "回收本地引擎进程组返回错误"),
        Err(err) => tracing::warn!(pgid, error = %err, "等待进程组回收任务失败"),
    }
}

async fn reclaim_child_gracefully(child: &mut Child, pgid: i32, eof_grace: Duration) -> Option<i32> {
    match tokio::time::timeout(eof_grace, child.wait()).await {
        Ok(Ok(status)) => status.code(),
        Ok(Err(_)) => None,
        Err(_) => {
            terminate_group_async(pgid, TERMINATE_GROUP_GRACE).await;
            let _ = child.kill().await;
            child.wait().await.ok().and_then(|s| s.code())
        }
    }
}

async fn send_jsonl_line(stdin: &mut ChildStdin, payload: &Value) -> Result<(), EngineError> {
    let mut encoded = serde_json::to_string(payload)
        .map_err(|err| EngineError::Protocol(format!("JSON-RPC 编码失败: {err}")))?;
    encoded.push('\n');
    stdin.write_all(encoded.as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

fn bounded_tool_detail(text: &str) -> Option<String> {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.is_empty() {
        return None;
    }
    if flat.chars().count() <= TOOL_DETAIL_LIMIT {
        Some(flat)
    } else {
        let mut truncated: String = flat.chars().take(TOOL_DETAIL_LIMIT).collect();
        truncated.push('…');
        Some(truncated)
    }
}

fn tool_result_detail(value: &Value, depth: usize) -> Option<String> {
    if depth > 3 {
        return None;
    }
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => None,
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return None;
            }
            if (trimmed.starts_with('{') || trimmed.starts_with('['))
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
                && let Some(nested) = tool_result_detail(&parsed, depth + 1)
            {
                return Some(nested);
            }
            bounded_tool_detail(trimmed)
        }
        Value::Array(items) => items
            .iter()
            .find_map(|item| tool_result_detail(item, depth + 1)),
        Value::Object(map) => {
            if let Some(structured) = map.get("structuredContent").and_then(Value::as_object)
                && let Some(message) = structured.get("message").and_then(Value::as_str)
            {
                let rendered = match structured.get("code").and_then(Value::as_str) {
                    Some(code) => format!("[{code}] {message}"),
                    None => message.to_owned(),
                };
                return bounded_tool_detail(&rendered);
            }
            if let Some(error) = map.get("error") {
                match error {
                    Value::String(text) => return bounded_tool_detail(text),
                    Value::Object(err_map) => {
                        if let Some(msg) = err_map.get("message").and_then(Value::as_str) {
                            return bounded_tool_detail(msg);
                        }
                    }
                    _ => {}
                }
            }
            if let Some(msg) = map.get("message").and_then(Value::as_str) {
                return bounded_tool_detail(msg);
            }
            if let Some(text) = map.get("text").and_then(Value::as_str) {
                return bounded_tool_detail(text);
            }
            map.get("content")
                .and_then(|content| tool_result_detail(content, depth + 1))
        }
    }
}

fn tool_result_failed(value: &Value) -> bool {
    match value {
        Value::String(text) => serde_json::from_str::<Value>(text)
            .map(|parsed| tool_result_failed(&parsed))
            .unwrap_or(false),
        Value::Array(items) => items.iter().any(tool_result_failed),
        Value::Object(map) => {
            if map.get("isError").and_then(Value::as_bool) == Some(true)
                || map.get("ok").and_then(Value::as_bool) == Some(false)
            {
                return true;
            }
            if map.get("structuredContent").is_some_and(tool_result_failed)
                || map.get("content").is_some_and(tool_result_failed)
            {
                return true;
            }
            map.get("type").and_then(Value::as_str) == Some("text")
                && map.get("text").is_some_and(tool_result_failed)
        }
        _ => false,
    }
}

// ===========================================================================
// 增量 SSE 解析器（安全处理跨分片多字节 UTF-8）
// ===========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    event: String,
    data: String,
}

#[derive(Debug, Default)]
struct SseParser {
    pending_bytes: Vec<u8>,
    buffer: String,
}

impl SseParser {
    fn push_bytes(&mut self, bytes: &[u8]) -> Vec<SseEvent> {
        self.pending_bytes.extend_from_slice(bytes);
        let decoded = match std::str::from_utf8(&self.pending_bytes) {
            Ok(valid) => {
                let s = valid.to_owned();
                self.pending_bytes.clear();
                s
            }
            Err(err) => {
                let valid_up_to = err.valid_up_to();
                let mut s = String::from_utf8_lossy(&self.pending_bytes[..valid_up_to]).into_owned();
                if let Some(error_len) = err.error_len() {
                    s.push('\u{FFFD}');
                    self.pending_bytes.drain(..valid_up_to + error_len);
                } else {
                    self.pending_bytes.drain(..valid_up_to);
                }
                s
            }
        };
        self.push_str(&decoded)
    }

    fn push_str(&mut self, chunk: &str) -> Vec<SseEvent> {
        self.buffer.push_str(chunk);
        let mut events = Vec::new();
        while let Some((idx, sep_len)) = find_sse_separator(&self.buffer) {
            let block = self.buffer[..idx].trim_end_matches('\r').to_owned();
            self.buffer.drain(..idx + sep_len);
            if let Some(ev) = parse_sse_block(&block) {
                events.push(ev);
            }
        }
        events
    }

    fn flush(&mut self) -> Vec<SseEvent> {
        if !self.pending_bytes.is_empty() {
            let tail_str = String::from_utf8_lossy(&self.pending_bytes).into_owned();
            self.pending_bytes.clear();
            self.buffer.push_str(&tail_str);
        }
        let mut events = self.push_str("");
        let remaining = self.buffer.trim().to_owned();
        self.buffer.clear();
        if !remaining.is_empty()
            && let Some(ev) = parse_sse_block(&remaining)
        {
            events.push(ev);
        }
        events
    }
}

fn find_sse_separator(buf: &str) -> Option<(usize, usize)> {
    let lf = buf.find("\n\n").map(|idx| (idx, 2));
    let crlf = buf.find("\r\n\r\n").map(|idx| (idx, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn parse_sse_block(block: &str) -> Option<SseEvent> {
    let mut event = "message".to_owned();
    let mut data_lines = Vec::new();
    for raw_line in block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                event = trimmed.to_owned();
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            let value = rest.strip_prefix(' ').unwrap_or(rest);
            data_lines.push(value);
        }
    }
    if data_lines.is_empty() {
        return None;
    }
    Some(SseEvent {
        event,
        data: data_lines.join("\n"),
    })
}

// ===========================================================================
// 1. codex-appserver（stdio JSON-RPC 2.0）
// ===========================================================================

/// 运行一次 `codex-appserver` stdio JSON-RPC turn。
///
/// 握手序列：`initialize` → `initialized` → `thread/resume`（若提供 `thread_id`）或
/// `thread/start` → `turn/start`。流式投影增量文本、`summaryTextDelta`、工具事件与
/// `generated-image` 产物事件；取消时发送 `turn/interrupt` 并在宽限后终止整组子进程。
pub async fn run_codex_appserver(
    req: &CodexAppServerRequest,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    if req.prompt.trim().is_empty() {
        return Err(EngineError::InvalidConfig("prompt 不能为空".to_owned()));
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let binary = resolve_binary(&req.binary)?;
    let extra_redactor = build_request_redactor(&req.env);

    let mut args = Vec::with_capacity(1 + req.extra_args.len());
    args.push("app-server".to_owned());
    args.extend(req.extra_args.iter().cloned());

    let (mut child, pgid) = spawn_isolated_stdio(&binary, &args, &req.cwd, &req.env, hooks)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| EngineError::Protocol("codex-appserver stdin 未被捕获".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::Protocol("codex-appserver stdout 未被捕获".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| EngineError::Protocol("codex-appserver stderr 未被捕获".to_owned()))?;
    let stderr_task = tokio::spawn(drain_stderr(stderr));

    let mut lines = BufReader::new(stdout).lines();
    let mut decoder = CodexAppServerDecoder::new();
    let mut next_id: u64 = 1;
    let mut active_thread_id: Option<String> = None;
    let mut active_turn_id: Option<String> = None;

    let run_result: Result<EngineRunOutcome, EngineError> = async {
        // 1. initialize
        let init_id = next_id;
        next_id += 1;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "clientInfo": {
                    "name": "woohaa3-cli",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "capabilities": {
                    "experimentalApi": true,
                },
            },
        });
        send_jsonl_line(&mut stdin, &init_req).await?;
        match codex_wait_response(
            &mut stdin,
            &mut lines,
            init_id,
            DEFAULT_RPC_TIMEOUT,
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await
        {
            Ok(_) => {}
            Err(EngineError::Protocol(msg)) if msg.to_ascii_lowercase().contains("already initialized") => {}
            Err(err) => return Err(err),
        }

        // 2. initialized notification
        let initialized_notif = json!({
            "jsonrpc": "2.0",
            "method": "initialized",
            "params": {},
        });
        send_jsonl_line(&mut stdin, &initialized_notif).await?;

        // 3. thread/resume or thread/start
        let thread_req_id = next_id;
        next_id += 1;
        let mut thread_params = Map::new();
        if !req.cwd.as_os_str().is_empty() {
            thread_params.insert(
                "cwd".to_owned(),
                Value::String(req.cwd.to_string_lossy().into_owned()),
            );
        }
        thread_params.insert("approvalPolicy".to_owned(), Value::String("never".to_owned()));
        if !req.model.trim().is_empty() {
            thread_params.insert("model".to_owned(), Value::String(req.model.trim().to_owned()));
        }

        let requested_thread_id = req
            .thread_id
            .as_deref()
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        let (thread_method, resumed) = if let Some(tid) = &requested_thread_id {
            thread_params.insert("threadId".to_owned(), Value::String(tid.clone()));
            ("thread/resume", true)
        } else {
            ("thread/start", false)
        };
        let thread_req = json!({
            "jsonrpc": "2.0",
            "id": thread_req_id,
            "method": thread_method,
            "params": Value::Object(thread_params),
        });
        send_jsonl_line(&mut stdin, &thread_req).await?;

        let thread_result = codex_wait_response(
            &mut stdin,
            &mut lines,
            thread_req_id,
            DEFAULT_RPC_TIMEOUT,
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await?;

        let thread_id = extract_codex_thread_id(&thread_result)
            .or_else(|| requested_thread_id.clone())
            .or_else(|| decoder.thread_id.clone())
            .ok_or_else(|| {
                EngineError::Protocol("codex-appserver 未返回 threadId".to_owned())
            })?;
        active_thread_id = Some(thread_id.clone());
        decoder.set_thread_id(thread_id.clone());
        emit_redacted(
            hooks,
            redactor,
            &extra_redactor,
            NormalizedTurnEvent::Stage {
                stage: if resumed {
                    "thread_resumed".to_owned()
                } else {
                    "thread_started".to_owned()
                },
                detail: Some(thread_id.clone()),
                summary: None,
            },
        );

        // 4. turn/start
        let turn_req_id = next_id;
        next_id += 1;
        let mut turn_params = Map::new();
        turn_params.insert("threadId".to_owned(), Value::String(thread_id.clone()));
        turn_params.insert("summary".to_owned(), Value::String("concise".to_owned()));
        turn_params.insert(
            "input".to_owned(),
            json!([{ "type": "text", "text": req.prompt }]),
        );
        if let Some(effort) = req
            .reasoning_effort
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            turn_params.insert("effort".to_owned(), Value::String(effort.to_owned()));
        }
        let turn_req = json!({
            "jsonrpc": "2.0",
            "id": turn_req_id,
            "method": "turn/start",
            "params": Value::Object(turn_params),
        });
        send_jsonl_line(&mut stdin, &turn_req).await?;

        let turn_result = codex_wait_response(
            &mut stdin,
            &mut lines,
            turn_req_id,
            DEFAULT_RPC_TIMEOUT,
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await?;
        if let Some(turn_id) = extract_codex_turn_id(&turn_result).or_else(|| decoder.turn_id.clone())
        {
            active_turn_id = Some(turn_id.clone());
            decoder.set_turn_id(turn_id);
        }

        // 5. 流式读取通知直至 turn/completed / turn/failed / error / EOF / 取消
        while !decoder.settled {
            let next_line = tokio::select! {
                biased;
                _ = hooks.cancel.cancelled() => {
                    return Err(EngineError::Cancelled);
                }
                line = lines.next_line() => line?,
            };
            let Some(line) = next_line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                return Err(EngineError::Protocol(format!(
                    "codex-appserver 输出非 JSON 帧: {}",
                    redact_text(redactor, &extra_redactor, trimmed)
                )));
            };
            if value.get("method").is_some() && value.get("id").is_some() {
                // 服务端回调请求（如未知审批请求）默认拒绝，避免阻塞协议流。
                if let Some(req_id) = value.get("id").cloned() {
                    let reply = json!({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": { "code": -32601, "message": "method not supported by client" },
                    });
                    let _ = send_jsonl_line(&mut stdin, &reply).await;
                }
                continue;
            }
            for event in decoder.handle_notification(&value) {
                emit_redacted(hooks, redactor, &extra_redactor, event);
            }
            if active_turn_id.is_none()
                && let Some(tid) = decoder.turn_id.clone()
            {
                active_turn_id = Some(tid);
            }
        }

        if decoder.cancelled {
            return Err(EngineError::Cancelled);
        }

        if let Some((code, message)) = decoder.failure.take() {
            let redacted_msg = redact_text(redactor, &extra_redactor, &message);
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Failed {
                    code,
                    message: redacted_msg.clone(),
                },
            );
            return Err(EngineError::ProcessFailed {
                code: None,
                message: redacted_msg,
            });
        }

        let final_text = if decoder.assistant_text.is_empty() {
            None
        } else {
            Some(redact_text(redactor, &extra_redactor, &decoder.assistant_text))
        };
        let native_session_id = Some(thread_id);
        Ok(EngineRunOutcome {
            final_text,
            native_session_id,
            exit_code: None,
        })
    }
    .await;

    // 回收子进程与 stderr 任务
    match run_result {
        Err(EngineError::Cancelled) => {
            if let Some(thread_id) = active_thread_id {
                let mut interrupt_params = Map::new();
                interrupt_params.insert("threadId".to_owned(), Value::String(thread_id));
                if let Some(turn_id) = active_turn_id {
                    interrupt_params.insert("turnId".to_owned(), Value::String(turn_id));
                }
                let interrupt_req = json!({
                    "jsonrpc": "2.0",
                    "id": next_id,
                    "method": "turn/interrupt",
                    "params": Value::Object(interrupt_params),
                });
                let _ = send_jsonl_line(&mut stdin, &interrupt_req).await;
            }
            drop(stdin);
            let _ = reclaim_child_gracefully(&mut child, pgid, INTERRUPT_WAIT_GRACE).await;
            stderr_task.abort();
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Cancelled {
                    reason: Some("cancelled".to_owned()),
                },
            );
            Err(EngineError::Cancelled)
        }
        Ok(mut outcome) => {
            drop(stdin);
            let exit_code = reclaim_child_gracefully(&mut child, pgid, SHUTDOWN_EOF_GRACE).await;
            let _ = stderr_task.await;
            outcome.exit_code = exit_code;
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Completed {
                    final_text: outcome.final_text.clone(),
                    native_session_id: outcome.native_session_id.clone(),
                    exit_code: outcome.exit_code,
                },
            );
            Ok(outcome)
        }
        Err(err) => {
            drop(stdin);
            let exit_code = reclaim_child_gracefully(&mut child, pgid, SHUTDOWN_EOF_GRACE).await;
            let stderr_tail = stderr_task.await.unwrap_or_default();
            match err {
                EngineError::ProcessFailed { code, message } => Err(EngineError::ProcessFailed {
                    code: code.or(exit_code),
                    message: redact_text(redactor, &extra_redactor, &message),
                }),
                EngineError::Protocol(msg) if !stderr_tail.trim().is_empty() => {
                    let combined = format!("{msg}\n{}", stderr_tail.trim());
                    Err(EngineError::Protocol(redact_text(
                        redactor,
                        &extra_redactor,
                        &combined,
                    )))
                }
                other => Err(other),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn codex_wait_response(
    stdin: &mut ChildStdin,
    lines: &mut tokio::io::Lines<BufReader<ChildStdout>>,
    expected_id: u64,
    timeout: Duration,
    decoder: &mut CodexAppServerDecoder,
    redactor: &Redactor,
    extra_redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<Value, EngineError> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(EngineError::Protocol(format!(
                "codex-appserver RPC 请求 id={expected_id} 超时"
            )));
        }
        let next_line = tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
            _ = tokio::time::sleep(remaining) => {
                return Err(EngineError::Protocol(format!(
                    "codex-appserver RPC 请求 id={expected_id} 超时"
                )));
            }
            line = lines.next_line() => line?,
        };
        let Some(line) = next_line else {
            return Err(EngineError::Protocol(format!(
                "codex-appserver 在等待响应 id={expected_id} 时提前关闭 stdout"
            )));
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return Err(EngineError::Protocol(format!(
                "codex-appserver 输出非 JSON 帧: {}",
                redact_text(redactor, extra_redactor, trimmed)
            )));
        };

        if value.get("id").and_then(Value::as_u64) == Some(expected_id)
            && value.get("method").is_none()
        {
            if let Some(error) = value.get("error") {
                let msg = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("codex-appserver JSON-RPC 错误");
                return Err(EngineError::Protocol(redact_text(
                    redactor,
                    extra_redactor,
                    msg,
                )));
            }
            return Ok(value.get("result").cloned().unwrap_or_else(|| json!({})));
        }

        if value.get("method").is_some() && value.get("id").is_some() {
            if let Some(req_id) = value.get("id").cloned() {
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": "method not supported by client" },
                });
                let _ = send_jsonl_line(stdin, &reply).await;
            }
            continue;
        }

        // 在途通知即时投影
        for event in decoder.handle_notification(&value) {
            emit_redacted(hooks, redactor, extra_redactor, event);
        }
    }
}

fn extract_codex_thread_id(result: &Value) -> Option<String> {
    if let Some(thread) = result.get("thread").and_then(Value::as_object) {
        for key in ["id", "threadId", "thread_id"] {
            if let Some(id) = thread.get(key).and_then(Value::as_str)
                && !id.trim().is_empty()
            {
                return Some(id.trim().to_owned());
            }
        }
    }
    for key in ["threadId", "thread_id", "id"] {
        if let Some(id) = result.get(key).and_then(Value::as_str)
            && !id.trim().is_empty()
        {
            return Some(id.trim().to_owned());
        }
    }
    None
}

fn extract_codex_turn_id(result: &Value) -> Option<String> {
    if let Some(turn) = result.get("turn").and_then(Value::as_object) {
        for key in ["id", "turnId", "turn_id"] {
            if let Some(id) = turn.get(key).and_then(Value::as_str)
                && !id.trim().is_empty()
            {
                return Some(id.trim().to_owned());
            }
        }
    }
    for key in ["turnId", "turn_id", "id"] {
        if let Some(id) = result.get(key).and_then(Value::as_str)
            && !id.trim().is_empty()
        {
            return Some(id.trim().to_owned());
        }
    }
    None
}

/// `codex-appserver` 通知流状态解码器。
#[derive(Debug, Default)]
pub struct CodexAppServerDecoder {
    thread_id: Option<String>,
    turn_id: Option<String>,
    assistant_text: String,
    settled: bool,
    cancelled: bool,
    failure: Option<(String, String)>,
    message_key: Option<String>,
    message_seq: u64,
    summary_item_id: Option<String>,
    summary_parts: BTreeMap<usize, String>,
    last_published_summary: String,
    started_tools: HashSet<String>,
    activity_stage: Option<String>,
}

impl CodexAppServerDecoder {
    /// 创建空解码器。
    pub fn new() -> Self {
        Self::default()
    }

    fn set_thread_id(&mut self, thread_id: String) {
        self.thread_id = Some(thread_id);
    }

    fn set_turn_id(&mut self, turn_id: String) {
        self.turn_id = Some(turn_id);
    }

    fn message_stream_id(&mut self, item: Option<&Value>) -> String {
        if let Some(existing) = &self.message_key {
            return existing.clone();
        }
        let native_id = item
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_owned);
        let key = native_id.unwrap_or_else(|| {
            self.message_seq += 1;
            format!("codex-message-{}", self.message_seq)
        });
        self.message_key = Some(key.clone());
        key
    }

    /// 投影单条 `codex-appserver` JSON-RPC 通知为规范化事件列表（尚未脱敏）。
    pub fn handle_notification(&mut self, message: &Value) -> Vec<NormalizedTurnEvent> {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            return Vec::new();
        };
        let params = message.get("params").unwrap_or(&Value::Null);

        // 若已绑定 thread_id / turn_id，则过滤不属于本回合的广播通知。
        if let Some(expected_thread) = &self.thread_id
            && let Some(msg_thread) = params
                .get("threadId")
                .or_else(|| params.get("thread").and_then(|t| t.get("id")))
                .and_then(Value::as_str)
            && msg_thread != expected_thread
        {
            return Vec::new();
        }
        if let Some(expected_turn) = &self.turn_id
            && let Some(msg_turn) = params
                .get("turnId")
                .or_else(|| params.get("turn").and_then(|t| t.get("id")))
                .and_then(Value::as_str)
            && msg_turn != expected_turn
        {
            return Vec::new();
        }

        let mut events = Vec::new();
        match method {
            "thread/started" | "thread/resumed" => {
                if let Some(tid) = extract_codex_thread_id(params) {
                    self.thread_id = Some(tid.clone());
                    events.push(NormalizedTurnEvent::Stage {
                        stage: if method == "thread/resumed" {
                            "thread_resumed".to_owned()
                        } else {
                            "thread_started".to_owned()
                        },
                        detail: Some(tid),
                        summary: None,
                    });
                }
            }
            "turn/started" => {
                let tid = extract_codex_turn_id(params);
                if let Some(t) = &tid {
                    self.turn_id = Some(t.clone());
                }
                self.activity_stage = Some("running".to_owned());
                events.push(NormalizedTurnEvent::Stage {
                    stage: "running".to_owned(),
                    detail: tid,
                    summary: None,
                });
            }
            "item/agentMessage/delta"
            | "item/assistantMessage/delta"
            | "agentMessage/delta"
            | "text/delta" => {
                let delta = params
                    .get("delta")
                    .or_else(|| params.get("text"))
                    .or_else(|| params.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() {
                    if self.activity_stage.as_deref() != Some("responding") {
                        self.activity_stage = Some("responding".to_owned());
                    }
                    self.assistant_text.push_str(delta);
                    let stream_id = self.message_stream_id(None);
                    events.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: delta.to_owned(),
                        delivery: Some("append".to_owned()),
                        stream_id: Some(stream_id),
                    });
                }
            }
            "item/reasoning/summaryTextDelta" => {
                let delta = params
                    .get("delta")
                    .or_else(|| params.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !delta.is_empty() {
                    let item_id = params
                        .get("itemId")
                        .or_else(|| params.get("item_id"))
                        .and_then(Value::as_str)
                        .unwrap_or("current")
                        .to_owned();
                    if self.summary_item_id.as_deref() != Some(item_id.as_str()) {
                        self.summary_item_id = Some(item_id);
                        self.summary_parts.clear();
                        self.last_published_summary.clear();
                    }
                    let index = params
                        .get("summaryIndex")
                        .or_else(|| params.get("summary_index"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    self.summary_parts
                        .entry(index)
                        .or_default()
                        .push_str(delta);
                    let accumulated = self
                        .summary_parts
                        .values()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join("\n\n");
                    self.last_published_summary = accumulated.clone();
                    self.activity_stage = Some("reasoning_summary".to_owned());
                    // 每次 summaryTextDelta 均立即透传，detail 携带增量分片、summary 携带累计公开摘要，不丢帧。
                    events.push(NormalizedTurnEvent::Stage {
                        stage: "reasoning_summary".to_owned(),
                        detail: Some(delta.to_owned()),
                        summary: Some(accumulated),
                    });
                }
            }
            "item/reasoning/summaryPartAdded" => {
                let accumulated = self
                    .summary_parts
                    .values()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("\n\n");
                if !accumulated.is_empty() && accumulated != self.last_published_summary {
                    self.last_published_summary = accumulated.clone();
                    events.push(NormalizedTurnEvent::Stage {
                        stage: "reasoning_summary".to_owned(),
                        detail: None,
                        summary: Some(accumulated),
                    });
                }
            }
            "item/reasoning/textDelta" => {
                // 隐私约束：绝不读取或透传原始隐式推理正文，仅标记活动阶段。
                if self.activity_stage.as_deref() != Some("reasoning") {
                    self.activity_stage = Some("reasoning".to_owned());
                    events.push(NormalizedTurnEvent::Stage {
                        stage: "reasoning".to_owned(),
                        detail: None,
                        summary: None,
                    });
                }
            }
            "generated-image" | "item/imageGeneration/completed" => {
                if let Some(ev) = build_generated_image_event(params) {
                    events.push(ev);
                }
            }
            "item/started" => {
                let item = params.get("item").unwrap_or(params);
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                if item_type == "reasoning" {
                    if self.activity_stage.as_deref() != Some("reasoning") {
                        self.activity_stage = Some("reasoning".to_owned());
                        events.push(NormalizedTurnEvent::Stage {
                            stage: "reasoning".to_owned(),
                            detail: None,
                            summary: None,
                        });
                    }
                } else if is_codex_image_item(item_type) {
                    let call_id = item
                        .get("id")
                        .or_else(|| item.get("generationId"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    events.push(NormalizedTurnEvent::ToolStarted {
                        tool: "generated-image".to_owned(),
                        call_id,
                        summary: None,
                    });
                } else if is_codex_tool_item(item_type) {
                    let key = codex_tool_key(item);
                    if self.started_tools.insert(key) {
                        events.push(codex_tool_started_event(item, item_type));
                    }
                }
            }
            "item/completed" => {
                let item = params.get("item").unwrap_or(params);
                let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
                if is_codex_message_item(item_type) {
                    let text = item
                        .get("text")
                        .or_else(|| item.get("content"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if !text.is_empty() {
                        self.assistant_text = text.to_owned();
                        let stream_id = self.message_stream_id(Some(item));
                        events.push(NormalizedTurnEvent::Message {
                            role: "assistant".to_owned(),
                            content: text.to_owned(),
                            delivery: Some("replace".to_owned()),
                            stream_id: Some(stream_id),
                        });
                    }
                    self.message_key = None;
                } else if item_type == "reasoning" {
                    // 仅投影公开 summary 数组，不读取内部 content/text。
                    if let Some(arr) = item.get("summary").and_then(Value::as_array) {
                        let parts: Vec<&str> = arr.iter().filter_map(Value::as_str).collect();
                        if !parts.is_empty() {
                            let joined = parts.join("\n\n");
                            if joined != self.last_published_summary {
                                self.last_published_summary = joined.clone();
                                events.push(NormalizedTurnEvent::Stage {
                                    stage: "reasoning_summary".to_owned(),
                                    detail: item
                                        .get("id")
                                        .and_then(Value::as_str)
                                        .map(str::to_owned),
                                    summary: Some(joined),
                                });
                            }
                        }
                    }
                } else if is_codex_image_item(item_type) {
                    if let Some(ev) = build_generated_image_event(item) {
                        events.push(ev);
                    }
                } else if is_codex_tool_item(item_type) {
                    let key = codex_tool_key(item);
                    if self.started_tools.insert(key) {
                        events.push(codex_tool_started_event(item, item_type));
                    }
                    events.push(codex_tool_completed_event(item, item_type));
                }
            }
            "turn/completed" => {
                let turn = params.get("turn").unwrap_or(params);
                let status = turn.get("status").and_then(Value::as_str).unwrap_or("");
                match status {
                    "failed" => {
                        let error = turn.get("error").unwrap_or(&Value::Null);
                        let code = error
                            .get("code")
                            .or_else(|| error.get("codexErrorInfo"))
                            .and_then(Value::as_str)
                            .unwrap_or("codex_turn_failed")
                            .to_owned();
                        let message = error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("codex-appserver turn 失败")
                            .to_owned();
                        self.failure = Some((code, message));
                    }
                    "interrupted" | "cancelled" => {
                        self.cancelled = true;
                    }
                    _ => {
                        events.push(NormalizedTurnEvent::Stage {
                            stage: "completed".to_owned(),
                            detail: None,
                            summary: None,
                        });
                    }
                }
                self.settled = true;
            }
            "turn/failed" => {
                let error = params.get("error").unwrap_or(params);
                let code = error
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("codex_turn_failed")
                    .to_owned();
                let message = error
                    .get("message")
                    .or_else(|| params.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("codex-appserver turn 失败")
                    .to_owned();
                self.failure = Some((code, message));
                self.settled = true;
            }
            "error" => {
                let error = params.get("error").unwrap_or(params);
                let msg = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("codex-appserver 返回错误")
                    .to_owned();
                if params.get("willRetry").and_then(Value::as_bool) == Some(true) {
                    events.push(NormalizedTurnEvent::Stage {
                        stage: "retrying".to_owned(),
                        detail: Some(msg),
                        summary: None,
                    });
                } else {
                    let code = error
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("codex_error")
                        .to_owned();
                    self.failure = Some((code, msg));
                    self.settled = true;
                }
            }
            _ => {}
        }
        events
    }
}

fn is_codex_message_item(item_type: &str) -> bool {
    matches!(
        item_type,
        "agent_message" | "assistant_message" | "agentMessage" | "assistantMessage"
    )
}

fn is_codex_tool_item(item_type: &str) -> bool {
    matches!(
        item_type,
        "mcp_tool_call"
            | "tool_call"
            | "mcpToolCall"
            | "toolCall"
            | "command_execution"
            | "commandExecution"
            | "file_change"
            | "fileChange"
    )
}

fn is_codex_image_item(item_type: &str) -> bool {
    matches!(
        item_type,
        "imageGeneration" | "image_generation" | "generated-image" | "generated_image"
    )
}

fn codex_tool_key(item: &Value) -> String {
    if let Some(id) = item
        .get("id")
        .or_else(|| item.get("call_id"))
        .or_else(|| item.get("callId"))
        .and_then(Value::as_str)
        && !id.is_empty()
    {
        return id.to_owned();
    }
    codex_tool_name(item, "tool")
}

fn codex_tool_name(item: &Value, fallback: &str) -> String {
    item.get("tool")
        .or_else(|| item.get("name"))
        .or_else(|| item.get("command"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

fn codex_tool_started_event(item: &Value, item_type: &str) -> NormalizedTurnEvent {
    let tool = codex_tool_name(item, item_type);
    let call_id = item
        .get("id")
        .or_else(|| item.get("call_id"))
        .or_else(|| item.get("callId"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary = item
        .get("command")
        .or_else(|| item.get("summary"))
        .and_then(Value::as_str)
        .and_then(bounded_tool_detail);
    NormalizedTurnEvent::ToolStarted {
        tool,
        call_id,
        summary,
    }
}

fn codex_tool_completed_event(item: &Value, item_type: &str) -> NormalizedTurnEvent {
    let tool = codex_tool_name(item, item_type);
    let call_id = item
        .get("id")
        .or_else(|| item.get("call_id"))
        .or_else(|| item.get("callId"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let result = item.get("result").unwrap_or(&Value::Null);
    let status = item.get("status").and_then(Value::as_str).unwrap_or("");
    let ok = !matches!(status, "failed" | "error")
        && result.get("isError").and_then(Value::as_bool) != Some(true)
        && !tool_result_failed(result);
    let summary = if ok {
        item.get("aggregated_output")
            .or_else(|| item.get("output"))
            .or_else(|| item.get("summary"))
            .and_then(Value::as_str)
            .and_then(bounded_tool_detail)
    } else {
        tool_result_detail(result, 0)
            .or_else(|| tool_result_detail(item, 0))
            .or_else(|| Some("失败".to_owned()))
    };
    NormalizedTurnEvent::ToolCompleted {
        tool,
        call_id,
        ok,
        summary,
    }
}

/// 投影 `imageGeneration` / `generated-image` 产出事件，只携带结构化元信息（绝不转发大体积 base64）。
fn build_generated_image_event(item: &Value) -> Option<NormalizedTurnEvent> {
    let call_id = item
        .get("id")
        .or_else(|| item.get("generationId"))
        .or_else(|| item.get("generation_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let saved_path = item
        .get("savedPath")
        .or_else(|| item.get("saved_path"))
        .or_else(|| item.get("path"))
        .or_else(|| item.get("filePath"))
        .or_else(|| item.get("url"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status = item.get("status").and_then(Value::as_str).unwrap_or("");
    let failed = matches!(status, "failed" | "error");

    let mut payload = Map::new();
    payload.insert(
        "kind".to_owned(),
        Value::String("generated-image".to_owned()),
    );
    if let Some(id) = &call_id {
        payload.insert("id".to_owned(), Value::String(id.clone()));
    }
    if let Some(path) = saved_path {
        payload.insert("savedPath".to_owned(), Value::String(path.to_owned()));
    }
    if let Some(mime) = item
        .get("mimeType")
        .or_else(|| item.get("mime_type"))
        .or_else(|| item.get("contentType"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        payload.insert("mimeType".to_owned(), Value::String(mime.to_owned()));
    }
    if failed && let Some(detail) = tool_result_detail(item, 0) {
        payload.insert("error".to_owned(), Value::String(detail));
    }

    let ok = !failed && saved_path.is_some();
    let summary = serde_json::to_string(&Value::Object(payload)).ok()?;
    Some(NormalizedTurnEvent::ToolCompleted {
        tool: "generated-image".to_owned(),
        call_id,
        ok,
        summary: Some(summary),
    })
}

// ===========================================================================
// 2. opencode-server（本机回环 HTTP + SSE）
// ===========================================================================

/// 运行一次 `opencode-server` loopback HTTP turn。
///
/// 校验仅允许 loopback HTTP，支持 `POST /session` 创建或复用会话、订阅 `GET /event` SSE 或
/// 消费 `POST /session/{id}/message` 返回的 SSE/JSON，并在取消时调用 `POST /session/{id}/abort`。
pub async fn run_opencode_server(
    req: &OpenCodeServerRequest,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    let base_url = validate_loopback_url(&req.base_url)?;
    if req.prompt.trim().is_empty() {
        return Err(EngineError::InvalidConfig("prompt 不能为空".to_owned()));
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let extra_redactor = build_request_redactor(&req.headers);
    let headers = build_header_map(&req.headers)?;
    let client = build_loopback_client()?;

    // 1. 复用或创建会话
    let session_id = if let Some(existing) = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
    {
        emit_redacted(
            hooks,
            redactor,
            &extra_redactor,
            NormalizedTurnEvent::Stage {
                stage: "session_resumed".to_owned(),
                detail: Some(existing.to_owned()),
                summary: None,
            },
        );
        existing.to_owned()
    } else {
        let mut create_body = Map::new();
        create_body.insert("title".to_owned(), Value::String("woohaa3".to_owned()));
        if !req.cwd.as_os_str().is_empty() {
            create_body.insert(
                "directory".to_owned(),
                Value::String(req.cwd.to_string_lossy().into_owned()),
            );
        }
        let resp = tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => {
                emit_redacted(hooks, redactor, &extra_redactor, NormalizedTurnEvent::Cancelled { reason: Some("cancelled".to_owned()) });
                return Err(EngineError::Cancelled);
            }
            res = client
                .post(format!("{base_url}/session"))
                .headers(headers.clone())
                .json(&Value::Object(create_body))
                .send() => res.map_err(|err| EngineError::Protocol(redact_text(redactor, &extra_redactor, &format!("opencode-server /session 请求失败: {err}"))))?,
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(EngineError::ProcessFailed {
                code: Some(status.as_u16() as i32),
                message: redact_text(
                    redactor,
                    &extra_redactor,
                    &format!("opencode-server /session 返回 HTTP {status}: {}", tail(&text, 512)),
                ),
            });
        }
        let payload: Value = resp.json().await.map_err(|err| {
            EngineError::Protocol(format!("opencode-server /session 响应不是合法 JSON: {err}"))
        })?;
        let created_id = extract_session_id(&payload).ok_or_else(|| {
            EngineError::Protocol("opencode-server /session 未返回会话 id".to_owned())
        })?;
        emit_redacted(
            hooks,
            redactor,
            &extra_redactor,
            NormalizedTurnEvent::Stage {
                stage: "session_created".to_owned(),
                detail: Some(created_id.clone()),
                summary: None,
            },
        );
        created_id
    };

    let result = opencode_execute_turn(
        &client,
        &base_url,
        &headers,
        &session_id,
        req,
        redactor,
        &extra_redactor,
        hooks,
    )
    .await;

    match result {
        Err(EngineError::Cancelled) => {
            opencode_send_abort(&client, &base_url, &headers, &session_id).await;
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Cancelled {
                    reason: Some("cancelled".to_owned()),
                },
            );
            Err(EngineError::Cancelled)
        }
        Ok(outcome) => {
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Completed {
                    final_text: outcome.final_text.clone(),
                    native_session_id: outcome.native_session_id.clone(),
                    exit_code: outcome.exit_code,
                },
            );
            Ok(outcome)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn opencode_execute_turn(
    client: &reqwest::Client,
    base_url: &str,
    headers: &HeaderMap,
    session_id: &str,
    req: &OpenCodeServerRequest,
    redactor: &Redactor,
    extra_redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    // 尝试先订阅 GET /event SSE（若对端不支持或返回 404/非 SSE，则忽略并直接消费 /message 响应）。
    let mut sse_stream: Option<reqwest::Response> = {
        let mut event_headers = headers.clone();
        event_headers.insert(
            reqwest::header::ACCEPT,
            HeaderValue::from_static("text/event-stream"),
        );
        let attempt = tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
            res = client
                .get(format!("{base_url}/event"))
                .headers(event_headers)
                .send() => res,
        };
        match attempt {
            Ok(resp) if resp.status().is_success() && is_event_stream_response(&resp) => Some(resp),
            _ => None,
        }
    };

    // 发送 POST /session/{id}/message
    let encoded_id = encode_path_segment(session_id);
    let mut message_body = Map::new();
    message_body.insert(
        "parts".to_owned(),
        json!([{ "type": "text", "text": req.prompt }]),
    );
    let (provider_id, model_id) = resolve_opencode_model(req);
    if let Some(model_id) = model_id {
        let mut model_obj = Map::new();
        if let Some(provider_id) = provider_id {
            model_obj.insert("providerID".to_owned(), Value::String(provider_id));
        }
        model_obj.insert("modelID".to_owned(), Value::String(model_id));
        message_body.insert("model".to_owned(), Value::Object(model_obj));
    }
    if !req.cwd.as_os_str().is_empty() {
        message_body.insert(
            "directory".to_owned(),
            Value::String(req.cwd.to_string_lossy().into_owned()),
        );
    }

    let mut msg_headers = headers.clone();
    msg_headers.insert(
        reqwest::header::ACCEPT,
        HeaderValue::from_static("text/event-stream, application/json"),
    );

    let msg_resp = tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
        res = client
            .post(format!("{base_url}/session/{encoded_id}/message"))
            .headers(msg_headers)
            .json(&Value::Object(message_body))
            .send() => res.map_err(|err| EngineError::Protocol(redact_text(redactor, extra_redactor, &format!("opencode-server /message 请求失败: {err}"))))?,
    };

    if !msg_resp.status().is_success() {
        let status = msg_resp.status();
        let text = msg_resp.text().await.unwrap_or_default();
        return Err(EngineError::ProcessFailed {
            code: Some(status.as_u16() as i32),
            message: redact_text(
                redactor,
                extra_redactor,
                &format!(
                    "opencode-server /session/{encoded_id}/message 返回 HTTP {status}: {}",
                    tail(&text, 512)
                ),
            ),
        });
    }

    let mut decoder = OpenCodeEventDecoder::new(session_id.to_owned());

    if is_event_stream_response(&msg_resp) {
        // /message 响应本身就是 SSE 流
        consume_opencode_sse(msg_resp, &mut decoder, redactor, extra_redactor, hooks).await?;
    } else {
        // /message 响应为 JSON 或 202/204
        let status = msg_resp.status();
        let raw_body = tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
            text = msg_resp.text() => text.unwrap_or_default(),
        };
        let mut sync_has_terminal_content = false;
        if !raw_body.trim().is_empty()
            && let Ok(payload) = serde_json::from_str::<Value>(&raw_body)
        {
            let events = decoder.handle_json_message_response(&payload);
            if !events.is_empty() || decoder.failure.is_some() || !decoder.assistant_text.is_empty()
            {
                sync_has_terminal_content = true;
            }
            for ev in events {
                emit_redacted(hooks, redactor, extra_redactor, ev);
            }
        }
        // 异步接受（或尚未收到内容）且已建立 /event SSE 流时，持续消费 /event 直至 session.idle / error
        if let Some(stream) = sse_stream.take()
            && (!sync_has_terminal_content || status == reqwest::StatusCode::ACCEPTED)
            && !decoder.settled
        {
            consume_opencode_sse(stream, &mut decoder, redactor, extra_redactor, hooks).await?;
        }
    }

    if let Some((code, message)) = decoder.failure.take() {
        let redacted_msg = redact_text(redactor, extra_redactor, &message);
        emit_redacted(
            hooks,
            redactor,
            extra_redactor,
            NormalizedTurnEvent::Failed {
                code,
                message: redacted_msg.clone(),
            },
        );
        return Err(EngineError::ProcessFailed {
            code: None,
            message: redacted_msg,
        });
    }

    let final_text = if decoder.assistant_text.is_empty() {
        None
    } else {
        Some(redact_text(redactor, extra_redactor, &decoder.assistant_text))
    };

    Ok(EngineRunOutcome {
        final_text,
        native_session_id: Some(session_id.to_owned()),
        exit_code: Some(0),
    })
}

async fn consume_opencode_sse(
    mut response: reqwest::Response,
    decoder: &mut OpenCodeEventDecoder,
    redactor: &Redactor,
    extra_redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<(), EngineError> {
    let mut parser = SseParser::default();
    while !decoder.settled {
        let next = tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
            chunk = response.chunk() => chunk.map_err(|err| EngineError::Protocol(redact_text(redactor, extra_redactor, &format!("读取 opencode-server SSE 流失败: {err}"))))?,
        };
        let Some(bytes) = next else {
            break;
        };
        for sse in parser.push_bytes(&bytes) {
            for event in decoder.handle_sse(&sse) {
                emit_redacted(hooks, redactor, extra_redactor, event);
            }
            if decoder.settled {
                return Ok(());
            }
        }
    }
    for sse in parser.flush() {
        for event in decoder.handle_sse(&sse) {
            emit_redacted(hooks, redactor, extra_redactor, event);
        }
    }
    Ok(())
}

async fn opencode_send_abort(
    client: &reqwest::Client,
    base_url: &str,
    headers: &HeaderMap,
    session_id: &str,
) {
    let encoded_id = encode_path_segment(session_id);
    let _ = tokio::time::timeout(
        ABORT_HTTP_TIMEOUT,
        client
            .post(format!("{base_url}/session/{encoded_id}/abort"))
            .headers(headers.clone())
            .send(),
    )
    .await;
}

fn resolve_opencode_model(req: &OpenCodeServerRequest) -> (Option<String>, Option<String>) {
    let explicit_provider = req
        .provider_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let raw_model = req.model.trim();
    if raw_model.is_empty() {
        return (explicit_provider, None);
    }
    if explicit_provider.is_none()
        && let Some((prov, model)) = raw_model.split_once('/')
        && !prov.trim().is_empty()
        && !model.trim().is_empty()
    {
        return (Some(prov.trim().to_owned()), Some(model.trim().to_owned()));
    }
    (explicit_provider, Some(raw_model.to_owned()))
}

fn extract_session_id(value: &Value) -> Option<String> {
    for key in ["id", "sessionID", "sessionId", "session_id"] {
        if let Some(id) = value.get(key).and_then(Value::as_str)
            && !id.trim().is_empty()
        {
            return Some(id.trim().to_owned());
        }
    }
    for container in ["data", "info", "session"] {
        if let Some(nested) = value.get(container)
            && let Some(id) = extract_session_id(nested)
        {
            return Some(id);
        }
    }
    None
}

fn is_event_stream_response(resp: &reqwest::Response) -> bool {
    resp.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false)
}

#[derive(Debug)]
struct OpenCodeEventDecoder {
    session_id: String,
    assistant_text: String,
    settled: bool,
    failure: Option<(String, String)>,
    stream_ids: HashMap<String, String>,
    stream_seq: u64,
    started_tools: HashSet<String>,
}

impl OpenCodeEventDecoder {
    fn new(session_id: String) -> Self {
        Self {
            session_id,
            assistant_text: String::new(),
            settled: false,
            failure: None,
            stream_ids: HashMap::new(),
            stream_seq: 0,
            started_tools: HashSet::new(),
        }
    }

    fn stream_id_for(&mut self, part_id: Option<&str>) -> String {
        if let Some(pid) = part_id.filter(|s| !s.is_empty()) {
            if let Some(existing) = self.stream_ids.get(pid) {
                return existing.clone();
            }
            self.stream_seq += 1;
            let created = format!("opencode-part-{}", self.stream_seq);
            self.stream_ids.insert(pid.to_owned(), created.clone());
            created
        } else {
            format!("opencode:{}", self.session_id)
        }
    }

    fn matches_session(&self, properties: &Value) -> bool {
        let candidate = properties
            .get("sessionID")
            .or_else(|| properties.get("sessionId"))
            .or_else(|| properties.get("session_id"))
            .or_else(|| {
                properties
                    .get("part")
                    .and_then(|p| p.get("sessionID").or_else(|| p.get("sessionId")))
            })
            .or_else(|| properties.get("info").and_then(|i| i.get("id")))
            .and_then(Value::as_str);
        match candidate {
            Some(cid) if !cid.is_empty() => cid == self.session_id,
            _ => true,
        }
    }

    fn handle_sse(&mut self, sse: &SseEvent) -> Vec<NormalizedTurnEvent> {
        let data = sse.data.trim();
        if data.is_empty() {
            return Vec::new();
        }
        if data == "[DONE]" {
            self.settled = true;
            return Vec::new();
        }
        let Ok(payload) = serde_json::from_str::<Value>(data) else {
            return Vec::new();
        };
        let event_type = payload
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(sse.event.as_str());
        let properties = payload.get("properties").unwrap_or(&payload);
        if !self.matches_session(properties) {
            return Vec::new();
        }

        let mut out = Vec::new();
        match event_type {
            "message.part.updated" => {
                let part = properties.get("part").unwrap_or(properties);
                let delta = properties.get("delta").and_then(Value::as_str);
                self.project_part(part, delta, &mut out);
            }
            "text" | "text_delta" | "message.delta" | "content.delta" => {
                let text = properties
                    .get("delta")
                    .or_else(|| properties.get("text"))
                    .or_else(|| properties.get("content"))
                    .or_else(|| properties.get("part").and_then(|p| p.get("text")))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    let is_delta = matches!(event_type, "text_delta" | "message.delta" | "content.delta")
                        || properties.get("delta").is_some();
                    if is_delta {
                        self.assistant_text.push_str(text);
                    } else {
                        self.assistant_text = text.to_owned();
                    }
                    let stream_id = self.stream_id_for(
                        properties
                            .get("part")
                            .and_then(|p| p.get("id"))
                            .and_then(Value::as_str),
                    );
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: text.to_owned(),
                        delivery: Some(if is_delta { "append" } else { "replace" }.to_owned()),
                        stream_id: Some(stream_id),
                    });
                }
            }
            "tool_use" | "tool" | "tool.started" | "tool.completed" => {
                let part = properties.get("part").unwrap_or(properties);
                self.project_tool_part(part, event_type, &mut out);
            }
            "session.idle" | "turn.completed" | "completed" => {
                self.settled = true;
                out.push(NormalizedTurnEvent::Stage {
                    stage: "completed".to_owned(),
                    detail: Some(self.session_id.clone()),
                    summary: None,
                });
            }
            "session.error" | "error" => {
                let err_obj = properties.get("error").unwrap_or(properties);
                let code = err_obj
                    .get("name")
                    .or_else(|| err_obj.get("code"))
                    .and_then(Value::as_str)
                    .unwrap_or("opencode_error")
                    .to_owned();
                let message = err_obj
                    .get("message")
                    .or_else(|| properties.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("opencode-server 返回错误")
                    .to_owned();
                self.failure = Some((code, message));
                self.settled = true;
            }
            _ => {}
        }
        out
    }

    fn handle_json_message_response(&mut self, payload: &Value) -> Vec<NormalizedTurnEvent> {
        let mut out = Vec::new();
        if let Some(error) = payload.get("error") {
            let msg = tool_result_detail(error, 0)
                .unwrap_or_else(|| "opencode-server 消息请求失败".to_owned());
            self.failure = Some(("opencode_error".to_owned(), msg));
            self.settled = true;
            return out;
        }
        let parts = payload
            .get("parts")
            .or_else(|| payload.get("content"))
            .or_else(|| payload.get("data").and_then(|d| d.get("parts")))
            .and_then(Value::as_array);
        if let Some(parts) = parts {
            for part in parts {
                self.project_part(part, None, &mut out);
            }
            if !out.is_empty() {
                self.settled = true;
            }
            return out;
        }
        if let Some(text) = payload
            .get("text")
            .or_else(|| payload.get("message").and_then(|m| m.get("text")))
            .and_then(Value::as_str)
            .filter(|t| !t.is_empty())
        {
            self.assistant_text = text.to_owned();
            let stream_id = self.stream_id_for(None);
            out.push(NormalizedTurnEvent::Message {
                role: "assistant".to_owned(),
                content: text.to_owned(),
                delivery: Some("replace".to_owned()),
                stream_id: Some(stream_id),
            });
            self.settled = true;
        }
        out
    }

    fn project_part(
        &mut self,
        part: &Value,
        delta: Option<&str>,
        out: &mut Vec<NormalizedTurnEvent>,
    ) {
        let part_type = part.get("type").and_then(Value::as_str).unwrap_or("");
        match part_type {
            "text" => {
                let part_id = part
                    .get("id")
                    .or_else(|| part.get("messageID"))
                    .and_then(Value::as_str);
                if let Some(d) = delta.filter(|s| !s.is_empty()) {
                    self.assistant_text.push_str(d);
                    let stream_id = self.stream_id_for(part_id);
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: d.to_owned(),
                        delivery: Some("append".to_owned()),
                        stream_id: Some(stream_id),
                    });
                } else if let Some(text) = part
                    .get("text")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    self.assistant_text = text.to_owned();
                    let stream_id = self.stream_id_for(part_id);
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: text.to_owned(),
                        delivery: Some("replace".to_owned()),
                        stream_id: Some(stream_id),
                    });
                }
            }
            "tool" | "tool-invocation" | "tool_use" => {
                self.project_tool_part(part, "tool", out);
            }
            _ => {}
        }
    }

    fn project_tool_part(
        &mut self,
        part: &Value,
        event_type: &str,
        out: &mut Vec<NormalizedTurnEvent>,
    ) {
        let tool = part
            .get("tool")
            .or_else(|| part.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("tool")
            .to_owned();
        let call_id = part
            .get("callID")
            .or_else(|| part.get("call_id"))
            .or_else(|| part.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let status = part
            .get("state")
            .and_then(|s| s.as_object().and_then(|o| o.get("status")).or(Some(s)))
            .and_then(Value::as_str)
            .or_else(|| part.get("status").and_then(Value::as_str))
            .unwrap_or(if event_type == "tool.completed" {
                "completed"
            } else {
                "running"
            });

        let tool_key = call_id.clone().unwrap_or_else(|| tool.clone());
        match status {
            "completed" | "error" | "failed" => {
                if self.started_tools.insert(tool_key) {
                    out.push(NormalizedTurnEvent::ToolStarted {
                        tool: tool.clone(),
                        call_id: call_id.clone(),
                        summary: None,
                    });
                }
                let state_obj = part.get("state").unwrap_or(part);
                let ok = status == "completed"
                    && !tool_result_failed(state_obj.get("content").unwrap_or(&Value::Null))
                    && !tool_result_failed(state_obj.get("output").unwrap_or(&Value::Null));
                let summary = if ok {
                    state_obj
                        .get("output")
                        .and_then(Value::as_str)
                        .and_then(bounded_tool_detail)
                } else {
                    tool_result_detail(part.get("error").unwrap_or(state_obj), 0)
                        .or_else(|| Some("失败".to_owned()))
                };
                out.push(NormalizedTurnEvent::ToolCompleted {
                    tool,
                    call_id,
                    ok,
                    summary,
                });
            }
            _ => {
                if self.started_tools.insert(tool_key) {
                    out.push(NormalizedTurnEvent::ToolStarted {
                        tool,
                        call_id,
                        summary: None,
                    });
                }
            }
        }
    }
}

// ===========================================================================
// 3. codebuddy-server（本机回环 HTTP / ACP stdio 双模）
// ===========================================================================

/// 运行一次 `codebuddy-server` turn。
///
/// - 当 `req.base_url` 非空时走 **HTTP loopback 模式**（支持 OpenAI-compatible SSE
///   `/v1/chat/completions` 与 `/sessions/{id}/turns`）；
/// - 当 `req.base_url` 为空且 `req.binary` 非空时走 **ACP stdio JSON-RPC 模式**。
pub async fn run_codebuddy_server(
    req: &CodeBuddyServerRequest,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    if req.prompt.trim().is_empty() {
        return Err(EngineError::InvalidConfig("prompt 不能为空".to_owned()));
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    if let Some(raw_url) = req
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())
    {
        run_codebuddy_http(raw_url, req, redactor, hooks).await
    } else if let Some(binary) = &req.binary {
        run_codebuddy_stdio(binary, req, redactor, hooks).await
    } else {
        Err(EngineError::InvalidConfig(
            "codebuddy-server 必须提供 base_url 或 binary".to_owned(),
        ))
    }
}

async fn run_codebuddy_http(
    raw_url: &str,
    req: &CodeBuddyServerRequest,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    let base_url = validate_loopback_url(raw_url)?;
    let extra_redactor = build_request_redactor(&req.headers);
    let mut headers = build_header_map(&req.headers)?;
    if !headers.contains_key("x-codebuddy-request") {
        headers.insert("x-codebuddy-request", HeaderValue::from_static("true"));
    }
    let client = build_loopback_client()?;

    let mut active_session_id = req
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let mut used_sessions_api = false;

    let turn_result: Result<EngineRunOutcome, EngineError> = async {
        // 判定路由：若 URL 已指向 OpenAI-compatible 路径（/v1 或 /chat/completions），直接走 OpenAI SSE；
        // 否则优先尝试 /sessions + /sessions/{id}/turns，遇到 404/405 自动回退 /v1/chat/completions。
        let direct_openai_url = if base_url.ends_with("/chat/completions")
            || base_url.ends_with("/responses")
        {
            Some(base_url.clone())
        } else if base_url.ends_with("/v1") {
            Some(format!("{base_url}/chat/completions"))
        } else {
            None
        };

        let response = if let Some(openai_url) = direct_openai_url {
            codebuddy_post_openai(
                &client,
                &openai_url,
                &headers,
                req,
                active_session_id.as_deref(),
                redactor,
                &extra_redactor,
                hooks,
            )
            .await?
        } else {
            // 优先 /sessions/{id}/turns
            let mut try_sessions = true;
            if active_session_id.is_none() {
                let mut body = Map::new();
                if !req.cwd.as_os_str().is_empty() {
                    body.insert(
                        "cwd".to_owned(),
                        Value::String(req.cwd.to_string_lossy().into_owned()),
                    );
                }
                if !req.model.trim().is_empty() {
                    body.insert("model".to_owned(), Value::String(req.model.trim().to_owned()));
                }
                let resp = tokio::select! {
                    biased;
                    _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                    res = client
                        .post(format!("{base_url}/sessions"))
                        .headers(headers.clone())
                        .json(&Value::Object(body))
                        .send() => res.map_err(|err| EngineError::Protocol(redact_text(redactor, &extra_redactor, &format!("codebuddy-server /sessions 请求失败: {err}"))))?,
                };
                if resp.status() == reqwest::StatusCode::NOT_FOUND
                    || resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED
                {
                    try_sessions = false;
                } else if !resp.status().is_success() {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    return Err(EngineError::ProcessFailed {
                        code: Some(status.as_u16() as i32),
                        message: redact_text(
                            redactor,
                            &extra_redactor,
                            &format!("codebuddy-server /sessions 返回 HTTP {status}: {}", tail(&text, 512)),
                        ),
                    });
                } else {
                    let payload: Value = resp.json().await.map_err(|err| {
                        EngineError::Protocol(format!(
                            "codebuddy-server /sessions 响应不是合法 JSON: {err}"
                        ))
                    })?;
                    let sid = extract_session_id(&payload).ok_or_else(|| {
                        EngineError::Protocol("codebuddy-server /sessions 未返回会话 id".to_owned())
                    })?;
                    active_session_id = Some(sid.clone());
                    emit_redacted(
                        hooks,
                        redactor,
                        &extra_redactor,
                        NormalizedTurnEvent::Stage {
                            stage: "session_created".to_owned(),
                            detail: Some(sid),
                            summary: None,
                        },
                    );
                }
            }

            if try_sessions && let Some(sid) = active_session_id.clone() {
                let encoded = encode_path_segment(&sid);
                let mut turn_body = Map::new();
                turn_body.insert("prompt".to_owned(), Value::String(req.prompt.clone()));
                turn_body.insert("stream".to_owned(), Value::Bool(true));
                if !req.model.trim().is_empty() {
                    turn_body.insert("model".to_owned(), Value::String(req.model.trim().to_owned()));
                }
                let mut turn_headers = headers.clone();
                turn_headers.insert(
                    reqwest::header::ACCEPT,
                    HeaderValue::from_static("text/event-stream, application/json"),
                );
                let resp = tokio::select! {
                    biased;
                    _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                    res = client
                        .post(format!("{base_url}/sessions/{encoded}/turns"))
                        .headers(turn_headers)
                        .json(&Value::Object(turn_body))
                        .send() => res.map_err(|err| EngineError::Protocol(redact_text(redactor, &extra_redactor, &format!("codebuddy-server /turns 请求失败: {err}"))))?,
                };
                if resp.status() == reqwest::StatusCode::NOT_FOUND
                    || resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED
                {
                    codebuddy_post_openai(
                        &client,
                        &format!("{base_url}/v1/chat/completions"),
                        &headers,
                        req,
                        active_session_id.as_deref(),
                        redactor,
                        &extra_redactor,
                        hooks,
                    )
                    .await?
                } else {
                    used_sessions_api = true;
                    resp
                }
            } else {
                codebuddy_post_openai(
                    &client,
                    &format!("{base_url}/v1/chat/completions"),
                    &headers,
                    req,
                    active_session_id.as_deref(),
                    redactor,
                    &extra_redactor,
                    hooks,
                )
                .await?
            }
        };

        if !response.status().is_success() {
            let status = response.status();
            let text = response.text().await.unwrap_or_default();
            return Err(EngineError::ProcessFailed {
                code: Some(status.as_u16() as i32),
                message: redact_text(
                    redactor,
                    &extra_redactor,
                    &format!("codebuddy-server 返回 HTTP {status}: {}", tail(&text, 512)),
                ),
            });
        }

        let mut decoder = CodeBuddyHttpDecoder::new(active_session_id.clone());
        if is_event_stream_response(&response) {
            let mut resp = response;
            let mut parser = SseParser::default();
            while !decoder.settled {
                let next = tokio::select! {
                    biased;
                    _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                    chunk = resp.chunk() => chunk.map_err(|err| EngineError::Protocol(redact_text(redactor, &extra_redactor, &format!("读取 codebuddy-server SSE 失败: {err}"))))?,
                };
                let Some(bytes) = next else {
                    break;
                };
                for sse in parser.push_bytes(&bytes) {
                    for event in decoder.handle_sse(&sse) {
                        emit_redacted(hooks, redactor, &extra_redactor, event);
                    }
                    if decoder.settled {
                        break;
                    }
                }
            }
            for sse in parser.flush() {
                for event in decoder.handle_sse(&sse) {
                    emit_redacted(hooks, redactor, &extra_redactor, event);
                }
            }
        } else {
            let raw_body = tokio::select! {
                biased;
                _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                text = response.text() => text.unwrap_or_default(),
            };
            if let Ok(payload) = serde_json::from_str::<Value>(&raw_body) {
                for event in decoder.handle_json_response(&payload) {
                    emit_redacted(hooks, redactor, &extra_redactor, event);
                }
            }
        }

        if let Some((code, message)) = decoder.failure.take() {
            let redacted_msg = redact_text(redactor, &extra_redactor, &message);
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Failed {
                    code,
                    message: redacted_msg.clone(),
                },
            );
            return Err(EngineError::ProcessFailed {
                code: None,
                message: redacted_msg,
            });
        }

        let final_text = if decoder.assistant_text.is_empty() {
            None
        } else {
            Some(redact_text(redactor, &extra_redactor, &decoder.assistant_text))
        };
        let native_session_id = decoder.session_id.or(active_session_id.clone());

        Ok(EngineRunOutcome {
            final_text,
            native_session_id,
            exit_code: Some(0),
        })
    }
    .await;

    match turn_result {
        Err(EngineError::Cancelled) => {
            if used_sessions_api && let Some(sid) = active_session_id {
                let encoded = encode_path_segment(&sid);
                let _ = tokio::time::timeout(
                    ABORT_HTTP_TIMEOUT,
                    client
                        .post(format!("{base_url}/sessions/{encoded}/cancel"))
                        .headers(headers.clone())
                        .send(),
                )
                .await;
            }
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Cancelled {
                    reason: Some("cancelled".to_owned()),
                },
            );
            Err(EngineError::Cancelled)
        }
        Ok(outcome) => {
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Completed {
                    final_text: outcome.final_text.clone(),
                    native_session_id: outcome.native_session_id.clone(),
                    exit_code: outcome.exit_code,
                },
            );
            Ok(outcome)
        }
        Err(err) => Err(err),
    }
}

#[allow(clippy::too_many_arguments)]
async fn codebuddy_post_openai(
    client: &reqwest::Client,
    url: &str,
    headers: &HeaderMap,
    req: &CodeBuddyServerRequest,
    session_id: Option<&str>,
    redactor: &Redactor,
    extra_redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<reqwest::Response, EngineError> {
    let mut body = Map::new();
    if !req.model.trim().is_empty() {
        body.insert("model".to_owned(), Value::String(req.model.trim().to_owned()));
    }
    body.insert("stream".to_owned(), Value::Bool(true));
    body.insert(
        "messages".to_owned(),
        json!([{ "role": "user", "content": req.prompt }]),
    );
    if let Some(sid) = session_id {
        body.insert("session_id".to_owned(), Value::String(sid.to_owned()));
    }
    let mut req_headers = headers.clone();
    req_headers.insert(
        reqwest::header::ACCEPT,
        HeaderValue::from_static("text/event-stream, application/json"),
    );
    tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => Err(EngineError::Cancelled),
        res = client
            .post(url)
            .headers(req_headers)
            .json(&Value::Object(body))
            .send() => res.map_err(|err| EngineError::Protocol(redact_text(redactor, extra_redactor, &format!("codebuddy-server HTTP 请求失败: {err}")))),
    }
}

#[derive(Debug)]
struct CodeBuddyHttpDecoder {
    session_id: Option<String>,
    assistant_text: String,
    settled: bool,
    failure: Option<(String, String)>,
    started_tools: HashSet<String>,
    reasoning_summary: String,
}

impl CodeBuddyHttpDecoder {
    fn new(session_id: Option<String>) -> Self {
        Self {
            session_id,
            assistant_text: String::new(),
            settled: false,
            failure: None,
            started_tools: HashSet::new(),
            reasoning_summary: String::new(),
        }
    }

    fn stream_id(&self, explicit: Option<&str>) -> String {
        if let Some(id) = explicit.filter(|s| !s.is_empty()) {
            return id.to_owned();
        }
        match &self.session_id {
            Some(sid) => format!("codebuddy:{sid}"),
            None => "codebuddy:stream".to_owned(),
        }
    }

    fn handle_sse(&mut self, sse: &SseEvent) -> Vec<NormalizedTurnEvent> {
        let data = sse.data.trim();
        if data.is_empty() {
            return Vec::new();
        }
        if data == "[DONE]" {
            self.settled = true;
            return Vec::new();
        }
        let Ok(payload) = serde_json::from_str::<Value>(data) else {
            return Vec::new();
        };
        let mut out = Vec::new();

        // 1. OpenAI-compatible Chat Completions SSE chunk
        if let Some(choices) = payload.get("choices").and_then(Value::as_array) {
            if let Some(id) = payload.get("id").and_then(Value::as_str)
                && self.session_id.is_none()
            {
                self.session_id = Some(id.to_owned());
            }
            for choice in choices {
                if let Some(delta) = choice.get("delta") {
                    if let Some(rc) = delta
                        .get("reasoning_content")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.reasoning_summary.push_str(rc);
                        out.push(NormalizedTurnEvent::Stage {
                            stage: "reasoning_summary".to_owned(),
                            detail: Some(rc.to_owned()),
                            summary: Some(self.reasoning_summary.clone()),
                        });
                    }
                    if let Some(content) = delta
                        .get("content")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                    {
                        self.assistant_text.push_str(content);
                        out.push(NormalizedTurnEvent::Message {
                            role: "assistant".to_owned(),
                            content: content.to_owned(),
                            delivery: Some("append".to_owned()),
                            stream_id: Some(self.stream_id(payload.get("id").and_then(Value::as_str))),
                        });
                    }
                    if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                        for tc in tool_calls {
                            let call_id = tc.get("id").and_then(Value::as_str).map(str::to_owned);
                            let name = tc
                                .get("function")
                                .and_then(|f| f.get("name"))
                                .and_then(Value::as_str);
                            if let Some(name) = name.filter(|s| !s.is_empty()) {
                                let key = call_id.clone().unwrap_or_else(|| name.to_owned());
                                if self.started_tools.insert(key) {
                                    out.push(NormalizedTurnEvent::ToolStarted {
                                        tool: name.to_owned(),
                                        call_id,
                                        summary: None,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            return out;
        }

        // 2. ACP JSON-RPC notification wrapped in SSE (`method: "session/update"`)
        if payload.get("method").and_then(Value::as_str) == Some("session/update") {
            self.handle_acp_update(payload.get("params").unwrap_or(&Value::Null), &mut out);
            return out;
        }

        // 3. `/sessions/{id}/turns` & ACP SSE 事件
        let event_type = payload
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(sse.event.as_str());
        match event_type {
            "session.created" => {
                if let Some(sid) = extract_session_id(&payload) {
                    self.session_id = Some(sid);
                }
            }
            "content.delta" | "text.delta" | "text_delta" | "message.delta" => {
                let text = payload
                    .get("text")
                    .or_else(|| payload.get("delta"))
                    .or_else(|| payload.get("content"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    self.assistant_text.push_str(text);
                    let stream_id = self.stream_id(
                        payload
                            .get("messageId")
                            .or_else(|| payload.get("streamId"))
                            .and_then(Value::as_str),
                    );
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: text.to_owned(),
                        delivery: Some("append".to_owned()),
                        stream_id: Some(stream_id),
                    });
                }
            }
            "message" | "assistant.message" => {
                let text = payload
                    .get("content")
                    .or_else(|| payload.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    self.assistant_text = text.to_owned();
                    let stream_id = self.stream_id(payload.get("messageId").and_then(Value::as_str));
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: text.to_owned(),
                        delivery: Some("replace".to_owned()),
                        stream_id: Some(stream_id),
                    });
                }
            }
            "tool.call" | "tool_call" | "tool.started" | "tool.completed" => {
                let tool = payload
                    .get("tool")
                    .or_else(|| payload.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("tool")
                    .to_owned();
                let call_id = payload
                    .get("callId")
                    .or_else(|| payload.get("call_id"))
                    .or_else(|| payload.get("toolCallId"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let status = payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or(if event_type == "tool.completed" {
                        "completed"
                    } else {
                        "started"
                    });
                let key = call_id.clone().unwrap_or_else(|| tool.clone());
                if matches!(status, "completed" | "failed" | "error") {
                    if self.started_tools.insert(key) {
                        out.push(NormalizedTurnEvent::ToolStarted {
                            tool: tool.clone(),
                            call_id: call_id.clone(),
                            summary: None,
                        });
                    }
                    let ok = status == "completed" && !tool_result_failed(&payload);
                    let summary = if ok {
                        payload
                            .get("output")
                            .and_then(Value::as_str)
                            .and_then(bounded_tool_detail)
                    } else {
                        tool_result_detail(&payload, 0).or_else(|| Some("失败".to_owned()))
                    };
                    out.push(NormalizedTurnEvent::ToolCompleted {
                        tool,
                        call_id,
                        ok,
                        summary,
                    });
                } else if self.started_tools.insert(key) {
                    out.push(NormalizedTurnEvent::ToolStarted {
                        tool,
                        call_id,
                        summary: None,
                    });
                }
            }
            "turn.completed" | "completed" => {
                self.settled = true;
                out.push(NormalizedTurnEvent::Stage {
                    stage: "completed".to_owned(),
                    detail: self.session_id.clone(),
                    summary: None,
                });
            }
            "turn.failed" | "error" => {
                let err_obj = payload.get("error").unwrap_or(&payload);
                let code = err_obj
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("codebuddy_error")
                    .to_owned();
                let message = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("codebuddy-server 返回错误")
                    .to_owned();
                self.failure = Some((code, message));
                self.settled = true;
            }
            _ => {}
        }
        out
    }

    fn handle_json_response(&mut self, payload: &Value) -> Vec<NormalizedTurnEvent> {
        let mut out = Vec::new();
        if let Some(error) = payload.get("error") {
            let msg = tool_result_detail(error, 0)
                .unwrap_or_else(|| "codebuddy-server 返回错误".to_owned());
            self.failure = Some(("codebuddy_error".to_owned(), msg));
            self.settled = true;
            return out;
        }
        if let Some(choices) = payload.get("choices").and_then(Value::as_array) {
            if let Some(first) = choices.first()
                && let Some(content) = first
                    .get("message")
                    .and_then(|m| m.get("content"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            {
                self.assistant_text = content.to_owned();
                out.push(NormalizedTurnEvent::Message {
                    role: "assistant".to_owned(),
                    content: content.to_owned(),
                    delivery: Some("replace".to_owned()),
                    stream_id: Some(self.stream_id(payload.get("id").and_then(Value::as_str))),
                });
            }
            self.settled = true;
            return out;
        }
        if let Some(text) = payload
            .get("text")
            .or_else(|| payload.get("content"))
            .or_else(|| payload.get("output"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            self.assistant_text = text.to_owned();
            out.push(NormalizedTurnEvent::Message {
                role: "assistant".to_owned(),
                content: text.to_owned(),
                delivery: Some("replace".to_owned()),
                stream_id: Some(self.stream_id(None)),
            });
            self.settled = true;
        }
        out
    }

    fn handle_acp_update(&mut self, params: &Value, out: &mut Vec<NormalizedTurnEvent>) {
        let update = params.get("update").unwrap_or(params);
        let kind = update
            .get("sessionUpdate")
            .and_then(Value::as_str)
            .unwrap_or("");
        match kind {
            "agent_message_chunk" => {
                let text = update
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .or_else(|| update.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    self.assistant_text.push_str(text);
                    out.push(NormalizedTurnEvent::Message {
                        role: "assistant".to_owned(),
                        content: text.to_owned(),
                        delivery: Some("append".to_owned()),
                        stream_id: Some(self.stream_id(None)),
                    });
                }
            }
            "agent_thought_chunk" => {
                let text = update
                    .get("content")
                    .and_then(|c| c.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    self.reasoning_summary.push_str(text);
                    out.push(NormalizedTurnEvent::Stage {
                        stage: "reasoning_summary".to_owned(),
                        detail: Some(text.to_owned()),
                        summary: Some(self.reasoning_summary.clone()),
                    });
                }
            }
            "tool_call" | "tool_call_update" => {
                let call_id = update
                    .get("toolCallId")
                    .or_else(|| update.get("callId"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let tool = extract_codebuddy_tool_name(update);
                let key = call_id.clone().unwrap_or_else(|| tool.clone());
                if kind == "tool_call" && self.started_tools.insert(key.clone()) {
                    out.push(NormalizedTurnEvent::ToolStarted {
                        tool: tool.clone(),
                        call_id: call_id.clone(),
                        summary: None,
                    });
                }
                let status = update.get("status").and_then(Value::as_str).unwrap_or("");
                if matches!(status, "completed" | "failed" | "error") {
                    if self.started_tools.insert(key) {
                        out.push(NormalizedTurnEvent::ToolStarted {
                            tool: tool.clone(),
                            call_id: call_id.clone(),
                            summary: None,
                        });
                    }
                    let failed = status != "completed"
                        || update.get("rawOutput").is_some_and(tool_result_failed)
                        || update.get("content").is_some_and(tool_result_failed);
                    let summary = if failed {
                        update
                            .get("rawOutput")
                            .and_then(|v| tool_result_detail(v, 0))
                            .or_else(|| update.get("content").and_then(|v| tool_result_detail(v, 0)))
                            .or_else(|| update.get("error").and_then(|v| tool_result_detail(v, 0)))
                            .or_else(|| Some("失败".to_owned()))
                    } else {
                        update
                            .get("rawOutput")
                            .and_then(Value::as_str)
                            .and_then(bounded_tool_detail)
                    };
                    out.push(NormalizedTurnEvent::ToolCompleted {
                        tool,
                        call_id,
                        ok: !failed,
                        summary,
                    });
                }
            }
            _ => {}
        }
    }
}

fn extract_codebuddy_tool_name(update: &Value) -> String {
    let meta = update.get("_meta").and_then(|m| m.get("codebuddy.ai"));
    let base_name = meta
        .and_then(|m| {
            m.get("toolName")
                .or_else(|| m.get("toolMetaData").and_then(|d| d.get("toolName")))
        })
        .or_else(|| update.get("tool"))
        .or_else(|| update.get("title"))
        .or_else(|| update.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("tool");
    if base_name == "DeferExecuteTool" {
        if let Some(eff) = meta
            .and_then(|m| {
                m.get("effectiveToolName")
                    .or_else(|| m.get("toolMetaData").and_then(|d| d.get("effectiveToolName")))
            })
            .or_else(|| update.get("effectiveToolName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return eff.to_owned();
        }
    }
    base_name.to_owned()
}

/// `codebuddy-server` ACP stdio JSON-RPC 2.0 模式。
async fn run_codebuddy_stdio(
    binary_path: &Path,
    req: &CodeBuddyServerRequest,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    let binary = resolve_binary(binary_path)?;
    let extra_redactor = build_request_redactor(&req.env);

    let (mut child, pgid) = spawn_isolated_stdio(&binary, &[], &req.cwd, &req.env, hooks)?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| EngineError::Protocol("codebuddy-server stdin 未被捕获".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::Protocol("codebuddy-server stdout 未被捕获".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| EngineError::Protocol("codebuddy-server stderr 未被捕获".to_owned()))?;
    let stderr_task = tokio::spawn(drain_stderr(stderr));

    let mut lines = BufReader::new(stdout).lines();
    let mut decoder = CodeBuddyHttpDecoder::new(req.session_id.clone());
    let mut next_id: u64 = 1;
    let mut active_session_id: Option<String> = None;

    let run_result: Result<EngineRunOutcome, EngineError> = async {
        // 1. initialize
        let init_id = next_id;
        next_id += 1;
        send_jsonl_line(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": init_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {
                        "name": "woohaa3-cli",
                        "version": env!("CARGO_PKG_VERSION"),
                    },
                },
            }),
        )
        .await?;
        let _ = acp_wait_response(
            &mut stdin,
            &mut lines,
            init_id,
            Some(DEFAULT_RPC_TIMEOUT),
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await?;

        // 2. session/load or session/new
        let session_req_id = next_id;
        next_id += 1;
        let requested_sid = req
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let mut session_params = Map::new();
        if !req.cwd.as_os_str().is_empty() {
            session_params.insert(
                "cwd".to_owned(),
                Value::String(req.cwd.to_string_lossy().into_owned()),
            );
        }
        session_params.insert("mcpServers".to_owned(), json!([]));
        let (session_method, resumed) = if let Some(sid) = &requested_sid {
            session_params.insert("sessionId".to_owned(), Value::String(sid.clone()));
            ("session/load", true)
        } else {
            ("session/new", false)
        };
        send_jsonl_line(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": session_req_id,
                "method": session_method,
                "params": Value::Object(session_params),
            }),
        )
        .await?;
        let session_res = acp_wait_response(
            &mut stdin,
            &mut lines,
            session_req_id,
            Some(DEFAULT_RPC_TIMEOUT),
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await?;
        let session_id = extract_session_id(&session_res)
            .or(requested_sid)
            .ok_or_else(|| {
                EngineError::Protocol("codebuddy-server ACP 未返回 sessionId".to_owned())
            })?;
        active_session_id = Some(session_id.clone());
        decoder.session_id = Some(session_id.clone());
        emit_redacted(
            hooks,
            redactor,
            &extra_redactor,
            NormalizedTurnEvent::Stage {
                stage: if resumed {
                    "session_resumed".to_owned()
                } else {
                    "session_created".to_owned()
                },
                detail: Some(session_id.clone()),
                summary: None,
            },
        );

        // 3. 可选 session/set_model
        if !req.model.trim().is_empty() {
            let model_req_id = next_id;
            next_id += 1;
            send_jsonl_line(
                &mut stdin,
                &json!({
                    "jsonrpc": "2.0",
                    "id": model_req_id,
                    "method": "session/set_model",
                    "params": {
                        "sessionId": session_id,
                        "modelId": req.model.trim(),
                    },
                }),
            )
            .await?;
            match acp_wait_response(
                &mut stdin,
                &mut lines,
                model_req_id,
                Some(DEFAULT_RPC_TIMEOUT),
                &mut decoder,
                redactor,
                &extra_redactor,
                hooks,
            )
            .await
            {
                Ok(_) => {}
                Err(EngineError::Protocol(msg)) if msg.contains("-32601") => {}
                Err(err) => return Err(err),
            }
        }

        // 4. session/prompt（不设短超时，长推理持续流式消费 session/update 通知）
        let prompt_req_id = next_id;
        send_jsonl_line(
            &mut stdin,
            &json!({
                "jsonrpc": "2.0",
                "id": prompt_req_id,
                "method": "session/prompt",
                "params": {
                    "sessionId": session_id,
                    "prompt": [{ "type": "text", "text": req.prompt }],
                },
            }),
        )
        .await?;
        let prompt_res = acp_wait_response(
            &mut stdin,
            &mut lines,
            prompt_req_id,
            None,
            &mut decoder,
            redactor,
            &extra_redactor,
            hooks,
        )
        .await?;

        let stop_reason = prompt_res
            .get("stopReason")
            .and_then(Value::as_str)
            .unwrap_or("end_turn");
        if stop_reason == "cancelled" {
            return Err(EngineError::Cancelled);
        }
        if !matches!(stop_reason, "end_turn" | "stop" | "") {
            let msg = format!("codebuddy-server 回合未正常结束: {stop_reason}");
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Failed {
                    code: "codebuddy_incomplete".to_owned(),
                    message: msg.clone(),
                },
            );
            return Err(EngineError::ProcessFailed {
                code: None,
                message: msg,
            });
        }

        let final_text = if decoder.assistant_text.is_empty() {
            None
        } else {
            Some(redact_text(redactor, &extra_redactor, &decoder.assistant_text))
        };
        Ok(EngineRunOutcome {
            final_text,
            native_session_id: Some(session_id),
            exit_code: None,
        })
    }
    .await;

    match run_result {
        Err(EngineError::Cancelled) => {
            if let Some(sid) = active_session_id {
                let _ = send_jsonl_line(
                    &mut stdin,
                    &json!({
                        "jsonrpc": "2.0",
                        "method": "session/cancel",
                        "params": { "sessionId": sid },
                    }),
                )
                .await;
            }
            drop(stdin);
            let _ = reclaim_child_gracefully(&mut child, pgid, INTERRUPT_WAIT_GRACE).await;
            stderr_task.abort();
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Cancelled {
                    reason: Some("cancelled".to_owned()),
                },
            );
            Err(EngineError::Cancelled)
        }
        Ok(mut outcome) => {
            drop(stdin);
            let exit_code = reclaim_child_gracefully(&mut child, pgid, SHUTDOWN_EOF_GRACE).await;
            let _ = stderr_task.await;
            outcome.exit_code = exit_code;
            emit_redacted(
                hooks,
                redactor,
                &extra_redactor,
                NormalizedTurnEvent::Completed {
                    final_text: outcome.final_text.clone(),
                    native_session_id: outcome.native_session_id.clone(),
                    exit_code: outcome.exit_code,
                },
            );
            Ok(outcome)
        }
        Err(err) => {
            drop(stdin);
            let exit_code = reclaim_child_gracefully(&mut child, pgid, SHUTDOWN_EOF_GRACE).await;
            let stderr_tail = stderr_task.await.unwrap_or_default();
            match err {
                EngineError::ProcessFailed { code, message } => Err(EngineError::ProcessFailed {
                    code: code.or(exit_code),
                    message: redact_text(redactor, &extra_redactor, &message),
                }),
                EngineError::Protocol(msg) if !stderr_tail.trim().is_empty() => {
                    let combined = format!("{msg}\n{}", stderr_tail.trim());
                    Err(EngineError::Protocol(redact_text(
                        redactor,
                        &extra_redactor,
                        &combined,
                    )))
                }
                other => Err(other),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn acp_wait_response(
    stdin: &mut ChildStdin,
    lines: &mut tokio::io::Lines<BufReader<ChildStdout>>,
    expected_id: u64,
    timeout: Option<Duration>,
    decoder: &mut CodeBuddyHttpDecoder,
    redactor: &Redactor,
    extra_redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<Value, EngineError> {
    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
    loop {
        let next_line = match deadline {
            Some(dl) => {
                let remaining = dl.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(EngineError::Protocol(format!(
                        "codebuddy-server ACP RPC id={expected_id} 超时"
                    )));
                }
                tokio::select! {
                    biased;
                    _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                    _ = tokio::time::sleep(remaining) => {
                        return Err(EngineError::Protocol(format!(
                            "codebuddy-server ACP RPC id={expected_id} 超时"
                        )));
                    }
                    line = lines.next_line() => line?,
                }
            }
            None => tokio::select! {
                biased;
                _ = hooks.cancel.cancelled() => return Err(EngineError::Cancelled),
                line = lines.next_line() => line?,
            },
        };
        let Some(line) = next_line else {
            return Err(EngineError::Protocol(format!(
                "codebuddy-server ACP 在等待响应 id={expected_id} 时提前关闭 stdout"
            )));
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            return Err(EngineError::Protocol(format!(
                "codebuddy-server ACP 输出非 JSON 帧: {}",
                redact_text(redactor, extra_redactor, trimmed)
            )));
        };

        if value.get("id").and_then(Value::as_u64) == Some(expected_id)
            && value.get("method").is_none()
        {
            if let Some(error) = value.get("error") {
                let code = error.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let msg = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("codebuddy-server ACP 错误");
                return Err(EngineError::Protocol(redact_text(
                    redactor,
                    extra_redactor,
                    &format!("({code}) {msg}"),
                )));
            }
            return Ok(value.get("result").cloned().unwrap_or_else(|| json!({})));
        }

        // 处理服务端通知（session/update）
        if value.get("method").and_then(Value::as_str) == Some("session/update") {
            let mut events = Vec::new();
            decoder.handle_acp_update(value.get("params").unwrap_or(&Value::Null), &mut events);
            for event in events {
                emit_redacted(hooks, redactor, extra_redactor, event);
            }
            continue;
        }

        // 处理服务端权限请求（默认 fail-closed，避免服务端死等）
        if let Some(method) = value.get("method").and_then(Value::as_str)
            && let Some(req_id) = value.get("id").cloned()
        {
            let reply = if method == "session/request_permission" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": { "outcome": { "outcome": "cancelled" } },
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": { "code": -32601, "message": "unsupported client method" },
                })
            };
            let _ = send_jsonl_line(stdin, &reply).await;
        }
    }
}

// ===========================================================================
// 单元测试
// ===========================================================================

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::CancelSignal;

    const SECRET_KEY: &str = "sk-local-server-secret-do-not-leak";

    fn collect_hooks() -> (
        EngineRunHooks,
        Arc<Mutex<Vec<NormalizedTurnEvent>>>,
        Arc<Mutex<Option<ProcessIdentity>>>,
        CancelSignal,
    ) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let spawned = Arc::new(Mutex::new(None));
        let cancel = CancelSignal::new();
        let ev_cb = Arc::clone(&events);
        let sp_cb = Arc::clone(&spawned);
        let hooks = EngineRunHooks {
            on_event: Arc::new(move |ev| ev_cb.lock().unwrap().push(ev)),
            on_spawn: Some(Arc::new(move |id| *sp_cb.lock().unwrap() = Some(id))),
            cancel: cancel.clone(),
        };
        (hooks, events, spawned, cancel)
    }

    #[cfg(unix)]
    fn write_exec_script(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// 读取一次简单的 HTTP/1.1 请求（请求行 + headers + body）。
    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, String, String) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end;
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                return (String::new(), String::new(), String::new());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }
        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut content_length = 0usize;
        for line in header_text.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = v.trim().parse().unwrap_or(0);
            }
        }
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let first_line = header_text.lines().next().unwrap_or("").to_owned();
        let mut parts = first_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let body = String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();
        (method, path, body)
    }

    #[test]
    fn validate_loopback_url_allows_only_loopback_http() {
        assert_eq!(
            validate_loopback_url("http://127.0.0.1:4096/").unwrap(),
            "http://127.0.0.1:4096"
        );
        assert_eq!(
            validate_loopback_url("http://localhost:8080/v1/").unwrap(),
            "http://localhost:8080/v1"
        );
        assert_eq!(
            validate_loopback_url("http://[::1]:9000").unwrap(),
            "http://[::1]:9000"
        );

        for bad in [
            "",
            "https://example.test/v1",
            "https://127.0.0.1:8443",
            "http://example.test:8080",
            "http://127.0.0.2:8080",
            "http://user:pass@127.0.0.1:8080",
            "file:///tmp/x",
        ] {
            let err = validate_loopback_url(bad).expect_err(bad);
            assert!(matches!(err, EngineError::InvalidBaseUrl(_)), "{bad}: {err}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn codex_appserver_resume_streams_summary_image_tool_and_redacts() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("rpc.log");
        let script = dir.path().join("mock-codex");

        let body = r#"#!/bin/sh
set -eu
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$MOCK_LOG"
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2"}}\n'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/resume"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_resumed_1"}}}\n'
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"turn":{"id":"turn_1"}}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_resumed_1","turnId":"turn_1"}}\n'
      printf '{"jsonrpc":"2.0","method":"item/reasoning/textDelta","params":{"threadId":"thr_resumed_1","turnId":"turn_1","delta":"PRIVATE_CHAIN_OF_THOUGHT"}}\n'
      printf '{"jsonrpc":"2.0","method":"item/reasoning/summaryTextDelta","params":{"threadId":"thr_resumed_1","turnId":"turn_1","itemId":"r1","summaryIndex":0,"delta":"规划步骤一 "}}\n'
      printf '{"jsonrpc":"2.0","method":"item/reasoning/summaryTextDelta","params":{"threadId":"thr_resumed_1","turnId":"turn_1","itemId":"r1","summaryIndex":0,"delta":"与步骤二 __SECRET__"}}\n'
      printf '{"jsonrpc":"2.0","method":"item/started","params":{"threadId":"thr_resumed_1","turnId":"turn_1","item":{"type":"mcp_tool_call","id":"call_1","tool":"canvas_read"}}}\n'
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"thr_resumed_1","turnId":"turn_1","item":{"type":"mcp_tool_call","id":"call_1","tool":"canvas_read","status":"completed","output":"ok __SECRET__"}}}\n'
      printf '{"jsonrpc":"2.0","method":"item/completed","params":{"threadId":"thr_resumed_1","turnId":"turn_1","item":{"type":"imageGeneration","id":"img_1","savedPath":"/tmp/canvas/out.png","mimeType":"image/png","result":"HUGE_BASE64_SHOULD_NOT_APPEAR"}}}\n'
      printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"threadId":"thr_resumed_1","turnId":"turn_1","delta":"你好 "}}\n'
      printf '{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":{"threadId":"thr_resumed_1","turnId":"turn_1","delta":"世界 __SECRET__"}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/completed","params":{"threadId":"thr_resumed_1","turn":{"id":"turn_1","status":"completed"}}}\n'
      ;;
  esac
done
"#
        .replace("__SECRET__", SECRET_KEY);
        write_exec_script(&script, &body);

        let req = CodexAppServerRequest {
            binary: script,
            cwd: dir.path().to_path_buf(),
            prompt: "生成预览图并说明".to_owned(),
            thread_id: Some("thr_resumed_1".to_owned()),
            model: "gpt-5.4".to_owned(),
            reasoning_effort: Some("high".to_owned()),
            env: vec![("MOCK_LOG".to_owned(), log_file.display().to_string())],
            extra_args: vec!["--test-flag".to_owned()],
        };
        let redactor = Redactor::new([SECRET_KEY]);
        let (hooks, events, spawned, _cancel) = collect_hooks();

        let outcome = run_codex_appserver(&req, &redactor, &hooks).await.unwrap();
        assert_eq!(outcome.native_session_id.as_deref(), Some("thr_resumed_1"));
        let final_text = outcome.final_text.expect("应有最终文本");
        assert!(final_text.contains("你好 世界"), "{final_text}");
        assert!(final_text.contains("***REDACTED***"), "{final_text}");
        assert!(!final_text.contains(SECRET_KEY), "{final_text}");
        assert!(spawned.lock().unwrap().is_some());

        // 核对握手顺序：initialize -> initialized -> thread/resume -> turn/start
        let rpc_log = std::fs::read_to_string(&log_file).unwrap();
        let methods: Vec<String> = rpc_log
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter_map(|v| v.get("method").and_then(Value::as_str).map(str::to_owned))
            .collect();
        assert_eq!(
            methods,
            vec!["initialize", "initialized", "thread/resume", "turn/start"]
        );

        let captured = events.lock().unwrap().clone();
        let debug_all = format!("{captured:?}");
        assert!(!debug_all.contains(SECRET_KEY), "凭据不得泄漏: {debug_all}");
        assert!(
            !debug_all.contains("PRIVATE_CHAIN_OF_THOUGHT"),
            "原始隐式推理正文不得泄漏"
        );
        assert!(
            !debug_all.contains("HUGE_BASE64_SHOULD_NOT_APPEAR"),
            "生图 base64 不得透传"
        );

        // 核对两条 summaryTextDelta 均完整透传
        let summaries: Vec<&NormalizedTurnEvent> = captured
            .iter()
            .filter(|ev| matches!(ev, NormalizedTurnEvent::Stage { stage, .. } if stage == "reasoning_summary"))
            .collect();
        assert_eq!(summaries.len(), 2, "两条 summaryTextDelta 均不得丢失");
        assert!(matches!(
            summaries[1],
            NormalizedTurnEvent::Stage { summary: Some(s), .. } if s.contains("规划步骤一 与步骤二 ***REDACTED***")
        ));

        // 核对 generated-image 结构化事件
        let image_event = captured
            .iter()
            .find(|ev| matches!(ev, NormalizedTurnEvent::ToolCompleted { tool, .. } if tool == "generated-image"))
            .expect("应产出 generated-image 事件");
        match image_event {
            NormalizedTurnEvent::ToolCompleted {
                ok,
                call_id,
                summary: Some(summary),
                ..
            } => {
                assert!(*ok);
                assert_eq!(call_id.as_deref(), Some("img_1"));
                let parsed: Value = serde_json::from_str(summary).unwrap();
                assert_eq!(parsed["kind"], "generated-image");
                assert_eq!(parsed["savedPath"], "/tmp/canvas/out.png");
                assert_eq!(parsed["mimeType"], "image/png");
            }
            other => panic!("unexpected image event: {other:?}"),
        }

        // 核对文本 delta 与工具事件
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "canvas_read" && call_id.as_deref() == Some("call_1")
        )));
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::Message { delivery, content, .. }
                if delivery.as_deref() == Some("append") && content == "你好 "
        )));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn codex_appserver_cancel_sends_interrupt_and_reclaims_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let log_file = dir.path().join("cancel.log");
        let pid_file = dir.path().join("child.pid");
        let script = dir.path().join("mock-codex-hang");

        let body = r#"#!/bin/sh
set -eu
printf '%s\n' "$$" > "$MOCK_PID"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$MOCK_LOG"
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2"}}\n'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_hang"}}}\n'
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"turn":{"id":"turn_hang"}}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/started","params":{"threadId":"thr_hang","turnId":"turn_hang"}}\n'
      ;;
    *'"method":"turn/interrupt"'*)
      # 故意继续阻塞，验证宽限后由 terminate_process_group 强杀整组
      sleep 30
      ;;
  esac
done
"#;
        write_exec_script(&script, body);

        let req = CodexAppServerRequest {
            binary: script,
            cwd: dir.path().to_path_buf(),
            prompt: "长时间任务".to_owned(),
            thread_id: None,
            model: "gpt-5.4".to_owned(),
            reasoning_effort: None,
            env: vec![
                ("MOCK_LOG".to_owned(), log_file.display().to_string()),
                ("MOCK_PID".to_owned(), pid_file.display().to_string()),
            ],
            extra_args: Vec::new(),
        };
        let redactor = Redactor::default();
        let (hooks, events, _spawned, cancel) = collect_hooks();

        let fut = run_codex_appserver(&req, &redactor, &hooks);
        tokio::pin!(fut);
        let started = std::time::Instant::now();
        let result = loop {
            tokio::select! {
                res = &mut fut => break res,
                _ = tokio::time::sleep(Duration::from_millis(40)) => {
                    let has_running = events.lock().unwrap().iter().any(|ev| {
                        matches!(ev, NormalizedTurnEvent::Stage { stage, .. } if stage == "running")
                    });
                    if has_running || started.elapsed() > Duration::from_secs(3) {
                        cancel.cancel();
                    }
                }
            }
        };
        assert!(matches!(result, Err(EngineError::Cancelled)));

        let log_text = std::fs::read_to_string(&log_file).unwrap();
        assert!(
            log_text.contains(r#""method":"turn/interrupt""#),
            "取消时应先发送 turn/interrupt: {log_text}"
        );

        let pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !woohaa3_proc::process_alive(pid),
            "取消宽限后子进程组应已被清理 (pid={pid})"
        );
    }

    #[tokio::test]
    async fn opencode_server_creates_session_streams_sse_and_redacts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sse_ready = Arc::new(tokio::sync::Notify::new());
        let sse_ready_srv = Arc::clone(&sse_ready);
        let msg_posted = Arc::new(tokio::sync::Notify::new());
        let msg_posted_srv = Arc::clone(&msg_posted);

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let sse_ready = Arc::clone(&sse_ready_srv);
                let msg_posted = Arc::clone(&msg_posted_srv);
                tokio::spawn(async move {
                    let (method, path, _body) = read_http_request(&mut stream).await;
                    match (method.as_str(), path.as_str()) {
                        ("POST", "/session") => {
                            let body = r#"{"id":"ses_oc_1"}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                        }
                        ("GET", "/event") => {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream.flush().await;
                            sse_ready.notify_one();
                            msg_posted.notified().await;
                            let events = format!(
                                "data: {{\"type\":\"message.part.updated\",\"properties\":{{\"sessionID\":\"ses_oc_1\",\"part\":{{\"type\":\"tool\",\"id\":\"t1\",\"tool\":\"bash\",\"state\":{{\"status\":\"running\"}}}}}}}}\n\n\
                                 data: {{\"type\":\"message.part.updated\",\"properties\":{{\"sessionID\":\"ses_oc_1\",\"part\":{{\"type\":\"tool\",\"id\":\"t1\",\"tool\":\"bash\",\"state\":{{\"status\":\"completed\",\"output\":\"ok\"}}}}}}}}\n\n\
                                 data: {{\"type\":\"message.part.updated\",\"properties\":{{\"sessionID\":\"ses_oc_1\",\"part\":{{\"type\":\"text\",\"id\":\"p1\",\"text\":\"OpenCode 回复 {SECRET_KEY}\"}}}}}}\n\n\
                                 data: {{\"type\":\"session.idle\",\"properties\":{{\"sessionID\":\"ses_oc_1\"}}}}\n\n"
                            );
                            let _ = stream.write_all(events.as_bytes()).await;
                            let _ = stream.flush().await;
                        }
                        ("POST", "/session/ses_oc_1/message") => {
                            let body = r#"{"accepted":true}"#;
                            let resp = format!(
                                "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = stream.write_all(resp.as_bytes()).await;
                            msg_posted.notify_one();
                        }
                        _ => {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let req = OpenCodeServerRequest {
            base_url: format!("http://{addr}"),
            session_id: None,
            prompt: "请检查画布".to_owned(),
            model: "openai/gpt-5".to_owned(),
            provider_id: None,
            headers: vec![("Authorization".to_owned(), format!("Bearer {SECRET_KEY}"))],
            cwd: PathBuf::from("/tmp"),
        };
        let redactor = Redactor::default();
        let (hooks, events, _spawned, _cancel) = collect_hooks();

        let outcome = run_opencode_server(&req, &redactor, &hooks).await.unwrap();
        assert_eq!(outcome.native_session_id.as_deref(), Some("ses_oc_1"));
        let text = outcome.final_text.unwrap();
        assert!(text.contains("OpenCode 回复 ***REDACTED***"), "{text}");
        assert!(!text.contains(SECRET_KEY), "{text}");

        let captured = events.lock().unwrap().clone();
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolStarted { tool, .. } if tool == "bash"
        )));
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolCompleted { tool, ok: true, .. } if tool == "bash"
        )));
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::Completed { .. }
        )));
        server.abort();
    }

    #[tokio::test]
    async fn opencode_server_cancel_invokes_session_abort() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let aborted = Arc::new(AtomicBool::new(false));
        let aborted_srv = Arc::clone(&aborted);
        let msg_started = Arc::new(tokio::sync::Notify::new());
        let msg_started_srv = Arc::clone(&msg_started);

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let aborted = Arc::clone(&aborted_srv);
                let msg_started = Arc::clone(&msg_started_srv);
                tokio::spawn(async move {
                    let (method, path, _body) = read_http_request(&mut stream).await;
                    match (method.as_str(), path.as_str()) {
                        ("GET", "/event") => {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                        ("POST", "/session/ses_abort_1/message") => {
                            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                            let _ = stream.write_all(header.as_bytes()).await;
                            let _ = stream
                                .write_all(b"data: {\"type\":\"text_delta\",\"delta\":\"working...\"}\n\n")
                                .await;
                            let _ = stream.flush().await;
                            msg_started.notify_one();
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        }
                        ("POST", "/session/ses_abort_1/abort") => {
                            aborted.store(true, Ordering::SeqCst);
                            let _ = stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                                .await;
                        }
                        _ => {
                            let _ = stream
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                });
            }
        });

        let req = OpenCodeServerRequest {
            base_url: format!("http://{addr}"),
            session_id: Some("ses_abort_1".to_owned()),
            prompt: "长任务".to_owned(),
            model: "gpt-5".to_owned(),
            provider_id: Some("openai".to_owned()),
            headers: Vec::new(),
            cwd: PathBuf::from("/tmp"),
        };
        let redactor = Redactor::default();
        let (hooks, _events, _spawned, cancel) = collect_hooks();

        let cancel_trigger = cancel.clone();
        tokio::spawn(async move {
            msg_started.notified().await;
            cancel_trigger.cancel();
        });

        let err = run_opencode_server(&req, &redactor, &hooks)
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));
        assert!(
            aborted.load(Ordering::SeqCst),
            "取消时必须调用 POST /session/{{id}}/abort"
        );
        server.abort();
    }

    #[tokio::test]
    async fn codebuddy_server_http_openai_sse_and_sessions_turns() {
        // 场景 A: OpenAI-compatible SSE (/v1/chat/completions)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_a = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (method, path, _body) = read_http_request(&mut stream).await;
            assert_eq!(method, "POST");
            assert_eq!(path, "/v1/chat/completions");
            let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(header.as_bytes()).await;
            let chunks = format!(
                "data: {{\"id\":\"cb_1\",\"choices\":[{{\"delta\":{{\"content\":\"Hello \"}}}}]}}\n\n\
                 data: {{\"id\":\"cb_1\",\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"id\":\"tc_1\",\"function\":{{\"name\":\"read_file\"}}}}]}}}}]}}\n\n\
                 data: {{\"id\":\"cb_1\",\"choices\":[{{\"delta\":{{\"content\":\"CodeBuddy {SECRET_KEY}\"}}}}]}}\n\n\
                 data: [DONE]\n\n"
            );
            let _ = stream.write_all(chunks.as_bytes()).await;
            let _ = stream.flush().await;
        });

        let req_a = CodeBuddyServerRequest {
            base_url: Some(format!("http://{addr}/v1")),
            binary: None,
            session_id: None,
            prompt: "hi".to_owned(),
            model: "codebuddy-pro".to_owned(),
            headers: vec![("X-Api-Key".to_owned(), SECRET_KEY.to_owned())],
            cwd: PathBuf::from("/tmp"),
            env: Vec::new(),
        };
        let redactor = Redactor::default();
        let (hooks_a, events_a, _, _) = collect_hooks();
        let out_a = run_codebuddy_server(&req_a, &redactor, &hooks_a)
            .await
            .unwrap();
        let text_a = out_a.final_text.unwrap();
        assert_eq!(text_a, "Hello CodeBuddy ***REDACTED***");
        assert!(events_a.lock().unwrap().iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "read_file" && call_id.as_deref() == Some("tc_1")
        )));
        srv_a.abort();

        // 场景 B: /sessions + /sessions/{id}/turns SSE
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let srv_b = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener_b.accept().await.unwrap();
                let (method, path, _body) = read_http_request(&mut stream).await;
                if method == "POST" && path == "/sessions" {
                    let body = r#"{"sessionId":"cb_ses_42"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                } else if method == "POST" && path == "/sessions/cb_ses_42/turns" {
                    let header = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(header.as_bytes()).await;
                    let body = "data: {\"type\":\"content.delta\",\"text\":\"来自 sessions API\"}\n\n\
                                data: {\"type\":\"tool.call\",\"tool\":\"canvas_edit\",\"callId\":\"c1\",\"status\":\"started\"}\n\n\
                                data: {\"type\":\"tool.call\",\"tool\":\"canvas_edit\",\"callId\":\"c1\",\"status\":\"completed\"}\n\n\
                                data: {\"type\":\"turn.completed\"}\n\n";
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.flush().await;
                }
            }
        });

        let req_b = CodeBuddyServerRequest {
            base_url: Some(format!("http://{addr_b}")),
            binary: None,
            session_id: None,
            prompt: "编辑画布".to_owned(),
            model: "codebuddy-pro".to_owned(),
            headers: Vec::new(),
            cwd: PathBuf::from("/tmp"),
            env: Vec::new(),
        };
        let (hooks_b, events_b, _, _) = collect_hooks();
        let out_b = run_codebuddy_server(&req_b, &redactor, &hooks_b)
            .await
            .unwrap();
        assert_eq!(out_b.native_session_id.as_deref(), Some("cb_ses_42"));
        assert_eq!(out_b.final_text.as_deref(), Some("来自 sessions API"));
        assert!(events_b.lock().unwrap().iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolCompleted { tool, ok: true, .. } if tool == "canvas_edit"
        )));
        srv_b.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn codebuddy_server_stdio_acp_streams_updates_and_supports_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("mock-codebuddy-acp");
        let body = r#"#!/bin/sh
set -eu
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
      ;;
    *'"method":"session/new"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_ses_1"}}\n'
      ;;
    *'"method":"session/set_model"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{}}\n'
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp_ses_1","update":{"sessionUpdate":"tool_call","toolCallId":"tc_acp","title":"canvas_query"}}}\n'
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp_ses_1","update":{"sessionUpdate":"tool_call_update","toolCallId":"tc_acp","title":"canvas_query","status":"completed"}}}\n'
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp_ses_1","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"ACP 完成 __SECRET__"}}}}\n'
      printf '{"jsonrpc":"2.0","id":4,"result":{"stopReason":"end_turn"}}\n'
      ;;
  esac
done
"#
        .replace("__SECRET__", SECRET_KEY);
        write_exec_script(&script, &body);

        let req = CodeBuddyServerRequest {
            base_url: None,
            binary: Some(script),
            session_id: None,
            prompt: "执行 ACP".to_owned(),
            model: "cb-model".to_owned(),
            headers: Vec::new(),
            cwd: dir.path().to_path_buf(),
            env: vec![("API_KEY".to_owned(), SECRET_KEY.to_owned())],
        };
        let redactor = Redactor::default();
        let (hooks, events, spawned, _) = collect_hooks();

        let outcome = run_codebuddy_server(&req, &redactor, &hooks).await.unwrap();
        assert_eq!(outcome.native_session_id.as_deref(), Some("acp_ses_1"));
        assert_eq!(outcome.final_text.as_deref(), Some("ACP 完成 ***REDACTED***"));
        assert!(spawned.lock().unwrap().is_some());
        let captured = events.lock().unwrap().clone();
        assert!(captured.iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::ToolCompleted { tool, ok: true, .. } if tool == "canvas_query"
        )));

        // 取消路径：验证发送 session/cancel 且回收阻塞子进程组
        let cancel_log = dir.path().join("acp-cancel.log");
        let cancel_pid = dir.path().join("acp-cancel.pid");
        let hang_script = dir.path().join("mock-codebuddy-acp-hang");
        let hang_body = r#"#!/bin/sh
set -eu
printf '%s\n' "$$" > "$ACP_PID"
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$ACP_LOG"
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
      ;;
    *'"method":"session/load"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"acp_ses_hang"}}\n'
      ;;
    *'"method":"session/prompt"'*)
      printf '{"jsonrpc":"2.0","method":"session/update","params":{"sessionId":"acp_ses_hang","update":{"sessionUpdate":"agent_message_chunk","content":{"type":"text","text":"running"}}}}\n'
      ;;
    *'"method":"session/cancel"'*)
      sleep 30
      ;;
  esac
done
"#;
        write_exec_script(&hang_script, hang_body);

        let hang_req = CodeBuddyServerRequest {
            base_url: None,
            binary: Some(hang_script),
            session_id: Some("acp_ses_hang".to_owned()),
            prompt: "长时间 ACP 任务".to_owned(),
            model: String::new(),
            headers: Vec::new(),
            cwd: dir.path().to_path_buf(),
            env: vec![
                ("ACP_LOG".to_owned(), cancel_log.display().to_string()),
                ("ACP_PID".to_owned(), cancel_pid.display().to_string()),
            ],
        };
        let (hang_hooks, hang_events, _, hang_cancel) = collect_hooks();
        let fut = run_codebuddy_server(&hang_req, &redactor, &hang_hooks);
        tokio::pin!(fut);
        let started = std::time::Instant::now();
        let hang_res = loop {
            tokio::select! {
                res = &mut fut => break res,
                _ = tokio::time::sleep(Duration::from_millis(40)) => {
                    let got_chunk = hang_events.lock().unwrap().iter().any(|ev| {
                        matches!(ev, NormalizedTurnEvent::Message { .. })
                    });
                    if got_chunk || started.elapsed() > Duration::from_secs(3) {
                        hang_cancel.cancel();
                    }
                }
            }
        };
        assert!(matches!(hang_res, Err(EngineError::Cancelled)));
        let log_text = std::fs::read_to_string(&cancel_log).unwrap();
        assert!(
            log_text.contains(r#""method":"session/cancel""#),
            "ACP 取消应发送 session/cancel: {log_text}"
        );
        let pid: u32 = std::fs::read_to_string(&cancel_pid)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !woohaa3_proc::process_alive(pid),
            "ACP 取消后子进程组应已被清理 (pid={pid})"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn codex_appserver_turn_failed_redacts_secret_and_returns_error() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("mock-codex-fail");
        let body = r#"#!/bin/sh
set -eu
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2"}}\n'
      ;;
    *'"method":"initialized"'*)
      ;;
    *'"method":"thread/start"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"thread":{"id":"thr_fail"}}}\n'
      ;;
    *'"method":"turn/start"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"turn":{"id":"turn_fail"}}}\n'
      printf '{"jsonrpc":"2.0","method":"turn/failed","params":{"threadId":"thr_fail","error":{"code":"upstream_error","message":"boom __SECRET__"}}}\n'
      ;;
  esac
done
"#
        .replace("__SECRET__", SECRET_KEY);
        write_exec_script(&script, &body);

        let req = CodexAppServerRequest {
            binary: script,
            cwd: dir.path().to_path_buf(),
            prompt: "触发失败".to_owned(),
            thread_id: None,
            model: "gpt-5.4".to_owned(),
            reasoning_effort: None,
            env: Vec::new(),
            extra_args: Vec::new(),
        };
        let redactor = Redactor::new([SECRET_KEY]);
        let (hooks, events, _, _) = collect_hooks();
        let err = run_codex_appserver(&req, &redactor, &hooks)
            .await
            .unwrap_err();
        match err {
            EngineError::ProcessFailed { message, .. } => {
                assert!(message.contains("boom ***REDACTED***"), "{message}");
                assert!(!message.contains(SECRET_KEY), "{message}");
            }
            other => panic!("unexpected error: {other:?}"),
        }
        assert!(events.lock().unwrap().iter().any(|ev| matches!(
            ev,
            NormalizedTurnEvent::Failed { code, message }
                if code == "upstream_error" && !message.contains(SECRET_KEY)
        )));
    }

    #[tokio::test]
    async fn local_http_engines_reject_non_loopback_and_redact_debug() {
        let redactor = Redactor::default();
        let (hooks, _, _, _) = collect_hooks();

        let oc_req = OpenCodeServerRequest {
            base_url: "https://remote.example.test".to_owned(),
            session_id: None,
            prompt: "hi".to_owned(),
            model: "gpt-5".to_owned(),
            provider_id: None,
            headers: vec![("Authorization".to_owned(), format!("Bearer {SECRET_KEY}"))],
            cwd: PathBuf::from("/tmp"),
        };
        let oc_dbg = format!("{oc_req:?}");
        assert!(!oc_dbg.contains(SECRET_KEY), "{oc_dbg}");
        assert!(matches!(
            run_opencode_server(&oc_req, &redactor, &hooks).await,
            Err(EngineError::InvalidBaseUrl(_))
        ));

        let cb_req = CodeBuddyServerRequest {
            base_url: Some("http://remote.example.test:8080".to_owned()),
            binary: None,
            session_id: None,
            prompt: "hi".to_owned(),
            model: "cb".to_owned(),
            headers: vec![("X-Api-Key".to_owned(), SECRET_KEY.to_owned())],
            cwd: PathBuf::from("/tmp"),
            env: vec![("OPENAI_API_KEY".to_owned(), SECRET_KEY.to_owned())],
        };
        let cb_dbg = format!("{cb_req:?}");
        assert!(!cb_dbg.contains(SECRET_KEY), "{cb_dbg}");
        assert!(matches!(
            run_codebuddy_server(&cb_req, &redactor, &hooks).await,
            Err(EngineError::InvalidBaseUrl(_))
        ));

        let codex_req = CodexAppServerRequest {
            binary: PathBuf::from("/nonexistent"),
            cwd: PathBuf::from("/tmp"),
            prompt: "hi".to_owned(),
            thread_id: None,
            model: String::new(),
            reasoning_effort: None,
            env: vec![("OPENAI_API_KEY".to_owned(), SECRET_KEY.to_owned())],
            extra_args: Vec::new(),
        };
        let codex_dbg = format!("{codex_req:?}");
        assert!(!codex_dbg.contains(SECRET_KEY), "{codex_dbg}");
    }
}
