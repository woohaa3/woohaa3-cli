//! DeepSeek `dsh` 引擎：隔离 home、受控 `woohaa3.patch.yml`、独立进程组与 stdio JSON-RPC。
//!
//! 凭据只通过 `WOOHAA3_SDK_API_KEY` / `WOOHAA3_MCP_BEARER` 注入。补丁只写
//! `apiKeyEnv` 与 bearer 的环境变量引用，绝不落盘明文 API key。

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use woohaa3_proc::ProcessIdentity;
use woohaa3_protocol::NormalizedTurnEvent;

use crate::home::IsolatedEngineHome;
use crate::redact::Redactor;
use crate::{EngineError, EngineRunHooks, EngineRunOutcome, EngineRunRequest, prepend_path};

/// API key 注入用的环境变量名。补丁只引用它。
const API_KEY_ENV: &str = "WOOHAA3_SDK_API_KEY";
/// MCP bearer 注入用的环境变量名。补丁只写 `${...}` 引用。
const MCP_BEARER_ENV: &str = "WOOHAA3_MCP_BEARER";
/// 隔离补丁在 home 内的文件名。
const PATCH_FILE: &str = "woohaa3.patch.yml";
/// 失败信息里 stderr 尾部保留的最大字节数。
const STDERR_TAIL_BYTES: usize = 8 * 1024;
/// 取消时先发 SIGTERM 的宽限期，超时才升级 SIGKILL。
const CANCEL_GRACE: Duration = Duration::from_millis(500);
/// 模型上下文窗口。与 dsh 缺省容量对齐，避免压缩预算变成负数。
const CONTEXT_WINDOW: u64 = 262_144;
/// 单轮输出预算。
const MAX_TOKENS: u64 = 65_536;

/// 工作区原生工具。补丁不得把它们标成 `disabled`。
const KEPT_WORKSPACE_TOOLS: &[&str] = &[
    "tool-bash",
    "tool-fs",
    "tool-fs-search",
    "tool-working-directory",
];

/// 与工作区执行冲突、必须显式禁用的内建插件。
const DISABLED_PLUGINS: &[&str] = &[
    "tool-skill",
    "tool-todo",
    "tool-goal",
    "tool-web",
    "tool-subagent",
    "tool-subagent-control",
    "tool-subagent-list-agents",
    "tool-subagent-fork",
    "tool-workflow",
    "tool-plugin-manager",
    "plan-mode",
    "skill",
    "skill-filesystem",
    "skill-badge",
    "commands",
    "command-feedback",
    "command-compact",
    "command-goal",
    "schedule",
    "tool-schedule",
    "tool-ask-user",
    "present",
];

/// 不允许被 `workspace_env` 覆盖的保留变量。
const PROTECTED_ENV: &[&str] = &[
    API_KEY_ENV,
    MCP_BEARER_ENV,
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "DSH_HOME",
    "PATH",
    "NODE_PATH",
];

type StdoutLines = tokio::io::Lines<BufReader<ChildStdout>>;

/// 运行一次 `dsh` turn。`req.binary_path` 指向 `entry.mjs`。
///
/// 签名已冻结：实现方不得改参数或返回类型。
pub async fn run(
    req: &EngineRunRequest,
    home: &IsolatedEngineHome,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    if !req.binary_path.is_file() {
        return Err(EngineError::BinaryNotFound(
            req.binary_path.display().to_string(),
        ));
    }

    let node_bin = resolve_node_bin(req)?;
    let patch = build_dsh_patch(req);
    let patch_path = home.write_private_file(PATCH_FILE, patch.as_bytes())?;
    let extra = bearer_redactor(req);

    let mut std_cmd = std::process::Command::new(&node_bin);
    woohaa3_proc::configure_isolated_group(&mut std_cmd);
    std_cmd
        .arg(&req.binary_path)
        .arg("--profile")
        .arg("sdk")
        .arg("--patch")
        .arg(&patch_path)
        .current_dir(&req.workspace_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_isolated_env(&mut std_cmd, req, home.path(), node_bin.parent());

    let mut child = tokio::process::Command::from(std_cmd).spawn()?;
    let pid = child.id().unwrap_or(0);
    let identity = ProcessIdentity {
        pid,
        pgid: woohaa3_proc::read_linux_pgid(pid).unwrap_or(pid as i32),
        start_ticks: woohaa3_proc::read_linux_start_ticks(pid),
        boot_id: woohaa3_proc::read_boot_id().unwrap_or_default(),
    };
    let pgid = identity.pgid;
    hooks.spawned(identity);
    tracing::debug!(pid, pgid, "已启动隔离 dsh 进程组");

    if hooks.cancel.is_cancelled() {
        terminate_dsh_group(pgid).await;
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(EngineError::Cancelled);
    }

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| EngineError::Protocol("dsh stdin 未被捕获".to_owned()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::Protocol("dsh stdout 未被捕获".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| EngineError::Protocol("dsh stderr 未被捕获".to_owned()))?;
    let stderr_task = tokio::spawn(drain_stderr(stderr));
    let mut lines = BufReader::new(stdout).lines();

    let mut accum = StreamAccum::default();
    let outcome = drive_until_end(
        &mut stdin, &mut lines, req, redactor, &extra, hooks, &mut accum,
    )
    .await;
    drop(stdin);

    match outcome {
        DriveOutcome::Cancelled => {
            shutdown(child, lines, stderr_task, pgid, hooks, ShutdownMode::Kill).await;
            Err(EngineError::Cancelled)
        }
        DriveOutcome::Io(err) => {
            let (_status, stderr_tail) =
                shutdown(child, lines, stderr_task, pgid, hooks, ShutdownMode::Stop).await;
            let message = redact_text(redactor, &extra, &format!("{err}\n{stderr_tail}"));
            Err(EngineError::Io(std::io::Error::other(message)))
        }
        DriveOutcome::Protocol(message) => {
            let (_status, stderr_tail) =
                shutdown(child, lines, stderr_task, pgid, hooks, ShutdownMode::Stop).await;
            Err(EngineError::Protocol(join_redacted(
                redactor,
                &extra,
                &message,
                &stderr_tail,
            )))
        }
        DriveOutcome::Finished => {
            let (status, stderr_tail) = shutdown(
                child,
                lines,
                stderr_task,
                pgid,
                hooks,
                ShutdownMode::Graceful,
            )
            .await;
            finish_outcome(status, &stderr_tail, accum, redactor, &extra, hooks)
        }
    }
}

/// 解析 Node 可执行文件。
///
/// 顺序：`req.node_bin` → `WOOHAA3_NODE_BIN` → 当前 `PATH` 中的 `node`。
pub fn resolve_node_bin(req: &EngineRunRequest) -> Result<PathBuf, EngineError> {
    resolve_node_bin_in(
        req,
        std::env::var_os("WOOHAA3_NODE_BIN").as_deref(),
        std::env::var_os("PATH").as_deref(),
    )
}

fn resolve_node_bin_in(
    req: &EngineRunRequest,
    node_env: Option<&OsStr>,
    search_path: Option<&OsStr>,
) -> Result<PathBuf, EngineError> {
    if let Some(path) = req
        .node_bin
        .as_ref()
        .filter(|path| !path.as_os_str().is_empty())
    {
        if path.is_file() {
            return Ok(path.clone());
        }
        return Err(EngineError::BinaryNotFound(path.display().to_string()));
    }
    if let Some(raw) = node_env.filter(|raw| !raw.is_empty()) {
        let path = PathBuf::from(raw);
        if path.is_file() {
            return Ok(path);
        }
    }
    if let Some(found) = find_executable_in("node", search_path) {
        return Ok(found);
    }
    Err(EngineError::BinaryNotFound("node".to_owned()))
}

fn find_executable_in(name: &str, search_path: Option<&OsStr>) -> Option<PathBuf> {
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

/// 渲染 `<home>/woohaa3.patch.yml`。
///
/// 只写 `apiKeyEnv` 与 bearer 环境变量引用。输出中不会出现明文 API key。
pub fn build_dsh_patch(req: &EngineRunRequest) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "# kept workspace tools: {}",
        KEPT_WORKSPACE_TOOLS.join(", ")
    ));
    lines.push("- id: llm-pi-ai".to_owned());
    lines.push("  config:".to_owned());
    lines.push("    providers:".to_owned());
    lines.push("      woohaa3:".to_owned());
    lines.push("        api: openai-completions".to_owned());
    lines.push(format!("        baseURL: {}", yaml_quote(&req.base_url)));
    lines.push(format!("        apiKeyEnv: {}", yaml_quote(API_KEY_ENV)));
    if let Some(effort) = req
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|effort| !effort.is_empty())
    {
        lines.push(format!("        reasoning: {}", yaml_quote(effort)));
    }
    lines.push("        compat:".to_owned());
    lines.push("          supportsReasoningEffort: true".to_owned());
    lines.push("        models:".to_owned());
    lines.push(format!("          - id: {}", yaml_quote(&req.model)));
    lines.push(format!("            name: {}", yaml_quote(&req.model)));
    lines.push("            input: [text, image]".to_owned());
    lines.push(format!("            contextWindow: {CONTEXT_WINDOW}"));
    lines.push(format!("            maxTokens: {MAX_TOKENS}"));

    for id in DISABLED_PLUGINS {
        debug_assert!(
            !KEPT_WORKSPACE_TOOLS.contains(id),
            "保留工具不得写入禁用列表: {id}"
        );
        lines.push(format!("- id: {id}"));
        lines.push("  disabled: true".to_owned());
    }

    if let Some(mcp) = &req.mcp {
        lines.push("- insert:".to_owned());
        lines.push("    - id: woohaa3-mcp".to_owned());
        lines.push(format!(
            "      name: {}",
            yaml_quote("@deepseek-ai/dsh-mcp-client")
        ));
        lines.push("      config:".to_owned());
        lines.push(format!("        serverName: {}", yaml_quote(&mcp.name)));
        lines.push("        transport: streamable-http".to_owned());
        lines.push(format!("        url: {}", yaml_quote(&mcp.url)));
        if mcp.bearer_token.is_some() {
            lines.push("        headers:".to_owned());
            lines.push(format!(
                "          Authorization: {}",
                yaml_quote(&format!("Bearer ${{{MCP_BEARER_ENV}}}"))
            ));
        }
        lines.push("        failOnStartupError: true".to_owned());
    }

    lines.push(String::new());
    lines.join("\n")
}

fn yaml_quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_owned())
}

fn apply_isolated_env(
    cmd: &mut std::process::Command,
    req: &EngineRunRequest,
    home: &Path,
    node_parent: Option<&Path>,
) {
    cmd.env_clear();
    cmd.env("PATH", prepend_path(&req.workspace_bin_dir, node_parent));
    cmd.env("HOME", home);
    cmd.env("XDG_CONFIG_HOME", home);
    cmd.env("XDG_DATA_HOME", home);
    cmd.env("DSH_HOME", home);
    cmd.env(API_KEY_ENV, req.api_key.expose());
    if let Some(native) = &req.native_node_path {
        cmd.env("NODE_PATH", native);
    }
    if let Some(token) = req.mcp.as_ref().and_then(|mcp| mcp.bearer_token.as_ref()) {
        cmd.env(MCP_BEARER_ENV, token.expose());
    }
    for (key, value) in &req.workspace_env {
        if PROTECTED_ENV.contains(&key.as_str()) || !is_injectable_env(key, value) {
            continue;
        }
        cmd.env(key, value);
    }
}

fn is_injectable_env(key: &str, value: &str) -> bool {
    !key.is_empty()
        && !key.contains('=')
        && !key.contains('\0')
        && !value.contains('\0')
        && !key.contains('\n')
        && !key.contains('\r')
}

fn bearer_redactor(req: &EngineRunRequest) -> Redactor {
    let token = req
        .mcp
        .as_ref()
        .and_then(|mcp| mcp.bearer_token.as_ref())
        .map(|token| token.expose().to_owned());
    Redactor::new(token)
}

fn redact_text(redactor: &Redactor, extra: &Redactor, text: &str) -> String {
    extra.redact(&redactor.redact(text))
}

fn emit_event(
    hooks: &EngineRunHooks,
    redactor: &Redactor,
    extra: &Redactor,
    event: NormalizedTurnEvent,
) {
    hooks.emit(extra.redact_event(redactor.redact_event(event)));
}

/// 一条 `session.event` 投影出的事件与收尾信息（尚未脱敏）。
#[derive(Debug, Clone, PartialEq)]
pub struct DshProjected {
    /// 需要推送给上层的事件。
    pub events: Vec<NormalizedTurnEvent>,
    /// 本条事件携带的助手文本。
    pub text: Option<String>,
    /// 通知里的原生会话 id。
    pub session_id: Option<String>,
    /// `turn/end` 收尾；非结束事件为空。
    pub turn_end: Option<DshTurnEnd>,
}

/// `turn/end` 的结束原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DshTurnEnd {
    /// `reason.kind`。缺省按 `completed` 处理。
    pub kind: String,
    /// `error` / `aborted` / `blocked` 为失败收尾。
    pub failed: bool,
    /// 已提取、尚未脱敏的说明。
    pub message: String,
}

/// 把一条 stdout JSON 投影为 dsh 会话事件。非 `session.event` 返回 `None`。
pub fn project_dsh_notification(value: &Value) -> Option<DshProjected> {
    let object = value.as_object()?;
    let method = object.get("method").and_then(Value::as_str)?;
    if method != "session.event" && method != "session/event" {
        return None;
    }
    let params = object.get("params").and_then(Value::as_object)?;
    let session_id = first_string(params, &["sessionId", "session_id"]);
    let event = params
        .get("event")
        .and_then(Value::as_object)
        .unwrap_or(params);
    let event_type = event.get("type").and_then(Value::as_str).unwrap_or("");
    let data = event.get("data").and_then(Value::as_object);

    let mut projected = DshProjected {
        events: Vec::new(),
        text: None,
        session_id,
        turn_end: None,
    };

    match event_type {
        "assistant/message" | "text/delta" => {
            if let Some(text) = assistant_text(data).filter(|text| !text.is_empty()) {
                projected.text = Some(text.clone());
                projected.events.push(NormalizedTurnEvent::Message {
                    role: "assistant".to_owned(),
                    content: text,
                    delivery: Some(
                        if event_type == "text/delta" {
                            "append"
                        } else {
                            "replace"
                        }
                        .to_owned(),
                    ),
                    stream_id: data
                        .and_then(|data| first_string(data, &["messageId", "streamId", "id"])),
                });
            }
        }
        "tool/call" => {
            projected.events.push(NormalizedTurnEvent::ToolStarted {
                tool: tool_name(data),
                call_id: data.and_then(|data| first_string(data, &["callId", "call_id", "id"])),
                summary: data.and_then(|data| summary_of(data, &["arguments", "input", "summary"])),
            });
        }
        "tool/result" => {
            projected.events.push(NormalizedTurnEvent::ToolCompleted {
                tool: tool_name(data),
                call_id: data.and_then(|data| first_string(data, &["callId", "call_id", "id"])),
                ok: data.is_none_or(tool_ok),
                summary: data.and_then(|data| {
                    summary_of(data, &["result", "output", "summary", "error", "message"])
                }),
            });
        }
        "turn/end" => {
            projected.turn_end = Some(turn_end_of(data));
        }
        _ => {}
    }

    Some(projected)
}

fn assistant_text(data: Option<&Map<String, Value>>) -> Option<String> {
    let data = data?;
    if let Some(message) = data.get("message").and_then(Value::as_object) {
        if let Some(content) = message.get("content").and_then(Value::as_array) {
            let mut out = String::new();
            for block in content {
                let Some(block) = block.as_object() else {
                    continue;
                };
                if block.get("type").and_then(Value::as_str) != Some("text") {
                    continue;
                }
                if let Some(text) = block.get("text").and_then(Value::as_str) {
                    out.push_str(text);
                }
            }
            if !out.is_empty() {
                return Some(out);
            }
        }
        if let Some(text) = first_string(message, &["text", "content"]) {
            return Some(text);
        }
    }
    first_string(data, &["text", "delta", "content"])
}

fn tool_name(data: Option<&Map<String, Value>>) -> String {
    data.and_then(|data| first_string(data, &["name", "tool"]))
        .unwrap_or_else(|| "tool".to_owned())
}

fn tool_ok(data: &Map<String, Value>) -> bool {
    if let Some(ok) = data.get("ok").and_then(Value::as_bool) {
        return ok;
    }
    if let Some(is_error) = data.get("isError").and_then(Value::as_bool) {
        return !is_error;
    }
    !data.get("error").is_some_and(|error| !error.is_null())
}

fn turn_end_of(data: Option<&Map<String, Value>>) -> DshTurnEnd {
    let kind = data
        .and_then(|data| data.get("reason"))
        .and_then(|reason| {
            reason.as_str().map(str::to_owned).or_else(|| {
                reason
                    .as_object()
                    .and_then(|object| object.get("kind").and_then(Value::as_str))
                    .map(str::to_owned)
            })
        })
        .or_else(|| {
            data.and_then(|data| data.get("kind").and_then(Value::as_str))
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "completed".to_owned());
    let failed = matches!(kind.as_str(), "error" | "aborted" | "blocked");
    let message = data
        .and_then(|data| data.get("reason"))
        .and_then(Value::as_object)
        .and_then(|reason| first_string(reason, &["message", "error", "detail"]))
        .unwrap_or_else(|| format!("dsh turn 结束: {kind}"));
    DshTurnEnd {
        kind,
        failed,
        message,
    }
}

fn summary_of(data: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for key in keys {
        let Some(value) = data.get(*key) else {
            continue;
        };
        if value.is_null() {
            continue;
        }
        if let Some(text) = value.as_str() {
            if !text.is_empty() {
                return Some(text.to_owned());
            }
            continue;
        }
        return Some(value.to_string());
    }
    None
}

fn first_string(object: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn extract_session_id(result: &Value) -> Option<String> {
    if let Some(text) = result.as_str().filter(|text| !text.is_empty()) {
        return Some(text.to_owned());
    }
    let object = result.as_object()?;
    for key in ["sessionId", "session_id", "id"] {
        let Some(value) = object.get(key) else {
            continue;
        };
        if let Some(text) = value.as_str().filter(|text| !text.is_empty()) {
            return Some(text.to_owned());
        }
        if let Some(number) = value.as_i64() {
            return Some(number.to_string());
        }
        if let Some(number) = value.as_u64() {
            return Some(number.to_string());
        }
    }
    None
}

fn session_id_from_response(value: &Value) -> Option<String> {
    value
        .get("result")
        .and_then(extract_session_id)
        .or_else(|| {
            value
                .as_object()
                .and_then(|object| first_string(object, &["sessionId", "session_id"]))
        })
}

fn extract_result_text(result: &Value) -> Option<String> {
    if let Some(text) = result.as_str().filter(|text| !text.is_empty()) {
        return Some(text.to_owned());
    }
    let object = result.as_object()?;
    first_string(
        object,
        &["text", "content", "finalText", "final_text", "message"],
    )
}

fn response_id(value: &Value) -> Option<i64> {
    let id = value.get("id")?;
    id.as_i64()
        .or_else(|| id.as_u64().and_then(|number| i64::try_from(number).ok()))
        .or_else(|| id.as_str().and_then(|text| text.parse().ok()))
}

fn rpc_error_message(value: &Value) -> Option<String> {
    let error = value.get("error")?;
    if error.is_null() {
        return None;
    }
    let message = error
        .as_str()
        .map(str::to_owned)
        .or_else(|| {
            error
                .as_object()
                .and_then(|object| first_string(object, &["message", "detail", "error"]))
        })
        .unwrap_or_else(|| "dsh JSON-RPC 返回错误".to_owned());
    Some(message)
}

fn parse_json_line(line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

#[derive(Debug, Default)]
struct StreamAccum {
    session_id: Option<String>,
    final_text: String,
    saw_text: bool,
    fallback_text: Option<String>,
    turn_end: Option<DshTurnEnd>,
}

fn apply_projected(
    projected: &DshProjected,
    accum: &mut StreamAccum,
    redactor: &Redactor,
    extra: &Redactor,
    hooks: &EngineRunHooks,
) {
    if accum.session_id.is_none() {
        accum.session_id = projected.session_id.clone();
    }
    if let Some(text) = &projected.text {
        accum.saw_text = true;
        accum.final_text.push_str(text);
    }
    if projected.turn_end.is_some() {
        accum.turn_end = projected.turn_end.clone();
    }
    for event in &projected.events {
        emit_event(hooks, redactor, extra, event.clone());
    }
}

enum Read {
    Line(String),
    Eof,
    Cancelled,
    Io(std::io::Error),
}

async fn read_line(lines: &mut StdoutLines, hooks: &EngineRunHooks) -> Read {
    tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => Read::Cancelled,
        next = lines.next_line() => match next {
            Ok(Some(line)) => Read::Line(line),
            Ok(None) => Read::Eof,
            Err(err) => Read::Io(err),
        },
    }
}

enum Wait {
    Response(Value),
    Finished,
    Protocol(String),
    Cancelled,
    Io(std::io::Error),
}

async fn wait_response(
    lines: &mut StdoutLines,
    expected_id: i64,
    accum: &mut StreamAccum,
    redactor: &Redactor,
    extra: &Redactor,
    hooks: &EngineRunHooks,
) -> Wait {
    loop {
        match read_line(lines, hooks).await {
            Read::Cancelled => return Wait::Cancelled,
            Read::Eof => return Wait::Finished,
            Read::Io(err) => return Wait::Io(err),
            Read::Line(line) => {
                let Some(value) = parse_json_line(&line) else {
                    continue;
                };
                if let Some(projected) = project_dsh_notification(&value) {
                    apply_projected(&projected, accum, redactor, extra, hooks);
                    continue;
                }
                if response_id(&value) == Some(expected_id) {
                    if let Some(message) = rpc_error_message(&value) {
                        return Wait::Protocol(message);
                    }
                    return Wait::Response(value);
                }
                if response_id(&value).is_some() {
                    if let Some(message) = rpc_error_message(&value) {
                        return Wait::Protocol(message);
                    }
                }
            }
        }
    }
}

async fn write_rpc(
    stdin: &mut ChildStdin,
    id: i64,
    method: &str,
    params: Value,
) -> Result<(), std::io::Error> {
    let line = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    }))
    .map_err(std::io::Error::other)?;
    let mut payload = line;
    payload.push('\n');
    stdin.write_all(payload.as_bytes()).await?;
    stdin.flush().await?;
    Ok(())
}

fn init_params(req: &EngineRunRequest) -> Value {
    let mut params = json!({
        "cwd": req.workspace_dir.display().to_string(),
        "provider": "woohaa3",
        "model": req.model,
    });
    if let Some(effort) = req
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|effort| !effort.is_empty())
    {
        params["reasoning_effort"] = Value::String(effort.to_owned());
    }
    params
}

fn session_params(req: &EngineRunRequest) -> Value {
    json!({
        "cwd": req.workspace_dir.display().to_string(),
        "provider": "woohaa3",
        "model": req.model,
    })
}

enum DriveOutcome {
    Finished,
    Protocol(String),
    Cancelled,
    Io(std::io::Error),
}

enum ShutdownMode {
    Graceful,
    Stop,
    Kill,
}

async fn drive_until_end(
    stdin: &mut ChildStdin,
    lines: &mut StdoutLines,
    req: &EngineRunRequest,
    redactor: &Redactor,
    extra: &Redactor,
    hooks: &EngineRunHooks,
    accum: &mut StreamAccum,
) -> DriveOutcome {
    if let Err(err) = write_rpc(stdin, 1, "initialize", init_params(req)).await {
        return DriveOutcome::Io(err);
    }
    match wait_response(lines, 1, accum, redactor, extra, hooks).await {
        Wait::Cancelled => return DriveOutcome::Cancelled,
        Wait::Io(err) => return DriveOutcome::Io(err),
        Wait::Protocol(message) => return DriveOutcome::Protocol(message),
        Wait::Finished => {
            return DriveOutcome::Protocol("dsh 在 initialize 响应前退出".to_owned());
        }
        Wait::Response(_) => {}
    }

    if let Err(err) = write_rpc(stdin, 2, "session/create", session_params(req)).await {
        return DriveOutcome::Io(err);
    }
    match wait_response(lines, 2, accum, redactor, extra, hooks).await {
        Wait::Cancelled => return DriveOutcome::Cancelled,
        Wait::Io(err) => return DriveOutcome::Io(err),
        Wait::Protocol(message) => return DriveOutcome::Protocol(message),
        Wait::Finished => {
            return DriveOutcome::Protocol("dsh 在 session/create 响应前退出".to_owned());
        }
        Wait::Response(value) => match session_id_from_response(&value) {
            Some(session_id) => accum.session_id = Some(session_id),
            None => {
                return DriveOutcome::Protocol("session/create 响应缺少 sessionId".to_owned());
            }
        },
    }

    let session_id = accum.session_id.clone().unwrap_or_default();
    if let Err(err) = write_rpc(
        stdin,
        3,
        "turn/send",
        json!({
            "sessionId": session_id,
            "input": req.prompt,
        }),
    )
    .await
    {
        return DriveOutcome::Io(err);
    }

    loop {
        match read_line(lines, hooks).await {
            Read::Cancelled => return DriveOutcome::Cancelled,
            Read::Eof => return DriveOutcome::Finished,
            Read::Io(err) => return DriveOutcome::Io(err),
            Read::Line(line) => {
                let Some(value) = parse_json_line(&line) else {
                    continue;
                };
                if let Some(projected) = project_dsh_notification(&value) {
                    let ended = projected.turn_end.is_some();
                    apply_projected(&projected, accum, redactor, extra, hooks);
                    if ended {
                        return DriveOutcome::Finished;
                    }
                    continue;
                }
                if response_id(&value) == Some(3) {
                    if let Some(message) = rpc_error_message(&value) {
                        return DriveOutcome::Protocol(message);
                    }
                    if accum.fallback_text.is_none() {
                        accum.fallback_text = value.get("result").and_then(extract_result_text);
                    }
                } else if response_id(&value).is_some() {
                    if let Some(message) = rpc_error_message(&value) {
                        return DriveOutcome::Protocol(message);
                    }
                }
            }
        }
    }
}

async fn shutdown(
    mut child: Child,
    mut lines: StdoutLines,
    stderr_task: tokio::task::JoinHandle<String>,
    pgid: i32,
    hooks: &EngineRunHooks,
    mode: ShutdownMode,
) -> (Option<ExitStatus>, String) {
    match mode {
        ShutdownMode::Kill => {
            terminate_dsh_group(pgid).await;
            let _ = child.kill().await;
            let status = child.wait().await.ok();
            stderr_task.abort();
            (status, String::new())
        }
        ShutdownMode::Stop => {
            terminate_dsh_group(pgid).await;
            let _ = child.kill().await;
            let status = child.wait().await.ok();
            let stderr_tail = stderr_task.await.unwrap_or_default();
            (status, stderr_tail)
        }
        ShutdownMode::Graceful => {
            loop {
                tokio::select! {
                    biased;
                    _ = hooks.cancel.cancelled() => {
                        terminate_dsh_group(pgid).await;
                        let _ = child.kill().await;
                        let status = child.wait().await.ok();
                        stderr_task.abort();
                        return (status, String::new());
                    }
                    next = lines.next_line() => match next {
                        Ok(Some(_)) => continue,
                        _ => break,
                    },
                }
            }
            let status = tokio::select! {
                biased;
                _ = hooks.cancel.cancelled() => {
                    terminate_dsh_group(pgid).await;
                    let _ = child.kill().await;
                    let status = child.wait().await.ok();
                    stderr_task.abort();
                    return (status, String::new());
                }
                status = child.wait() => status.ok(),
            };
            let stderr_tail = stderr_task.await.unwrap_or_default();
            (status, stderr_tail)
        }
    }
}

fn finish_outcome(
    status: Option<ExitStatus>,
    stderr_tail: &str,
    accum: StreamAccum,
    redactor: &Redactor,
    extra: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    let exit_code = status.as_ref().and_then(ExitStatus::code);
    let success = status.as_ref().is_some_and(ExitStatus::success);

    if let Some(end) = accum.turn_end.as_ref().filter(|end| end.failed) {
        if end.kind == "aborted" && hooks.cancel.is_cancelled() {
            return Err(EngineError::Cancelled);
        }
        let message = join_redacted(redactor, extra, &end.message, stderr_tail);
        return Err(EngineError::Protocol(message));
    }

    if accum.session_id.is_none() {
        return Err(EngineError::Protocol(join_redacted(
            redactor,
            extra,
            "dsh 未返回 sessionId",
            stderr_tail,
        )));
    }

    if !success && accum.turn_end.is_none() {
        let message = join_redacted(redactor, extra, "dsh 进程异常退出", stderr_tail);
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message,
        });
    }

    let raw = if accum.saw_text {
        accum.final_text
    } else {
        accum.fallback_text.unwrap_or_default()
    };
    let final_text = {
        let redacted = redact_text(redactor, extra, &raw);
        if redacted.is_empty() {
            None
        } else {
            Some(redacted)
        }
    };
    let native_session_id = accum
        .session_id
        .map(|session_id| redact_text(redactor, extra, &session_id));

    emit_event(
        hooks,
        redactor,
        extra,
        NormalizedTurnEvent::Completed {
            final_text: final_text.clone(),
            native_session_id: native_session_id.clone(),
            exit_code,
        },
    );

    Ok(EngineRunOutcome {
        final_text,
        native_session_id,
        exit_code,
    })
}

fn join_redacted(
    redactor: &Redactor,
    extra: &Redactor,
    message: &str,
    stderr_tail: &str,
) -> String {
    let stderr_tail = stderr_tail.trim();
    let raw = if stderr_tail.is_empty() {
        message.to_owned()
    } else {
        format!("{message}\n{stderr_tail}")
    };
    tail(&redact_text(redactor, extra, &raw), STDERR_TAIL_BYTES)
}

async fn drain_stderr(mut stderr: ChildStderr) -> String {
    let mut raw = Vec::new();
    if let Err(err) = stderr.read_to_end(&mut raw).await {
        tracing::debug!(error = %err, "读取 dsh stderr 失败");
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

async fn terminate_dsh_group(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    let terminated = tokio::task::spawn_blocking(move || {
        woohaa3_proc::terminate_process_group(pgid, CANCEL_GRACE)
    })
    .await;
    match terminated {
        Ok(Ok(outcome)) => {
            tracing::debug!(pgid, outcome = ?outcome, "已终止 dsh 进程组");
        }
        Ok(Err(err)) => tracing::warn!(pgid, error = %err, "终止 dsh 进程组失败"),
        Err(err) => tracing::warn!(pgid, error = %err, "等待进程组终止任务失败"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use woohaa3_protocol::{EngineKind, WireApi};

    use super::*;
    use crate::redact::SecretString;
    use crate::{CancelSignal, EngineMcpConfig};

    const API_SECRET: &str = "sk-dsh-secret-do-not-leak";
    const MCP_SECRET: &str = "dsh-bearer-secret-do-not-leak";

    fn sample_request(dir: &Path) -> EngineRunRequest {
        EngineRunRequest {
            turn_id: "turn-dsh".to_owned(),
            session_id: "session-1".to_owned(),
            engine: EngineKind::Dsh,
            base_url: "https://example.test/v1".to_owned(),
            api_key: SecretString::new(API_SECRET),
            model: "gpt-test".to_owned(),
            wire_api: WireApi::Chat,
            reasoning_effort: Some("high".to_owned()),
            mcp: Some(EngineMcpConfig {
                name: "canvas".to_owned(),
                url: "https://mcp.example.test".to_owned(),
                bearer_token: Some(SecretString::new(MCP_SECRET)),
            }),
            prompt: "hello there".to_owned(),
            binary_path: dir.join("entry.mjs"),
            node_bin: None,
            native_node_path: None,
            state_dir: dir.join("state"),
            workspace_dir: dir.join("canvas"),
            workspace_bin_dir: dir.join("canvas").join(".woohaa3").join("bin"),
            workspace_env: Vec::new(),
        }
    }

    fn write_file(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
    }

    #[test]
    fn build_dsh_patch_keeps_workspace_tools_and_never_embeds_api_key() {
        let dir = tempfile::tempdir().unwrap();
        let req = sample_request(dir.path());
        let yaml = build_dsh_patch(&req);

        assert!(
            yaml.contains("baseURL: \"https://example.test/v1\""),
            "{yaml}"
        );
        assert!(yaml.contains("woohaa3:"), "{yaml}");
        assert!(
            yaml.contains("apiKeyEnv: \"WOOHAA3_SDK_API_KEY\""),
            "{yaml}"
        );
        assert!(yaml.contains("supportsReasoningEffort: true"), "{yaml}");
        assert!(yaml.contains("reasoning: \"high\""), "{yaml}");
        assert!(yaml.contains("contextWindow: 262144"), "{yaml}");
        assert!(yaml.contains("maxTokens: 65536"), "{yaml}");
        assert!(yaml.contains("input: [text, image]"), "{yaml}");
        assert!(yaml.contains("tool-bash"), "{yaml}");
        assert!(yaml.contains("tool-fs"), "{yaml}");
        assert!(yaml.contains("tool-fs-search"), "{yaml}");
        assert!(yaml.contains("tool-working-directory"), "{yaml}");
        assert!(
            !yaml.contains("- id: tool-bash\n  disabled: true"),
            "{yaml}"
        );
        assert!(!yaml.contains("- id: tool-fs\n  disabled: true"), "{yaml}");
        assert!(yaml.contains("- id: plan-mode\n  disabled: true"), "{yaml}");
        assert!(yaml.contains("dsh-mcp-client"), "{yaml}");
        assert!(yaml.contains("WOOHAA3_MCP_BEARER"), "{yaml}");
        assert!(!yaml.contains(API_SECRET), "{yaml}");
        assert!(!yaml.contains(MCP_SECRET), "{yaml}");
        assert!(!yaml.contains("api_key:"), "{yaml}");
    }

    #[test]
    fn resolve_node_bin_prefers_request_then_env_then_path() {
        let dir = tempfile::tempdir().unwrap();
        let explicit = dir.path().join("node-explicit");
        write_file(&explicit, "node");
        let mut req = sample_request(dir.path());
        req.node_bin = Some(explicit.clone());
        assert_eq!(resolve_node_bin_in(&req, None, None).unwrap(), explicit);

        let missing = dir.path().join("missing-node");
        req.node_bin = Some(missing.clone());
        let err = resolve_node_bin_in(&req, None, None).unwrap_err();
        assert!(
            matches!(err, EngineError::BinaryNotFound(name) if name == missing.display().to_string())
        );

        req.node_bin = None;
        let from_env = dir.path().join("node-from-env");
        write_file(&from_env, "node");
        assert_eq!(
            resolve_node_bin_in(&req, Some(from_env.as_os_str()), None).unwrap(),
            from_env
        );

        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let path_node = bin_dir.join("node");
        write_file(&path_node, "#!/bin/sh\nexit 0\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path_node, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            resolve_node_bin_in(
                &req,
                Some(OsStr::new("/missing/node")),
                Some(bin_dir.as_os_str())
            )
            .unwrap(),
            path_node
        );

        let err =
            resolve_node_bin_in(&req, None, Some(OsStr::new("/definitely/missing"))).unwrap_err();
        assert!(matches!(err, EngineError::BinaryNotFound(name) if name == "node"));
    }

    #[test]
    fn project_dsh_notification_maps_message_tools_and_turn_end() {
        let message = project_dsh_notification(&json!({
            "jsonrpc": "2.0",
            "method": "session.event",
            "params": {
                "sessionId": "ses-1",
                "event": {
                    "type": "assistant/message",
                    "data": {
                        "message": { "content": [{ "type": "text", "text": "hello" }] }
                    }
                }
            }
        }))
        .unwrap();
        assert_eq!(message.session_id.as_deref(), Some("ses-1"));
        assert_eq!(message.text.as_deref(), Some("hello"));
        assert!(matches!(
            &message.events[0],
            NormalizedTurnEvent::Message { content, delivery, .. }
                if content == "hello" && delivery.as_deref() == Some("replace")
        ));

        let started = project_dsh_notification(&json!({
            "method": "session.event",
            "params": {
                "event": { "type": "tool/call", "data": { "name": "bash", "callId": "c1", "arguments": "ls" } }
            }
        }))
        .unwrap();
        assert!(matches!(
            &started.events[0],
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "bash" && call_id.as_deref() == Some("c1")
        ));

        let completed = project_dsh_notification(&json!({
            "method": "session/event",
            "params": {
                "event": { "type": "tool/result", "data": { "name": "bash", "callId": "c1", "ok": false, "result": "no" } }
            }
        }))
        .unwrap();
        assert!(matches!(
            &completed.events[0],
            NormalizedTurnEvent::ToolCompleted { ok: false, summary: Some(summary), .. }
                if summary == "no"
        ));

        let ended = project_dsh_notification(&json!({
            "method": "session.event",
            "params": { "event": { "type": "turn/end", "data": { "reason": { "kind": "error", "message": "boom" } } } }
        }))
        .unwrap();
        let end = ended.turn_end.expect("应有 turn/end");
        assert!(end.failed);
        assert_eq!(end.kind, "error");
        assert_eq!(end.message, "boom");
        assert!(project_dsh_notification(&json!({"id": 1, "result": {}})).is_none());
    }

    fn node_exec_path() -> PathBuf {
        let output = std::process::Command::new("node")
            .arg("-e")
            .arg("process.stdout.write(process.execPath)")
            .output()
            .expect("测试机应有 node");
        assert!(output.status.success(), "无法解析 node 路径");
        PathBuf::from(String::from_utf8(output.stdout).unwrap())
    }

    #[tokio::test]
    async fn run_rejects_missing_entry_before_spawn() {
        let dir = tempfile::tempdir().unwrap();
        let req = sample_request(dir.path());
        let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id).unwrap();
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };
        let err = run(&req, &home, &Redactor::new([API_SECRET]), &hooks)
            .await
            .unwrap_err();
        assert!(
            matches!(err, EngineError::BinaryNotFound(ref path) if path.ends_with("entry.mjs")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn run_isolates_home_redacts_events_and_returns_final_text() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("canvas");
        std::fs::create_dir_all(workspace.join(".woohaa3").join("bin")).unwrap();
        let entry = dir.path().join("entry.mjs");
        let report = dir.path().join("report.json");
        let native = dir.path().join("native-modules");
        std::fs::create_dir_all(&native).unwrap();
        write_file(
            &entry,
            r#"
import { createInterface } from "node:readline";
import { writeFileSync, writeSync } from "node:fs";

const report = {
  dshHome: process.env.DSH_HOME ?? "",
  home: process.env.HOME ?? "",
  apiKey: process.env.WOOHAA3_SDK_API_KEY ?? "",
  bearer: process.env.WOOHAA3_MCP_BEARER ?? "",
  nodePath: process.env.NODE_PATH ?? "",
  cwd: process.cwd(),
  argv: process.argv.slice(1),
  path: process.env.PATH ?? "",
  workspaceRoot: process.env.WOOHAA3_WORKSPACE_ROOT ?? "",
};
if (process.env.MOCK_REPORT_PATH) {
  writeFileSync(process.env.MOCK_REPORT_PATH, JSON.stringify(report));
}

function emit(value) {
  writeSync(1, JSON.stringify(value) + "\n");
}

const rl = createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  const msg = JSON.parse(line);
  if (msg.method === "initialize") {
    emit({ jsonrpc: "2.0", id: msg.id, result: { ok: true } });
    return;
  }
  if (msg.method === "session/create") {
    emit({ jsonrpc: "2.0", id: msg.id, result: { sessionId: "ses-dsh-1" } });
    return;
  }
  if (msg.method === "turn/send") {
    emit({ jsonrpc: "2.0", id: msg.id, result: { accepted: true } });
    const secret = process.env.WOOHAA3_SDK_API_KEY;
    emit({
      jsonrpc: "2.0",
      method: "session.event",
      params: {
        sessionId: "ses-dsh-1",
        event: {
          type: "assistant/message",
          data: { message: { content: [{ type: "text", text: "hello " + secret }] } },
        },
      },
    });
    emit({
      jsonrpc: "2.0",
      method: "session.event",
      params: {
        sessionId: "ses-dsh-1",
        event: { type: "tool/call", data: { name: "bash", callId: "c1", arguments: "ls" } },
      },
    });
    emit({
      jsonrpc: "2.0",
      method: "session.event",
      params: {
        sessionId: "ses-dsh-1",
        event: { type: "tool/result", data: { name: "bash", callId: "c1", ok: true, result: "done " + secret } },
      },
    });
    emit({
      jsonrpc: "2.0",
      method: "session.event",
      params: {
        sessionId: "ses-dsh-1",
        event: { type: "turn/end", data: { reason: { kind: "completed" } } },
      },
    });
    process.exit(0);
  }
});
"#,
        );

        let mut req = sample_request(dir.path());
        req.binary_path = entry;
        req.node_bin = Some(node_exec_path());
        req.native_node_path = Some(native.clone());
        req.workspace_dir = workspace.clone();
        req.workspace_bin_dir = workspace.join(".woohaa3").join("bin");
        req.workspace_env = vec![
            ("MOCK_REPORT_PATH".to_owned(), report.display().to_string()),
            ("HOME".to_owned(), "/should-not-override".to_owned()),
            ("DSH_HOME".to_owned(), "/should-not-override".to_owned()),
            (API_KEY_ENV.to_owned(), "should-not-override".to_owned()),
            (
                "WOOHAA3_WORKSPACE_ROOT".to_owned(),
                workspace.display().to_string(),
            ),
        ];

        let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id).unwrap();
        let redactor = crate::build_redactor(&req);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let hooks = EngineRunHooks {
            on_event: Arc::new(move |event| sink.lock().unwrap().push(event)),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };

        let outcome =
            tokio::time::timeout(Duration::from_secs(15), run(&req, &home, &redactor, &hooks))
                .await
                .expect("dsh run 超时")
                .unwrap();

        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.native_session_id.as_deref(), Some("ses-dsh-1"));
        let final_text = outcome.final_text.expect("应有最终文本");
        assert!(final_text.contains("hello"), "{final_text}");
        assert!(final_text.contains("***REDACTED***"), "{final_text}");
        assert!(!final_text.contains(API_SECRET), "{final_text}");

        let recorded: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&report).unwrap()).unwrap();
        assert_eq!(recorded["dshHome"], home.path().display().to_string());
        assert_eq!(recorded["home"], home.path().display().to_string());
        assert_eq!(recorded["apiKey"], API_SECRET);
        assert_eq!(recorded["bearer"], MCP_SECRET);
        assert_eq!(recorded["nodePath"], native.display().to_string());
        assert_eq!(recorded["cwd"], workspace.display().to_string());
        assert_eq!(recorded["workspaceRoot"], workspace.display().to_string());
        let argv = recorded["argv"].to_string();
        assert!(argv.contains("--profile"), "{argv}");
        assert!(argv.contains("sdk"), "{argv}");
        assert!(argv.contains("woohaa3.patch.yml"), "{argv}");
        let path = recorded["path"].as_str().unwrap();
        assert!(
            path.starts_with(&req.workspace_bin_dir.display().to_string()),
            "{path}"
        );

        let patch_path = home.path().join(PATCH_FILE);
        let patch = std::fs::read_to_string(&patch_path).unwrap();
        assert!(
            patch.contains("apiKeyEnv: \"WOOHAA3_SDK_API_KEY\""),
            "{patch}"
        );
        assert!(!patch.contains(API_SECRET), "{patch}");
        assert!(!patch.contains(MCP_SECRET), "{patch}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&patch_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let events = events.lock().unwrap();
        let rendered = format!("{events:?}");
        assert!(!rendered.contains(API_SECRET), "{rendered}");
        assert!(!rendered.contains(MCP_SECRET), "{rendered}");
        assert!(rendered.contains("***REDACTED***"), "{rendered}");
        assert!(events.iter().any(|event| matches!(
            event,
            NormalizedTurnEvent::ToolStarted { tool, .. } if tool == "bash"
        )));
        assert!(
            events
                .iter()
                .any(|event| matches!(event, NormalizedTurnEvent::ToolCompleted { ok: true, .. }))
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, NormalizedTurnEvent::Completed { .. }))
        );
    }

    #[tokio::test]
    async fn run_cancel_kills_blocked_mock_process() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("canvas");
        std::fs::create_dir_all(workspace.join(".woohaa3").join("bin")).unwrap();
        let entry = dir.path().join("entry.mjs");
        write_file(
            &entry,
            "setInterval(() => {}, 1000);\nawait new Promise(() => {});\n",
        );

        let mut req = sample_request(dir.path());
        req.binary_path = entry;
        req.node_bin = Some(node_exec_path());
        req.workspace_dir = workspace.clone();
        req.workspace_bin_dir = workspace.join(".woohaa3").join("bin");

        let (spawned_tx, mut spawned_rx) = tokio::sync::mpsc::unbounded_channel();
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: Some(Arc::new(move |identity| {
                let _ = spawned_tx.send(identity);
            })),
            cancel: CancelSignal::new(),
        };
        let cancel_hooks = hooks.clone();
        let redactor = Redactor::new([API_SECRET, MCP_SECRET]);

        let handle = tokio::spawn(async move {
            let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id).unwrap();
            run(&req, &home, &redactor, &hooks).await
        });

        let identity = tokio::time::timeout(Duration::from_secs(10), spawned_rx.recv())
            .await
            .expect("等待 dsh 子进程启动超时")
            .expect("on_spawn 未报告进程身份");
        cancel_hooks.cancel.cancel();

        let result = tokio::time::timeout(Duration::from_secs(15), handle)
            .await
            .expect("取消后 run 未及时返回")
            .expect("run 任务不应 panic");
        assert!(matches!(result, Err(EngineError::Cancelled)), "{result:?}");
        assert!(
            !woohaa3_proc::process_group_has_live_members(identity.pgid),
            "进程组 {} 应已被强杀",
            identity.pgid
        );
        assert!(
            !woohaa3_proc::process_alive(identity.pid),
            "阻塞子进程 {} 应已死亡",
            identity.pid
        );
    }
}
