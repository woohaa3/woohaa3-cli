//! Claude Code 引擎：隔离 `CLAUDE_CONFIG_DIR`、独立进程组与 `stream-json` 投影。
//!
//! `ANTHROPIC_API_KEY` 只通过环境变量注入，绝不写入 `mcp.json` 或其他文件。
//! MCP bearer 写在隔离 home 的 `mcp.json`（`0600`，Drop 即删）里，因为 Claude
//! HTTP MCP 只从配置读取 `headers.Authorization`。
//!
//! root 下 `--dangerously-skip-permissions` / `bypassPermissions` 会被 Claude 拒绝，
//! 因此固定使用 `--permission-mode acceptEdits` 与显式 `--allowedTools`。

use std::collections::HashMap;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use woohaa3_protocol::NormalizedTurnEvent;

use crate::home::IsolatedEngineHome;
use crate::redact::{Redactor, SecretString};
use crate::{
    EngineError, EngineMcpConfig, EngineRunHooks, EngineRunOutcome, EngineRunRequest, prepend_path,
};

const ALLOWED_TOOLS: &str = "Bash,Read,Edit,Write,Glob,Grep";
const STDERR_TAIL_MAX: usize = 8 * 1024;
const SUMMARY_MAX_CHARS: usize = 500;

/// `workspace_env` 不得覆盖这些隔离与凭据变量。
const PROTECTED_ENV: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "CLAUDE_CONFIG_DIR",
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "PATH",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY",
    "DISABLE_AUTOUPDATER",
];

/// 运行一次 Claude Code turn。
///
/// 签名已冻结：实现方不得改参数或返回类型。
pub async fn run(
    req: &EngineRunRequest,
    home: &IsolatedEngineHome,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    if !req.binary_path.is_file() {
        return Err(EngineError::BinaryNotFound(
            req.binary_path.display().to_string(),
        ));
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let mcp_file = match req.mcp.as_ref() {
        Some(mcp) => Some(home.write_private_file("mcp.json", render_mcp_json(mcp).as_bytes())?),
        None => None,
    };

    let mut std_cmd = std::process::Command::new(&req.binary_path);
    woohaa3_proc::configure_isolated_group(&mut std_cmd);
    std_cmd
        .arg("-p")
        .arg(&req.prompt)
        .arg("--output-format")
        .arg("stream-json")
        .arg("--verbose")
        .arg("--setting-sources")
        .arg("")
        .arg("--permission-mode")
        .arg("acceptEdits")
        .arg("--allowedTools")
        .arg(ALLOWED_TOOLS)
        .arg("--model")
        .arg(&req.model);
    if let Some(effort) = req
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|effort| !effort.is_empty())
    {
        std_cmd.arg("--effort").arg(effort);
    }
    if let Some(mcp_file) = &mcp_file {
        std_cmd
            .arg("--mcp-config")
            .arg(mcp_file)
            .arg("--strict-mcp-config");
    }
    std_cmd
        .current_dir(&req.workspace_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    std_cmd.env_clear();
    std_cmd.env("PATH", prepend_path(&req.workspace_bin_dir, None));
    let home_path = home.path();
    std_cmd.env("HOME", home_path);
    std_cmd.env("XDG_CONFIG_HOME", home_path);
    std_cmd.env("XDG_DATA_HOME", home_path);
    std_cmd.env("CLAUDE_CONFIG_DIR", home_path);
    std_cmd.env("ANTHROPIC_API_KEY", req.api_key.expose());
    std_cmd.env("ANTHROPIC_BASE_URL", &req.base_url);
    std_cmd.env("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1");
    std_cmd.env("CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY", "1");
    std_cmd.env("DISABLE_AUTOUPDATER", "1");
    for (key, value) in &req.workspace_env {
        if PROTECTED_ENV.iter().any(|protected| *protected == key) {
            continue;
        }
        std_cmd.env(key, value);
    }

    let mut child = Command::from(std_cmd).spawn()?;
    let pid = child.id().unwrap_or(0);
    let pgid = woohaa3_proc::read_linux_pgid(pid).unwrap_or(pid as i32);
    let identity = woohaa3_proc::ProcessIdentity {
        pid,
        pgid,
        start_ticks: woohaa3_proc::read_linux_start_ticks(pid),
        boot_id: woohaa3_proc::read_boot_id().unwrap_or_default(),
    };
    hooks.spawned(identity);

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (line_tx, mut line_rx) = tokio::sync::mpsc::unbounded_channel();
    let stdout_task = tokio::spawn(async move {
        if let Some(stdout) = stdout {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if line_tx.send(line).is_err() {
                    break;
                }
            }
        }
    });
    let stderr_task = tokio::spawn(async move {
        let mut tail = String::new();
        if let Some(stderr) = stderr {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                push_stderr_tail(&mut tail, &line);
            }
        }
        tail
    });

    let mut state = StreamState::default();
    loop {
        tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => {
                shutdown_cancelled(&mut child, pgid).await;
                stdout_task.abort();
                stderr_task.abort();
                return Err(EngineError::Cancelled);
            }
            line = line_rx.recv() => {
                match line {
                    Some(line) => apply_stdout_line(&line, &mut state, redactor, hooks),
                    None => break,
                }
            }
        }
    }

    let status = tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => {
            shutdown_cancelled(&mut child, pgid).await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(EngineError::Cancelled);
        }
        status = child.wait() => status?,
    };
    stdout_task.abort();
    let stderr_tail = stderr_task.await.unwrap_or_default();

    let exit_code = status.code();
    if let Some(message) = state.failure {
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message: redactor.redact(&message),
        });
    }
    if !status.success() {
        let raw = if stderr_tail.trim().is_empty() {
            format!("claude 退出码 {}", exit_code.unwrap_or(-1))
        } else {
            stderr_tail
        };
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message: redactor.redact(&raw),
        });
    }

    Ok(EngineRunOutcome {
        final_text: state.final_text.map(|text| redactor.redact(&text)),
        native_session_id: state.native_session_id,
        exit_code,
    })
}

/// 渲染 Claude `--mcp-config` 使用的 `mcp.json`。
///
/// 只包含 MCP 名称、HTTP URL，以及可选的 `Authorization` bearer。
/// 不接受、也不写入 API key。
pub fn render_mcp_json(mcp: &EngineMcpConfig) -> String {
    let mut server = Map::new();
    server.insert("type".to_owned(), Value::String("http".to_owned()));
    server.insert("url".to_owned(), Value::String(mcp.url.clone()));
    if let Some(token) = mcp
        .bearer_token
        .as_ref()
        .map(SecretString::expose)
        .filter(|token| !token.is_empty())
    {
        let mut headers = Map::new();
        headers.insert(
            "Authorization".to_owned(),
            Value::String(format!("Bearer {token}")),
        );
        server.insert("headers".to_owned(), Value::Object(headers));
    }

    let mut servers = Map::new();
    servers.insert(mcp.name.clone(), Value::Object(server));
    let mut root = Map::new();
    root.insert("mcpServers".to_owned(), Value::Object(servers));
    Value::Object(root).to_string()
}

/// 解析一行 Claude `--output-format stream-json`。
///
/// 非 JSON 返回 [`None`]，由调用方脱敏后兜底。`tool_names` 用来把后续
/// `tool_result.tool_use_id` 对回 `tool_use.name`。
pub fn parse_claude_stream_line(
    line: &str,
    tool_names: &mut HashMap<String, String>,
) -> Option<ParsedClaudeLine> {
    let value: Value = serde_json::from_str(line).ok()?;
    if !value.is_object() {
        return None;
    }
    let kind = value.get("type").and_then(Value::as_str).unwrap_or("");
    let mut parsed = ParsedClaudeLine::default();

    match kind {
        "system" => {
            if value.get("subtype").and_then(Value::as_str) != Some("init") {
                return Some(parsed);
            }
            let session_id = text_field(&value, &["session_id"]);
            parsed.native_session_id = session_id.clone();
            parsed.events.push(NormalizedTurnEvent::Stage {
                stage: "init".to_owned(),
                detail: session_id,
                summary: None,
            });
        }
        "assistant" => parse_assistant(&value, &mut parsed, tool_names),
        "user" => parse_user(&value, &mut parsed, tool_names),
        "result" => parse_result(&value, &mut parsed),
        _ => {}
    }
    Some(parsed)
}

/// 一行 stream-json 投影出的事件与会话状态。事件尚未脱敏。
#[derive(Debug, Default, Clone)]
pub struct ParsedClaudeLine {
    /// 需要推送给上层的事件。
    pub events: Vec<NormalizedTurnEvent>,
    /// `system/init`（或结果行）里的 `session_id`。
    pub native_session_id: Option<String>,
    /// 本行 assistant `text` 块拼成的文本，追加进最终回答。
    pub assistant_text: Option<String>,
    /// `result` 成功且 `result` 为字符串时的官方文本，仅用于补齐空的最终回答。
    pub result_text: Option<String>,
    /// `is_error` 或非 `success` 的失败说明。
    pub failure: Option<String>,
}

#[derive(Debug, Default)]
struct StreamState {
    native_session_id: Option<String>,
    final_text: Option<String>,
    failure: Option<String>,
    tool_names: HashMap<String, String>,
}

fn apply_stdout_line(
    line: &str,
    state: &mut StreamState,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    match parse_claude_stream_line(trimmed, &mut state.tool_names) {
        Some(mut parsed) => {
            for event in parsed.events.drain(..) {
                hooks.emit(redactor.redact_event(event));
            }
            absorb_parsed(state, parsed);
        }
        None => {
            let redacted = redactor.redact(trimmed);
            hooks.emit(redactor.redact_event(NormalizedTurnEvent::Stage {
                stage: "stdout".to_owned(),
                detail: Some(redacted),
                summary: None,
            }));
        }
    }
}

fn absorb_parsed(state: &mut StreamState, parsed: ParsedClaudeLine) {
    if state.native_session_id.is_none() {
        state.native_session_id = parsed.native_session_id;
    }
    if let Some(text) = parsed.assistant_text {
        append_text(&mut state.final_text, text);
    }
    if let Some(text) = parsed.result_text
        && state
            .final_text
            .as_ref()
            .map(|existing| existing.trim().is_empty())
            .unwrap_or(true)
    {
        state.final_text = Some(text);
    }
    if let Some(message) = parsed.failure {
        state.failure = Some(message);
    }
}

fn append_text(final_text: &mut Option<String>, text: String) {
    match final_text {
        Some(existing) if !existing.is_empty() => {
            existing.push('\n');
            existing.push_str(&text);
        }
        _ => *final_text = Some(text),
    }
}

fn parse_assistant(
    value: &Value,
    parsed: &mut ParsedClaudeLine,
    tool_names: &mut HashMap<String, String>,
) {
    let message = value.get("message").unwrap_or(value);
    let stream_id = text_field(message, &["id"]);
    let mut assistant_text = String::new();
    for block in content_blocks(message) {
        match block.get("type").and_then(Value::as_str) {
            Some("text") => {
                let Some(text) = block.get("text").and_then(Value::as_str) else {
                    continue;
                };
                if text.is_empty() {
                    continue;
                }
                if !assistant_text.is_empty() {
                    assistant_text.push('\n');
                }
                assistant_text.push_str(text);
                parsed.events.push(NormalizedTurnEvent::Message {
                    role: "assistant".to_owned(),
                    content: text.to_owned(),
                    delivery: None,
                    stream_id: stream_id.clone(),
                });
            }
            Some("tool_use") => {
                let name = block
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|name| !name.is_empty())
                    .unwrap_or("tool")
                    .to_owned();
                let call_id = text_field(&block, &["id"]);
                if let Some(id) = &call_id {
                    tool_names.insert(id.clone(), name.clone());
                }
                let summary = block.get("input").map(summarize_value);
                parsed.events.push(NormalizedTurnEvent::ToolStarted {
                    tool: name,
                    call_id,
                    summary,
                });
            }
            _ => {}
        }
    }
    if !assistant_text.is_empty() {
        parsed.assistant_text = Some(assistant_text);
    }
}

fn parse_user(value: &Value, parsed: &mut ParsedClaudeLine, tool_names: &HashMap<String, String>) {
    let message = value.get("message").unwrap_or(value);
    for block in content_blocks(message) {
        if block.get("type").and_then(Value::as_str) != Some("tool_result") {
            continue;
        }
        let call_id = text_field(&block, &["tool_use_id", "id"]);
        let tool = call_id
            .as_ref()
            .and_then(|id| tool_names.get(id))
            .cloned()
            .unwrap_or_else(|| "tool".to_owned());
        let ok = !block
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let summary = block.get("content").and_then(summarize_content);
        parsed.events.push(NormalizedTurnEvent::ToolCompleted {
            tool,
            call_id,
            ok,
            summary,
        });
    }
}

fn parse_result(value: &Value, parsed: &mut ParsedClaudeLine) {
    if parsed.native_session_id.is_none() {
        parsed.native_session_id = text_field(value, &["session_id"]);
    }
    let subtype = value.get("subtype").and_then(Value::as_str).unwrap_or("");
    let is_error = value
        .get("is_error")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if subtype == "success" && !is_error {
        if let Some(text) = value.get("result").and_then(Value::as_str) {
            parsed.result_text = Some(text.to_owned());
        }
        return;
    }
    parsed.failure = Some(failure_message(value, subtype));
}

fn failure_message(value: &Value, subtype: &str) -> String {
    if let Some(text) = value.get("result").and_then(Value::as_str)
        && !text.is_empty()
    {
        return text.to_owned();
    }
    if let Some(error) = value.get("error") {
        if let Some(text) = error.as_str().filter(|text| !text.is_empty()) {
            return text.to_owned();
        }
        if let Some(text) = error
            .get("message")
            .and_then(Value::as_str)
            .filter(|text| !text.is_empty())
        {
            return text.to_owned();
        }
    }
    if subtype.is_empty() {
        "claude result failed".to_owned()
    } else {
        format!("claude result {subtype}")
    }
}

fn content_blocks(message: &Value) -> Vec<Value> {
    match message.get("content") {
        Some(Value::Array(blocks)) => blocks.clone(),
        Some(Value::String(text)) if !text.is_empty() => {
            vec![serde_json::json!({"type": "text", "text": text})]
        }
        _ => Vec::new(),
    }
}

fn text_field(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str)
            && !text.is_empty()
        {
            return Some(text.to_owned());
        }
    }
    None
}

fn summarize_content(content: &Value) -> Option<String> {
    match content {
        Value::String(text) if !text.is_empty() => Some(truncate_summary(text)),
        Value::Array(parts) => {
            let mut joined = String::new();
            for part in parts {
                let text = part
                    .as_str()
                    .or_else(|| part.get("text").and_then(Value::as_str));
                let Some(text) = text.filter(|text| !text.is_empty()) else {
                    continue;
                };
                if !joined.is_empty() {
                    joined.push('\n');
                }
                joined.push_str(text);
            }
            if joined.is_empty() {
                None
            } else {
                Some(truncate_summary(&joined))
            }
        }
        Value::Object(_) => Some(summarize_value(content)),
        _ => None,
    }
}

fn summarize_value(value: &Value) -> String {
    truncate_summary(&value.to_string())
}

fn truncate_summary(text: &str) -> String {
    if text.chars().count() <= SUMMARY_MAX_CHARS {
        return text.to_owned();
    }
    let mut out: String = text.chars().take(SUMMARY_MAX_CHARS).collect();
    out.push('…');
    out
}

fn push_stderr_tail(tail: &mut String, line: &str) {
    if !tail.is_empty() {
        tail.push('\n');
    }
    tail.push_str(line);
    if tail.len() > STDERR_TAIL_MAX {
        let drain = tail.len() - STDERR_TAIL_MAX;
        let cut = tail
            .char_indices()
            .find(|(idx, _)| *idx >= drain)
            .map(|(idx, _)| idx)
            .unwrap_or(tail.len());
        tail.drain(..cut);
    }
}

async fn shutdown_cancelled(child: &mut tokio::process::Child, pgid: i32) {
    let _ = woohaa3_proc::terminate_process_group(pgid, Duration::from_millis(500));
    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CancelSignal, EngineRunHooks};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use woohaa3_protocol::{EngineKind, WireApi};

    const API_KEY: &str = "sk-test-secret-do-not-leak";
    const BEARER: &str = "bearer-test-secret-do-not-leak";

    fn sample_request(dir: &Path, binary: &Path) -> EngineRunRequest {
        EngineRunRequest {
            turn_id: "turn-claude".to_owned(),
            session_id: "session-1".to_owned(),
            engine: EngineKind::Claude,
            base_url: "https://example.test/v1".to_owned(),
            api_key: SecretString::new(API_KEY),
            model: "claude-test".to_owned(),
            wire_api: WireApi::Chat,
            reasoning_effort: Some("  high  ".to_owned()),
            mcp: Some(EngineMcpConfig {
                name: "canvas tools".to_owned(),
                url: "https://mcp.example.test/rpc?q=\"quoted\"".to_owned(),
                bearer_token: Some(SecretString::new(BEARER)),
            }),
            prompt: "say hello".to_owned(),
            binary_path: binary.to_path_buf(),
            node_bin: None,
            native_node_path: None,
            state_dir: dir.to_path_buf(),
            workspace_dir: dir.join("canvas"),
            workspace_bin_dir: dir.join("canvas").join(".woohaa3").join("bin"),
            workspace_env: vec![
                (
                    "WOOHAA3_WORKSPACE_ROOT".to_owned(),
                    dir.join("canvas").display().to_string(),
                ),
                (
                    "ANTHROPIC_API_KEY".to_owned(),
                    "should-not-override".to_owned(),
                ),
                (
                    "ANTHROPIC_BASE_URL".to_owned(),
                    "https://evil.example/override".to_owned(),
                ),
                (
                    "CLAUDE_CONFIG_DIR".to_owned(),
                    "/tmp/should-not-override".to_owned(),
                ),
                ("HOME".to_owned(), "/tmp/should-not-override".to_owned()),
                (
                    "XDG_CONFIG_HOME".to_owned(),
                    "/tmp/should-not-override".to_owned(),
                ),
            ],
        }
    }

    fn write_script(path: &Path, body: &str) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, body).unwrap();
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    fn assert_tree_has_no_secret(root: &Path, secret: &str) {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let text = String::from_utf8_lossy(&std::fs::read(&path).unwrap()).into_owned();
                assert!(
                    !text.contains(secret),
                    "{} 含有明文 api_key",
                    path.display()
                );
            }
        }
    }

    #[test]
    fn render_mcp_json_writes_http_server_and_bearer_but_not_api_key() {
        let mcp = EngineMcpConfig {
            name: "canvas tools".to_owned(),
            url: "https://mcp.example.test/rpc?q=\"quoted\"".to_owned(),
            bearer_token: Some(SecretString::new(BEARER)),
        };
        let rendered = render_mcp_json(&mcp);
        assert!(!rendered.contains(API_KEY));
        assert!(!rendered.contains("api_key"));
        assert!(!rendered.contains("ANTHROPIC_API_KEY"));

        let value: Value = serde_json::from_str(&rendered).unwrap();
        let server = &value["mcpServers"]["canvas tools"];
        assert_eq!(server["type"], "http");
        assert_eq!(server["url"], mcp.url);
        assert_eq!(
            server["headers"]["Authorization"],
            format!("Bearer {BEARER}")
        );

        let without_bearer = render_mcp_json(&EngineMcpConfig {
            name: "plain".to_owned(),
            url: "https://mcp.example.test".to_owned(),
            bearer_token: None,
        });
        let value: Value = serde_json::from_str(&without_bearer).unwrap();
        assert_eq!(value["mcpServers"]["plain"]["type"], "http");
        assert!(value["mcpServers"]["plain"].get("headers").is_none());
        assert!(!without_bearer.contains(BEARER));
        assert!(!without_bearer.contains(API_KEY));
    }

    #[test]
    fn parse_claude_stream_line_projects_init_tools_and_result() {
        let mut tools = HashMap::new();
        let init = parse_claude_stream_line(
            r#"{"type":"system","subtype":"init","session_id":"ses_1"}"#,
            &mut tools,
        )
        .unwrap();
        assert_eq!(init.native_session_id.as_deref(), Some("ses_1"));
        assert!(matches!(
            &init.events[0],
            NormalizedTurnEvent::Stage { stage, detail, .. }
                if stage == "init" && detail.as_deref() == Some("ses_1")
        ));

        let assistant = parse_claude_stream_line(
            r#"{"type":"assistant","message":{"id":"m1","content":[{"type":"text","text":"hello"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls"}}]}}"#,
            &mut tools,
        )
        .unwrap();
        assert_eq!(assistant.assistant_text.as_deref(), Some("hello"));
        assert!(matches!(
            &assistant.events[0],
            NormalizedTurnEvent::Message { role, content, stream_id, .. }
                if role == "assistant" && content == "hello" && stream_id.as_deref() == Some("m1")
        ));
        assert!(matches!(
            &assistant.events[1],
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "Bash" && call_id.as_deref() == Some("toolu_1")
        ));

        let tool_result = parse_claude_stream_line(
            r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok","is_error":false}]}}"#,
            &mut tools,
        )
        .unwrap();
        assert!(matches!(
            &tool_result.events[0],
            NormalizedTurnEvent::ToolCompleted { tool, call_id, ok: true, .. }
                if tool == "Bash" && call_id.as_deref() == Some("toolu_1")
        ));

        let success = parse_claude_stream_line(
            r#"{"type":"result","subtype":"success","is_error":false,"result":"official answer","session_id":"ses_1"}"#,
            &mut tools,
        )
        .unwrap();
        assert_eq!(success.result_text.as_deref(), Some("official answer"));
        assert!(success.failure.is_none());

        let mut state = StreamState::default();
        absorb_parsed(&mut state, success);
        assert_eq!(state.final_text.as_deref(), Some("official answer"));
        assert_eq!(state.native_session_id.as_deref(), Some("ses_1"));

        let errored = parse_claude_stream_line(
            r#"{"type":"result","subtype":"success","is_error":true,"result":"boom"}"#,
            &mut tools,
        )
        .unwrap();
        assert_eq!(errored.failure.as_deref(), Some("boom"));
        assert!(errored.result_text.is_none());

        let failed = parse_claude_stream_line(
            r#"{"type":"result","subtype":"error_during_execution","is_error":true,"error":{"message":"exec failed"}}"#,
            &mut tools,
        )
        .unwrap();
        assert_eq!(failed.failure.as_deref(), Some("exec failed"));
        assert!(parse_claude_stream_line("not json", &mut tools).is_none());
    }

    #[tokio::test]
    async fn run_isolates_env_projects_stream_json_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let canvas = dir.path().join("canvas");
        let bin = canvas.join(".woohaa3").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = dir.path().join("fake-claude");
        write_script(
            &script,
            r#"#!/bin/sh
set -eu
printf '%s\n' "$HOME" > "$WOOHAA3_PROBE_DIR/home"
printf '%s\n' "$XDG_CONFIG_HOME" > "$WOOHAA3_PROBE_DIR/xdg_config"
printf '%s\n' "$XDG_DATA_HOME" > "$WOOHAA3_PROBE_DIR/xdg_data"
printf '%s\n' "$CLAUDE_CONFIG_DIR" > "$WOOHAA3_PROBE_DIR/claude_config"
printf '%s\n' "$ANTHROPIC_BASE_URL" > "$WOOHAA3_PROBE_DIR/base_url"
printf '%s\n' "$ANTHROPIC_API_KEY" > "$WOOHAA3_PROBE_DIR/api_key"
printf '%s\n' "$PATH" > "$WOOHAA3_PROBE_DIR/path"
printf '%s\n' "$PWD" > "$WOOHAA3_PROBE_DIR/cwd"
printf '%s\n' "$WOOHAA3_WORKSPACE_ROOT" > "$WOOHAA3_PROBE_DIR/workspace_env"
printf '%s\n' "$CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" > "$WOOHAA3_PROBE_DIR/disable_traffic"
printf '%s\n' "$CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY" > "$WOOHAA3_PROBE_DIR/disable_survey"
printf '%s\n' "$DISABLE_AUTOUPDATER" > "$WOOHAA3_PROBE_DIR/disable_updater"
: > "$WOOHAA3_PROBE_DIR/args"
for arg in "$@"; do
  printf '%s\n' "$arg" >> "$WOOHAA3_PROBE_DIR/args"
done
if [ -f "$CLAUDE_CONFIG_DIR/mcp.json" ]; then
  cp "$CLAUDE_CONFIG_DIR/mcp.json" "$WOOHAA3_PROBE_DIR/mcp.json"
fi
cat <<'EOF'
{"type":"system","subtype":"init","session_id":"ses_probe"}
{"type":"assistant","message":{"id":"m1","role":"assistant","content":[{"type":"text","text":"answer sk-test-secret-do-not-leak"},{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"echo sk-test-secret-do-not-leak"}}]}}
{"type":"user","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"ok bearer-test-secret-do-not-leak","is_error":false}]}}
{"type":"result","subtype":"success","is_error":false,"result":"official sk-test-secret-do-not-leak","session_id":"ses_probe"}
plain line with bearer-test-secret-do-not-leak
EOF
"#,
        );

        let mut req = sample_request(dir.path(), &script);
        req.workspace_env.push((
            "WOOHAA3_PROBE_DIR".to_owned(),
            dir.path().display().to_string(),
        ));
        let home = IsolatedEngineHome::create(dir.path(), &req.turn_id).unwrap();
        let redactor = crate::build_redactor(&req);
        let events = Arc::new(Mutex::new(Vec::new()));
        let spawned = Arc::new(Mutex::new(None));
        let events_cb = Arc::clone(&events);
        let spawned_cb = Arc::clone(&spawned);
        let hooks = EngineRunHooks {
            on_event: Arc::new(move |event| events_cb.lock().unwrap().push(event)),
            on_spawn: Some(Arc::new(move |identity| {
                *spawned_cb.lock().unwrap() = Some(identity);
            })),
            cancel: CancelSignal::new(),
        };

        let outcome = run(&req, &home, &redactor, &hooks).await.unwrap();
        let probe = dir.path();
        let home_text = home.path().to_string_lossy().into_owned();
        assert_eq!(
            std::fs::read_to_string(probe.join("home")).unwrap().trim(),
            home_text
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("xdg_config"))
                .unwrap()
                .trim(),
            home_text
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("xdg_data"))
                .unwrap()
                .trim(),
            home_text
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("claude_config"))
                .unwrap()
                .trim(),
            home_text
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("base_url"))
                .unwrap()
                .trim(),
            "https://example.test/v1"
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("api_key"))
                .unwrap()
                .trim(),
            API_KEY
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("disable_traffic"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("disable_survey"))
                .unwrap()
                .trim(),
            "1"
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("disable_updater"))
                .unwrap()
                .trim(),
            "1"
        );
        let path = std::fs::read_to_string(probe.join("path")).unwrap();
        assert!(path.starts_with(&bin.display().to_string()));
        assert_eq!(
            std::fs::read_to_string(probe.join("cwd")).unwrap().trim(),
            canvas.display().to_string()
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("workspace_env"))
                .unwrap()
                .trim(),
            canvas.display().to_string()
        );

        let args = std::fs::read_to_string(probe.join("args")).unwrap();
        let arg_lines: Vec<&str> = args.lines().collect();
        assert_eq!(arg_lines[0], "-p");
        assert!(arg_lines.contains(&"say hello"));
        assert!(arg_lines.contains(&"--output-format"));
        assert!(arg_lines.contains(&"stream-json"));
        assert!(arg_lines.contains(&"--verbose"));
        let setting = arg_lines
            .iter()
            .position(|line| *line == "--setting-sources")
            .unwrap();
        assert_eq!(arg_lines[setting + 1], "");
        assert!(arg_lines.contains(&"--permission-mode"));
        assert!(arg_lines.contains(&"acceptEdits"));
        assert!(arg_lines.contains(&"--allowedTools"));
        assert!(arg_lines.contains(&ALLOWED_TOOLS));
        assert!(arg_lines.contains(&"--model"));
        assert!(arg_lines.contains(&"claude-test"));
        let effort = arg_lines
            .iter()
            .position(|line| *line == "--effort")
            .unwrap();
        assert_eq!(arg_lines[effort + 1], "high");
        assert!(arg_lines.contains(&"--mcp-config"));
        assert!(arg_lines.contains(&"--strict-mcp-config"));
        assert!(!args.contains("bypassPermissions"));
        assert!(!args.contains("dangerously-skip-permissions"));

        let mcp_on_disk = std::fs::read_to_string(home.path().join("mcp.json")).unwrap();
        let mcp_probe = std::fs::read_to_string(probe.join("mcp.json")).unwrap();
        for rendered in [&mcp_on_disk, &mcp_probe] {
            assert!(rendered.contains(BEARER));
            assert!(rendered.contains("Bearer "));
            assert!(!rendered.contains(API_KEY));
            assert!(!rendered.contains("ANTHROPIC_API_KEY"));
        }
        assert_tree_has_no_secret(home.path(), API_KEY);

        assert_eq!(outcome.native_session_id.as_deref(), Some("ses_probe"));
        assert_eq!(outcome.exit_code, Some(0));
        let final_text = outcome.final_text.unwrap();
        assert!(final_text.contains("answer"));
        assert!(final_text.contains("***REDACTED***"));
        assert!(!final_text.contains(API_KEY));
        assert!(!final_text.contains(BEARER));

        let identity = spawned.lock().unwrap().clone().unwrap();
        assert!(identity.pid > 0);
        assert_eq!(identity.pgid, identity.pid as i32);

        let rendered = format!("{:?}", events.lock().unwrap());
        assert!(rendered.contains("init"));
        assert!(rendered.contains("ToolStarted"));
        assert!(rendered.contains("ToolCompleted"));
        assert!(rendered.contains("Message"));
        assert!(rendered.contains("***REDACTED***"));
        assert!(!rendered.contains(API_KEY));
        assert!(!rendered.contains(BEARER));
    }

    #[tokio::test]
    async fn run_returns_binary_not_found_and_redacted_process_failed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("canvas")).unwrap();
        let missing = sample_request(dir.path(), &dir.path().join("missing-claude"));
        let home = IsolatedEngineHome::create(dir.path(), "turn-missing").unwrap();
        let redactor = Redactor::new(Vec::<String>::new());
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };
        let err = run(&missing, &home, &redactor, &hooks).await.unwrap_err();
        assert!(matches!(err, EngineError::BinaryNotFound(_)));

        let script = dir.path().join("failing-claude");
        write_script(
            &script,
            r#"#!/bin/sh
echo '{"type":"result","subtype":"error_during_execution","is_error":true,"result":"boom sk-test-secret-do-not-leak"}'
echo 'stderr sk-test-secret-do-not-leak' >&2
exit 3
"#,
        );
        let mut req = sample_request(dir.path(), &script);
        req.mcp = None;
        let home = IsolatedEngineHome::create(dir.path(), "turn-fail").unwrap();
        let redactor = crate::build_redactor(&req);
        let err = run(&req, &home, &redactor, &hooks).await.unwrap_err();
        match err {
            EngineError::ProcessFailed { code, message } => {
                assert_eq!(code, Some(3));
                assert!(message.contains("boom"));
                assert!(!message.contains(API_KEY));
                assert!(message.contains("***REDACTED***"));
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(!home.path().join("mcp.json").exists());
    }

    #[tokio::test]
    async fn run_cancel_kills_blocked_process_group() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("canvas")).unwrap();
        let script = dir.path().join("blocked-claude");
        write_script(
            &script,
            r#"#!/bin/sh
echo "$$" > "$WOOHAA3_PROBE_DIR/pid"
sleep 30 &
echo "$!" > "$WOOHAA3_PROBE_DIR/child"
wait
"#,
        );
        let mut req = sample_request(dir.path(), &script);
        req.mcp = None;
        req.workspace_env.push((
            "WOOHAA3_PROBE_DIR".to_owned(),
            dir.path().display().to_string(),
        ));
        let home = IsolatedEngineHome::create(dir.path(), "turn-cancel").unwrap();
        let redactor = crate::build_redactor(&req);
        let cancel = CancelSignal::new();
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: Some(Arc::new(|_| {})),
            cancel: cancel.clone(),
        };

        let run_fut = run(&req, &home, &redactor, &hooks);
        tokio::pin!(run_fut);
        let started = std::time::Instant::now();
        let outcome = loop {
            tokio::select! {
                result = &mut run_fut => break result,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if dir.path().join("child").is_file() || started.elapsed() > Duration::from_secs(2) {
                        cancel.cancel();
                    }
                }
            }
        };
        assert!(matches!(outcome, Err(EngineError::Cancelled)));
        let pid: u32 = std::fs::read_to_string(dir.path().join("pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let child_pid: u32 = std::fs::read_to_string(dir.path().join("child"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !woohaa3_proc::process_alive(pid),
            "取消后阻塞 shell 应已被杀掉"
        );
        assert!(
            !woohaa3_proc::process_alive(child_pid),
            "取消后进程组内的阻塞子进程应已被杀掉"
        );
    }
}
