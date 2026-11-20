//! OpenCode 引擎：隔离 home、受控 `opencode.json`、独立进程组与 JSON 事件投影。
//!
//! 凭据只通过环境变量注入（`WOOHAA3_SDK_API_KEY` / `WOOHAA3_MCP_BEARER_TOKEN`），
//! 配置里只写 `{env:...}` 引用，绝不落盘明文 API key 或 bearer token。

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::{ChildStderr, Command};
use woohaa3_protocol::NormalizedTurnEvent;
use woohaa3_proc::ProcessIdentity;

use crate::home::IsolatedEngineHome;
use crate::redact::Redactor;
use crate::{EngineError, EngineRunHooks, EngineRunOutcome, EngineRunRequest, prepend_path};

/// API key 注入用的环境变量名；`opencode.json` 只引用它。
const API_KEY_ENV: &str = "WOOHAA3_SDK_API_KEY";
/// MCP bearer token 注入用的环境变量名。
const MCP_BEARER_ENV: &str = "WOOHAA3_MCP_BEARER_TOKEN";
/// 隔离配置在 home 内的相对路径。
const CONFIG_REL_PATH: &str = "opencode/opencode.json";
/// 失败信息里 stderr 尾部保留的最大字节数。
const STDERR_TAIL_BYTES: usize = 8 * 1024;
/// 取消时先发 SIGTERM 的宽限期，超时才升级 SIGKILL。
const CANCEL_GRACE: Duration = Duration::from_millis(500);
/// 不允许被 `workspace_env` 覆盖的保留变量。
const PROTECTED_ENV: &[&str] = &[
    API_KEY_ENV,
    MCP_BEARER_ENV,
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "OPENCODE_CONFIG",
    "PATH",
];

/// 运行一次 OpenCode turn。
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

    let bin = resolve_opencode_binary(req)?;
    let config_json = render_opencode_config_json(req)?;
    let config_path = home.write_private_file(CONFIG_REL_PATH, config_json.as_bytes())?;

    let mut std_cmd = std::process::Command::new(&bin);
    woohaa3_proc::configure_isolated_group(&mut std_cmd);
    std_cmd
        .arg("run")
        .arg("--standalone")
        .arg("--auto")
        .arg("--format")
        .arg("json")
        .arg("-m")
        .arg(format!("woohaa3/{}", req.model))
        .arg(&req.prompt)
        .current_dir(&req.workspace_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    std_cmd.env_clear();
    std_cmd.env("PATH", prepend_path(&req.workspace_bin_dir, bin.parent()));
    let home_path = home.path();
    std_cmd.env("HOME", home_path);
    std_cmd.env("XDG_CONFIG_HOME", home_path);
    std_cmd.env("XDG_DATA_HOME", home_path);
    std_cmd.env("XDG_STATE_HOME", home_path);
    std_cmd.env("XDG_CACHE_HOME", home_path);
    std_cmd.env("OPENCODE_CONFIG", &config_path);
    std_cmd.env(API_KEY_ENV, req.api_key.expose());
    if let Some(token) = req.mcp.as_ref().and_then(|mcp| mcp.bearer_token.as_ref()) {
        std_cmd.env(MCP_BEARER_ENV, token.expose());
    }
    for (key, value) in &req.workspace_env {
        if PROTECTED_ENV.contains(&key.as_str()) || !is_injectable_env(key, value) {
            continue;
        }
        std_cmd.env(key, value);
    }

    let mut child = Command::from(std_cmd).spawn()?;
    let pid = child.id().unwrap_or(0);
    let identity = ProcessIdentity {
        pid,
        pgid: woohaa3_proc::read_linux_pgid(pid).unwrap_or(pid as i32),
        start_ticks: woohaa3_proc::read_linux_start_ticks(pid),
        boot_id: woohaa3_proc::read_boot_id().unwrap_or_default(),
    };
    let pgid = identity.pgid;
    hooks.spawned(identity);

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::Protocol("opencode stdout 未被捕获".to_owned()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| EngineError::Protocol("opencode stderr 未被捕获".to_owned()))?;
    let stderr_task = tokio::spawn(drain_stderr(stderr));

    let mut state = RunState::default();
    let mut lines = BufReader::new(stdout).lines();
    loop {
        tokio::select! {
            biased;
            _ = hooks.cancel.cancelled() => {
                terminate_opencode_group(pgid).await;
                let _ = child.kill().await;
                let _ = child.wait().await;
                stderr_task.abort();
                return Err(EngineError::Cancelled);
            }
            next = lines.next_line() => match next {
                Ok(Some(line)) => apply_stdout_line(&line, redactor, hooks, &mut state),
                Ok(None) => break,
                Err(err) => {
                    terminate_opencode_group(pgid).await;
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    stderr_task.abort();
                    return Err(EngineError::Io(err));
                }
            },
        }
    }

    let status = tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => {
            terminate_opencode_group(pgid).await;
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_task.abort();
            return Err(EngineError::Cancelled);
        }
        status = child.wait() => status?,
    };

    let stderr_tail = stderr_task.await.unwrap_or_default();
    let exit_code = status.code();

    if !status.success() {
        let message = failure_message(state.last_error.as_deref(), &stderr_tail, redactor);
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message,
        });
    }

    let final_text = state
        .final_text
        .map(|text| redactor.redact(&text))
        .filter(|text| !text.is_empty());
    let native_session_id = state.native_session_id;

    hooks.emit(redactor.redact_event(NormalizedTurnEvent::Completed {
        final_text: final_text.clone(),
        native_session_id: native_session_id.clone(),
        exit_code,
    }));

    Ok(EngineRunOutcome {
        final_text,
        native_session_id,
        exit_code,
    })
}

/// 解析 OpenCode 可执行文件。
///
/// `req.binary_path` 非空且存在时直接采用；否则在当前 `PATH` 中搜索 `opencode`。
pub fn resolve_opencode_binary(req: &EngineRunRequest) -> Result<PathBuf, EngineError> {
    resolve_opencode_binary_in(req, std::env::var_os("PATH").as_deref())
}

fn resolve_opencode_binary_in(
    req: &EngineRunRequest,
    search_path: Option<&OsStr>,
) -> Result<PathBuf, EngineError> {
    if !req.binary_path.as_os_str().is_empty() && req.binary_path.exists() {
        return Ok(req.binary_path.clone());
    }
    if let Some(found) = find_executable_in("opencode", search_path) {
        return Ok(found);
    }
    Err(EngineError::BinaryNotFound("opencode".to_owned()))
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

/// 渲染隔离 `opencode.json`。
///
/// `apiKey` 与 MCP `Authorization` 都只写 `{env:...}` 引用；函数输出里不会出现明文凭据。
pub fn render_opencode_config_json(req: &EngineRunRequest) -> Result<String, EngineError> {
    let mut options = Map::new();
    options.insert("baseURL".to_owned(), Value::String(req.base_url.clone()));
    options.insert(
        "apiKey".to_owned(),
        Value::String(format!("{{env:{API_KEY_ENV}}}")),
    );

    let mut models = Map::new();
    models.insert(req.model.clone(), json!({ "name": req.model.clone() }));

    let mut provider_entry = Map::new();
    provider_entry.insert(
        "npm".to_owned(),
        Value::String("@ai-sdk/openai-compatible".to_owned()),
    );
    provider_entry.insert(
        "name".to_owned(),
        Value::String("Woohaa3 Controlled Provider".to_owned()),
    );
    provider_entry.insert("options".to_owned(), Value::Object(options));
    provider_entry.insert("models".to_owned(), Value::Object(models));

    let mut providers = Map::new();
    providers.insert("woohaa3".to_owned(), Value::Object(provider_entry));

    let mut config = Map::new();
    config.insert(
        "$schema".to_owned(),
        Value::String("https://opencode.ai/config.json".to_owned()),
    );
    config.insert("provider".to_owned(), Value::Object(providers));
    config.insert(
        "model".to_owned(),
        Value::String(format!("woohaa3/{}", req.model)),
    );

    if let Some(mcp) = &req.mcp {
        let mut entry = Map::new();
        entry.insert("type".to_owned(), Value::String("remote".to_owned()));
        entry.insert("url".to_owned(), Value::String(mcp.url.clone()));
        entry.insert("enabled".to_owned(), Value::Bool(true));
        if mcp.bearer_token.is_some() {
            let mut headers = Map::new();
            headers.insert(
                "Authorization".to_owned(),
                Value::String(format!("Bearer {{env:{MCP_BEARER_ENV}}}")),
            );
            entry.insert("headers".to_owned(), Value::Object(headers));
        }
        let mut servers = Map::new();
        servers.insert(mcp.name.clone(), Value::Object(entry));
        config.insert("mcp".to_owned(), Value::Object(servers));
    }

    serde_json::to_string_pretty(&Value::Object(config))
        .map_err(|err| EngineError::Protocol(format!("opencode.json 序列化失败: {err}")))
}

/// 解析一行 OpenCode `--format json` 输出。非 JSON 或非对象返回 `None`。
pub fn parse_opencode_json_line(line: &str) -> Option<OpenCodeParsedLine> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(trimmed).ok()?;
    let object = value.as_object()?;

    let mut parsed = OpenCodeParsedLine {
        native_session_id: first_string(object, &["sessionID", "session_id", "sessionId"]),
        ..OpenCodeParsedLine::default()
    };

    match object.get("type").and_then(Value::as_str).unwrap_or("") {
        "text" | "text_delta" | "message" => {
            let text = object
                .get("part")
                .and_then(Value::as_object)
                .and_then(|part| part.get("text"))
                .and_then(Value::as_str)
                .or_else(|| object.get("text").and_then(Value::as_str))
                .or_else(|| object.get("content").and_then(Value::as_str));
            if let Some(text) = text.map(str::trim).filter(|text| !text.is_empty()) {
                parsed.text = Some(text.to_owned());
                parsed.events.push(NormalizedTurnEvent::Message {
                    role: "assistant".to_owned(),
                    content: text.to_owned(),
                    delivery: None,
                    stream_id: parsed.native_session_id.clone(),
                });
            }
        }
        "tool_use" | "tool" => {
            if let Some(event) = tool_event(object) {
                parsed.events.push(event);
            }
        }
        "error" => {
            let message = error_message(object);
            parsed.error = Some(message.clone());
            parsed.events.push(NormalizedTurnEvent::Failed {
                code: "opencode_error".to_owned(),
                message,
            });
        }
        "step_start" | "step_started" => parsed.events.push(NormalizedTurnEvent::Stage {
            stage: "step_start".to_owned(),
            detail: first_string(object, &["stepID", "step_id", "id"]),
            summary: None,
        }),
        "step_finish" | "step_finished" => parsed.events.push(NormalizedTurnEvent::Stage {
            stage: "step_finish".to_owned(),
            detail: first_string(object, &["stepID", "step_id", "id"]),
            summary: first_string(object, &["reason", "status"]),
        }),
        _ => {}
    }

    Some(parsed)
}

/// 一行 OpenCode JSON 输出投影出的事件与状态（尚未脱敏）。
#[derive(Debug, Default, Clone, PartialEq)]
pub struct OpenCodeParsedLine {
    /// 本条记录携带的会话 id。
    pub native_session_id: Option<String>,
    /// `type == "text"` 中提取的文本片段。
    pub text: Option<String>,
    /// `type == "error"` 中提取的错误说明。
    pub error: Option<String>,
    /// 需要推送给上层的事件（尚未脱敏）。
    pub events: Vec<NormalizedTurnEvent>,
}

fn tool_event(object: &Map<String, Value>) -> Option<NormalizedTurnEvent> {
    let part = object.get("part").and_then(Value::as_object);
    let tool = part
        .and_then(|part| part.get("tool"))
        .and_then(Value::as_str)
        .or_else(|| part.and_then(|part| part.get("name")).and_then(Value::as_str))
        .or_else(|| object.get("tool").and_then(Value::as_str))
        .unwrap_or("tool")
        .to_owned();
    let call_id = part
        .and_then(|part| part.get("callID"))
        .and_then(Value::as_str)
        .or_else(|| part.and_then(|part| part.get("call_id")).and_then(Value::as_str))
        .or_else(|| part.and_then(|part| part.get("id")).and_then(Value::as_str))
        .or_else(|| object.get("callID").and_then(Value::as_str))
        .map(str::to_owned);
    let status = part
        .and_then(|part| part.get("state"))
        .and_then(Value::as_object)
        .and_then(|state| state.get("status"))
        .and_then(Value::as_str)
        .or_else(|| part.and_then(|part| part.get("status")).and_then(Value::as_str))
        .or_else(|| object.get("status").and_then(Value::as_str));
    let summary = part
        .and_then(|part| part.get("state"))
        .and_then(Value::as_object)
        .and_then(|state| state.get("output"))
        .and_then(Value::as_str)
        .or_else(|| part.and_then(|part| part.get("summary")).and_then(Value::as_str))
        .map(str::to_owned);

    match status {
        None | Some("pending" | "running" | "started" | "in_progress") => {
            Some(NormalizedTurnEvent::ToolStarted {
                tool,
                call_id,
                summary,
            })
        }
        Some(status) => Some(NormalizedTurnEvent::ToolCompleted {
            tool,
            call_id,
            ok: !matches!(status, "error" | "failed"),
            summary,
        }),
    }
}

fn error_message(object: &Map<String, Value>) -> String {
    object
        .get("error")
        .and_then(|error| match error {
            Value::String(text) => Some(text.clone()),
            Value::Object(map) => map
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| map.get("detail").and_then(Value::as_str))
                .map(str::to_owned),
            _ => None,
        })
        .or_else(|| object.get("message").and_then(Value::as_str).map(str::to_owned))
        .or_else(|| {
            object
                .get("part")
                .and_then(Value::as_object)
                .and_then(|part| part.get("text"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "opencode 报告错误".to_owned())
}

fn first_string(object: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| object.get(*key).and_then(Value::as_str))
        .map(str::to_owned)
}

/// 运行期累积状态。
#[derive(Debug, Default)]
struct RunState {
    native_session_id: Option<String>,
    final_text: Option<String>,
    last_error: Option<String>,
}

fn apply_stdout_line(line: &str, redactor: &Redactor, hooks: &EngineRunHooks, state: &mut RunState) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let Some(parsed) = parse_opencode_json_line(trimmed) else {
        let redacted = redactor.redact(trimmed);
        let slot = state.final_text.get_or_insert_with(String::new);
        if !slot.is_empty() {
            slot.push('\n');
        }
        slot.push_str(&redacted);
        hooks.emit(redactor.redact_event(NormalizedTurnEvent::Stage {
            stage: "stdout".to_owned(),
            detail: Some(redacted),
            summary: None,
        }));
        return;
    };

    if let Some(session) = parsed.native_session_id {
        state.native_session_id = Some(session);
    }
    if let Some(text) = parsed.text {
        state
            .final_text
            .get_or_insert_with(String::new)
            .push_str(&text);
    }
    if let Some(error) = parsed.error {
        state.last_error = Some(error);
    }
    for event in parsed.events {
        hooks.emit(redactor.redact_event(event));
    }
}

/// 并发读取 stderr 并只保留尾部。
async fn drain_stderr(mut stderr: ChildStderr) -> String {
    let mut raw = Vec::new();
    if let Err(err) = stderr.read_to_end(&mut raw).await {
        tracing::debug!(error = %err, "读取 opencode stderr 失败");
    }
    tail(&String::from_utf8_lossy(&raw), STDERR_TAIL_BYTES)
}

fn failure_message(error: Option<&str>, stderr_tail: &str, redactor: &Redactor) -> String {
    let stderr_tail = stderr_tail.trim();
    let raw = match (error, stderr_tail.is_empty()) {
        (Some(error), false) => format!("{error}\n{stderr_tail}"),
        (Some(error), true) => error.to_owned(),
        (None, false) => stderr_tail.to_owned(),
        (None, true) => "opencode 进程以非零状态退出".to_owned(),
    };
    // 先脱敏再截尾，避免敏感串恰好横跨截断边界而泄漏前半段。
    tail(&redactor.redact(&raw), STDERR_TAIL_BYTES)
}

/// 取字符串按字节计的尾部，且不切断 UTF-8 字符边界。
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

async fn terminate_opencode_group(pgid: i32) {
    if pgid <= 0 {
        return;
    }
    let terminated = tokio::task::spawn_blocking(move || {
        woohaa3_proc::terminate_process_group(pgid, CANCEL_GRACE)
    })
    .await;
    match terminated {
        Ok(Ok(outcome)) => {
            tracing::debug!(pgid, outcome = ?outcome, "已终止 opencode 进程组");
        }
        Ok(Err(err)) => tracing::warn!(pgid, error = %err, "终止 opencode 进程组失败"),
        Err(err) => tracing::warn!(pgid, error = %err, "等待进程组终止任务失败"),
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

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use woohaa3_protocol::{EngineKind, WireApi};

    use super::*;
    use crate::redact::SecretString;
    use crate::{CancelSignal, EngineMcpConfig};

    const API_SECRET: &str = "sk-opencode-secret-do-not-leak";
    const MCP_SECRET: &str = "mcp-bearer-secret-do-not-leak";

    fn sample_request(dir: &Path) -> EngineRunRequest {
        EngineRunRequest {
            turn_id: "turn-opencode".to_owned(),
            session_id: "session-1".to_owned(),
            engine: EngineKind::Opencode,
            base_url: "https://example.test/v1".to_owned(),
            api_key: SecretString::new(API_SECRET),
            model: "gpt-test".to_owned(),
            wire_api: WireApi::Chat,
            reasoning_effort: None,
            mcp: Some(EngineMcpConfig {
                name: "canvas".to_owned(),
                url: "https://mcp.example.test".to_owned(),
                bearer_token: Some(SecretString::new(MCP_SECRET)),
            }),
            prompt: "hello there".to_owned(),
            binary_path: dir.join("opencode"),
            node_bin: None,
            native_node_path: None,
            state_dir: dir.join("state"),
            workspace_dir: dir.join("canvas"),
            workspace_bin_dir: dir.join("canvas").join(".woohaa3").join("bin"),
            workspace_env: Vec::new(),
        }
    }

    fn write_executable(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn render_config_json_uses_env_refs_and_never_embeds_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let req = sample_request(dir.path());
        let rendered = render_opencode_config_json(&req).unwrap();

        assert!(rendered.contains("\"baseURL\""), "{rendered}");
        assert!(rendered.contains("https://example.test/v1"), "{rendered}");
        assert!(
            rendered.contains("{env:WOOHAA3_SDK_API_KEY}"),
            "{rendered}"
        );
        assert!(rendered.contains("woohaa3/gpt-test"), "{rendered}");
        assert!(!rendered.contains(API_SECRET), "{rendered}");
        assert!(!rendered.contains(MCP_SECRET), "{rendered}");

        let value: Value = serde_json::from_str(&rendered).unwrap();
        assert_eq!(
            value["$schema"],
            Value::String("https://opencode.ai/config.json".to_owned())
        );
        assert_eq!(
            value["provider"]["woohaa3"]["options"]["apiKey"],
            Value::String("{env:WOOHAA3_SDK_API_KEY}".to_owned())
        );
        assert_eq!(
            value["provider"]["woohaa3"]["options"]["baseURL"],
            Value::String("https://example.test/v1".to_owned())
        );
        assert_eq!(
            value["provider"]["woohaa3"]["models"]["gpt-test"]["name"],
            Value::String("gpt-test".to_owned())
        );
        assert_eq!(
            value["model"],
            Value::String("woohaa3/gpt-test".to_owned())
        );
        assert_eq!(
            value["mcp"]["canvas"]["type"],
            Value::String("remote".to_owned())
        );
        assert_eq!(
            value["mcp"]["canvas"]["url"],
            Value::String("https://mcp.example.test".to_owned())
        );
        assert_eq!(
            value["mcp"]["canvas"]["headers"]["Authorization"],
            Value::String("Bearer {env:WOOHAA3_MCP_BEARER_TOKEN}".to_owned())
        );

        let without_mcp = EngineRunRequest {
            mcp: None,
            ..sample_request(dir.path())
        };
        let rendered_without = render_opencode_config_json(&without_mcp).unwrap();
        assert!(!rendered_without.contains("\"mcp\""), "{rendered_without}");
    }

    #[test]
    fn resolve_opencode_binary_prefers_explicit_path_then_searches_path() {
        let dir = tempfile::tempdir().unwrap();
        let explicit = dir.path().join("custom-opencode");
        write_executable(&explicit, "#!/bin/sh\nexit 0\n");

        let mut req = sample_request(dir.path());
        req.binary_path = explicit.clone();
        assert_eq!(resolve_opencode_binary(&req).unwrap(), explicit);

        let path_bin = dir.path().join("path-bin");
        std::fs::create_dir_all(&path_bin).unwrap();
        let found = path_bin.join("opencode");
        write_executable(&found, "#!/bin/sh\nexit 0\n");

        req.binary_path = PathBuf::new();
        let resolved = resolve_opencode_binary_in(&req, Some(path_bin.as_os_str())).unwrap();
        assert_eq!(resolved, found);

        let empty_bin = dir.path().join("empty-bin");
        std::fs::create_dir_all(&empty_bin).unwrap();
        let err = resolve_opencode_binary_in(&req, Some(empty_bin.as_os_str())).unwrap_err();
        assert!(matches!(err, EngineError::BinaryNotFound(name) if name == "opencode"));
    }

    #[test]
    fn parse_opencode_json_line_extracts_session_text_tools_and_errors() {
        let text = parse_opencode_json_line(
            r#"{"type":"text","sessionID":"ses_1","part":{"text":"hello"}}"#,
        )
        .unwrap();
        assert_eq!(text.native_session_id.as_deref(), Some("ses_1"));
        assert_eq!(text.text.as_deref(), Some("hello"));
        assert!(matches!(
            &text.events[0],
            NormalizedTurnEvent::Message { content, .. } if content == "hello"
        ));

        let started = parse_opencode_json_line(
            r#"{"type":"tool_use","session_id":"ses_1","part":{"tool":"bash","callID":"call-1","state":{"status":"running"}}}"#,
        )
        .unwrap();
        assert_eq!(started.native_session_id.as_deref(), Some("ses_1"));
        assert!(matches!(
            &started.events[0],
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "bash" && call_id.as_deref() == Some("call-1")
        ));

        let completed = parse_opencode_json_line(
            r#"{"type":"tool_use","sessionID":"ses_1","part":{"tool":"bash","callID":"call-1","state":{"status":"completed","output":"ok"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            &completed.events[0],
            NormalizedTurnEvent::ToolCompleted { tool, ok: true, summary: Some(summary), .. }
                if tool == "bash" && summary == "ok"
        ));

        let failed = parse_opencode_json_line(
            r#"{"type":"tool_use","sessionID":"ses_1","part":{"tool":"bash","callID":"call-2","state":{"status":"failed"}}}"#,
        )
        .unwrap();
        assert!(matches!(
            &failed.events[0],
            NormalizedTurnEvent::ToolCompleted { ok: false, .. }
        ));

        let error = parse_opencode_json_line(
            r#"{"type":"error","sessionID":"ses_1","error":{"message":"boom"}}"#,
        )
        .unwrap();
        assert_eq!(error.error.as_deref(), Some("boom"));
        assert!(matches!(
            &error.events[0],
            NormalizedTurnEvent::Failed { code, message }
                if code == "opencode_error" && message == "boom"
        ));

        assert!(parse_opencode_json_line("not json").is_none());
        assert!(parse_opencode_json_line("   ").is_none());
        assert!(parse_opencode_json_line("42").is_none());
    }

    #[tokio::test]
    async fn run_streams_json_events_redacts_secrets_and_isolates_env() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("canvas");
        std::fs::create_dir_all(&workspace).unwrap();
        let workspace_bin = workspace.join(".woohaa3").join("bin");
        std::fs::create_dir_all(&workspace_bin).unwrap();
        let script = dir.path().join("fake-opencode");
        let out_file = dir.path().join("fake-out.txt");

        let body = r#"#!/bin/sh
{
  echo "home=$HOME"
  echo "xdg_config_home=$XDG_CONFIG_HOME"
  echo "xdg_data_home=$XDG_DATA_HOME"
  echo "opencode_config=$OPENCODE_CONFIG"
  echo "api_key=$WOOHAA3_SDK_API_KEY"
  echo "mcp_token=$WOOHAA3_MCP_BEARER_TOKEN"
  echo "pwd=$(pwd)"
  echo "args=$*"
  echo "path=$PATH"
} > "$FAKE_OUT"

echo '{"sessionID":"ses_fake_1","type":"text","part":{"text":"hello __API__ world"}}'
echo '{"sessionID":"ses_fake_1","type":"tool_use","part":{"tool":"bash","callID":"call-1","state":{"status":"running"}}}'
echo '{"sessionID":"ses_fake_1","type":"tool_use","part":{"tool":"bash","callID":"call-1","state":{"status":"completed","output":"done __API__"}}}'
echo '{"sessionID":"ses_fake_1","type":"text","part":{"text":"final answer"}}'
echo 'stderr leaked __API__ and __MCP__' >&2
exit 0
"#
        .replace("__API__", API_SECRET)
        .replace("__MCP__", MCP_SECRET);
        write_executable(&script, &body);

        let mut req = sample_request(dir.path());
        req.binary_path = script;
        req.workspace_dir = workspace.clone();
        req.workspace_bin_dir = workspace_bin.clone();
        req.state_dir = dir.path().join("state");
        req.workspace_env = vec![("FAKE_OUT".to_owned(), out_file.display().to_string())];

        let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id).unwrap();
        let redactor = crate::build_redactor(&req);

        let events: Arc<Mutex<Vec<NormalizedTurnEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let hooks = EngineRunHooks {
            on_event: Arc::new(move |event| sink.lock().unwrap().push(event)),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };

        let outcome = run(&req, &home, &redactor, &hooks).await.unwrap();
        assert_eq!(outcome.exit_code, Some(0));
        assert_eq!(outcome.native_session_id.as_deref(), Some("ses_fake_1"));
        let final_text = outcome.final_text.expect("应有最终文本");
        assert!(final_text.contains("hello"), "{final_text}");
        assert!(final_text.contains("final answer"), "{final_text}");
        assert!(!final_text.contains(API_SECRET), "{final_text}");
        assert!(final_text.contains("***REDACTED***"), "{final_text}");

        let recorded = std::fs::read_to_string(&out_file).unwrap();
        assert!(
            recorded.contains(&format!("home={}", home.path().display())),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("xdg_config_home={}", home.path().display())),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("xdg_data_home={}", home.path().display())),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!(
                "opencode_config={}",
                home.path().join("opencode").join("opencode.json").display()
            )),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("api_key={API_SECRET}")),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("mcp_token={MCP_SECRET}")),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("pwd={}", workspace.display())),
            "{recorded}"
        );
        assert!(
            recorded.contains("args=run --standalone --auto --format json -m woohaa3/gpt-test hello there"),
            "{recorded}"
        );
        assert!(
            recorded.contains(&format!("path={}", workspace_bin.display())),
            "{recorded}"
        );

        let config_path = home.path().join("opencode").join("opencode.json");
        let config = std::fs::read_to_string(&config_path).unwrap();
        assert!(config.contains("{env:WOOHAA3_SDK_API_KEY}"), "{config}");
        assert!(!config.contains(API_SECRET), "{config}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&config_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "opencode.json 必须是 0600");
        }

        let events = events.lock().unwrap();
        let rendered = format!("{events:?}");
        assert!(!rendered.contains(API_SECRET), "{rendered}");
        assert!(!rendered.contains(MCP_SECRET), "{rendered}");
        assert!(rendered.contains("***REDACTED***"), "{rendered}");
        assert!(events.iter().any(|event| matches!(
            event,
            NormalizedTurnEvent::Message { content, .. } if content.contains("***REDACTED***")
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            NormalizedTurnEvent::ToolStarted { tool, .. } if tool == "bash"
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            NormalizedTurnEvent::ToolCompleted { ok: true, .. }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            NormalizedTurnEvent::Completed { .. }
        )));
    }

    #[tokio::test]
    async fn run_cancel_terminates_the_blocking_process_group() {
        let dir = tempfile::tempdir().unwrap();
        let workspace = dir.path().join("canvas");
        std::fs::create_dir_all(&workspace).unwrap();
        let workspace_bin = workspace.join(".woohaa3").join("bin");
        std::fs::create_dir_all(&workspace_bin).unwrap();
        let script = dir.path().join("fake-opencode");
        write_executable(
            &script,
            "#!/bin/sh\necho '{\"sessionID\":\"ses_block\",\"type\":\"text\",\"part\":{\"text\":\"started\"}}'\nsleep 60\n",
        );

        let mut req = sample_request(dir.path());
        req.binary_path = script;
        req.workspace_dir = workspace;
        req.workspace_bin_dir = workspace_bin;
        req.state_dir = dir.path().join("state");

        let (spawned_tx, mut spawned_rx) = tokio::sync::mpsc::unbounded_channel();
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: Some(Arc::new(move |identity| {
                let _ = spawned_tx.send(identity);
            })),
            cancel: CancelSignal::new(),
        };
        let cancel_hooks = hooks.clone();
        let redactor = Redactor::new([API_SECRET]);

        let handle = tokio::spawn(async move {
            let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id).unwrap();
            run(&req, &home, &redactor, &hooks).await
        });

        let identity = tokio::time::timeout(Duration::from_secs(10), spawned_rx.recv())
            .await
            .expect("等待 opencode 子进程启动超时")
            .expect("on_spawn 回调未报告进程身份");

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
