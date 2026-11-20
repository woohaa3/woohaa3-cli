//! Codex 引擎：隔离 home、受控 config.toml、独立进程组与 JSONL 投影。
//!
//! 凭据只通过环境变量注入（`OPENAI_API_KEY` / `WOOHAA3_CODEX_MCP_BEARER`），
//! 绝不写入 `config.toml`。

use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use woohaa3_protocol::{NormalizedTurnEvent, WireApi};

use crate::home::IsolatedEngineHome;
use crate::redact::Redactor;
use crate::{
    EngineError, EngineMcpConfig, EngineRunHooks, EngineRunOutcome, EngineRunRequest, prepend_path,
};

const MCP_BEARER_ENV: &str = "WOOHAA3_CODEX_MCP_BEARER";
const PROTECTED_ENV: &[&str] = &[
    "OPENAI_API_KEY",
    "CODEX_HOME",
    "HOME",
    "WOOHAA3_CODEX_MCP_BEARER",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "PATH",
];

/// 运行一次 Codex turn。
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

    let config = render_config_toml(&req.base_url, req.wire_api, req.mcp.as_ref());
    home.write_private_file("config.toml", config.as_bytes())?;

    let mut std_cmd = std::process::Command::new(&req.binary_path);
    woohaa3_proc::configure_isolated_group(&mut std_cmd);
    std_cmd
        .arg("exec")
        .arg("--json")
        .arg("--skip-git-repo-check")
        .arg("--dangerously-bypass-approvals-and-sandbox")
        .arg("-m")
        .arg(&req.model);
    if let Some(effort) = req
        .reasoning_effort
        .as_deref()
        .map(str::trim)
        .filter(|effort| !effort.is_empty())
    {
        std_cmd.arg("-c").arg(format!("model_reasoning_effort={effort}"));
    }
    std_cmd
        .arg("-C")
        .arg(&req.workspace_dir)
        .arg(&req.prompt)
        .current_dir(&req.workspace_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    std_cmd.env_clear();
    std_cmd.env(
        "PATH",
        prepend_path(&req.workspace_bin_dir, None),
    );
    let home_path = home.path();
    std_cmd.env("HOME", home_path);
    std_cmd.env("XDG_CONFIG_HOME", home_path);
    std_cmd.env("XDG_DATA_HOME", home_path);
    std_cmd.env("CODEX_HOME", home_path);
    std_cmd.env("OPENAI_API_KEY", req.api_key.expose());
    if let Some(token) = req.mcp.as_ref().and_then(|mcp| mcp.bearer_token.as_ref()) {
        std_cmd.env(MCP_BEARER_ENV, token.expose());
    }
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

    let stdout_task = tokio::spawn(async move {
        let mut lines = Vec::new();
        if let Some(stdout) = stdout {
            let mut reader = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                lines.push(line);
            }
        }
        lines
    });
    let stderr_task = tokio::spawn(async move {
        let mut tail = String::new();
        if let Some(stderr) = stderr {
            let mut reader = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                if !tail.is_empty() {
                    tail.push('\n');
                }
                tail.push_str(&line);
                const MAX_TAIL: usize = 8 * 1024;
                if tail.len() > MAX_TAIL {
                    let drain = tail.len() - MAX_TAIL;
                    let cut = tail
                        .char_indices()
                        .find(|(idx, _)| *idx >= drain)
                        .map(|(idx, _)| idx)
                        .unwrap_or(tail.len());
                    tail.drain(..cut);
                }
            }
        }
        tail
    });

    let status = tokio::select! {
        biased;
        _ = hooks.cancel.cancelled() => {
            let _ = woohaa3_proc::terminate_process_group(pgid, Duration::from_millis(500));
            let _ = child.kill().await;
            let _ = child.wait().await;
            stdout_task.abort();
            stderr_task.abort();
            return Err(EngineError::Cancelled);
        }
        status = child.wait() => status?,
    };

    let stdout_lines = stdout_task.await.unwrap_or_default();
    let stderr_tail = stderr_task.await.unwrap_or_default();

    let mut native_session_id = None;
    let mut final_text: Option<String> = None;
    let mut turn_failed: Option<String> = None;

    for line in stdout_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_codex_json_line(trimmed) {
            Some(parsed) => {
                if let Some(id) = parsed.native_session_id {
                    native_session_id = Some(id);
                }
                if let Some(text) = parsed.final_text {
                    final_text = Some(text);
                }
                if let Some(message) = parsed.failure {
                    turn_failed = Some(message);
                }
                for event in parsed.events {
                    hooks.emit(redactor.redact_event(event));
                }
            }
            None => {
                let redacted = redactor.redact(trimmed);
                final_text = Some(match final_text {
                    Some(existing) => format!("{existing}\n{redacted}"),
                    None => redacted.clone(),
                });
                hooks.emit(redactor.redact_event(NormalizedTurnEvent::Stage {
                    stage: "stdout".to_owned(),
                    detail: Some(redacted),
                    summary: None,
                }));
            }
        }
    }

    let exit_code = status.code();
    if let Some(message) = turn_failed {
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message: redactor.redact(&message),
        });
    }
    if !status.success() {
        let raw = if stderr_tail.trim().is_empty() {
            format!("codex 退出码 {}", exit_code.unwrap_or(-1))
        } else {
            stderr_tail
        };
        return Err(EngineError::ProcessFailed {
            code: exit_code,
            message: redactor.redact(&raw),
        });
    }

    Ok(EngineRunOutcome {
        final_text: final_text.map(|text| redactor.redact(&text)),
        native_session_id,
        exit_code,
    })
}

/// 渲染 Codex 隔离 `config.toml`。
///
/// 不写入 `api_key` / `bearer_token` 明文；MCP bearer 只声明环境变量名。
pub fn render_config_toml(base_url: &str, wire_api: WireApi, mcp: Option<&EngineMcpConfig>) -> String {
    let mut out = String::new();
    out.push_str("model_provider = \"woohaa3\"\n");
    out.push_str("analytics.enabled = false\n");
    out.push_str("feedback.enabled = false\n");
    out.push('\n');
    out.push_str("[model_providers.woohaa3]\n");
    out.push_str("name = \"Woohaa3 controlled transport\"\n");
    out.push_str("base_url = \"");
    push_toml_basic(&mut out, base_url);
    out.push_str("\"\n");
    out.push_str("wire_api = \"");
    out.push_str(wire_api.as_str());
    out.push_str("\"\n");
    out.push_str("env_key = \"OPENAI_API_KEY\"\n");
    out.push_str("requires_openai_auth = false\n");

    if let Some(mcp) = mcp {
        let name = sanitize_mcp_name(&mcp.name);
        out.push('\n');
        out.push_str("[mcp_servers.");
        out.push_str(&name);
        out.push_str("]\n");
        out.push_str("url = \"");
        push_toml_basic(&mut out, &mcp.url);
        out.push_str("\"\n");
        out.push_str("startup_timeout_sec = 20\n");
        out.push_str("default_tools_approval_mode = \"approve\"\n");
        if mcp.bearer_token.is_some() {
            out.push_str("bearer_token_env_var = \"");
            out.push_str(MCP_BEARER_ENV);
            out.push_str("\"\n");
        }
    }
    out
}

/// 解析一行 Codex `exec --json` JSONL。非 JSON 返回 `None`，由调用方兜底。
pub fn parse_codex_json_line(line: &str) -> Option<ParsedCodexLine> {
    let value: Value = serde_json::from_str(line).ok()?;
    let kind = value.get("type").and_then(Value::as_str)?;
    let mut parsed = ParsedCodexLine::default();

    match kind {
        "thread.started" => {
            let thread_id = value
                .get("thread_id")
                .and_then(Value::as_str)
                .map(str::to_owned);
            parsed.native_session_id = thread_id.clone();
            parsed.events.push(NormalizedTurnEvent::Stage {
                stage: "started".to_owned(),
                detail: thread_id,
                summary: None,
            });
        }
        "item.started" => {
            if let Some(event) = tool_event(&value, false) {
                parsed.events.push(event);
            }
        }
        "item.completed" => {
            let item = value.get("item").unwrap_or(&value);
            let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
            if item_type == "agent_message" {
                let content = text_field(item, &["text", "content", "message"]).unwrap_or_default();
                let stream_id = item
                    .get("id")
                    .or_else(|| value.get("item_id"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                parsed.final_text = Some(content.clone());
                parsed.events.push(NormalizedTurnEvent::Message {
                    role: "assistant".to_owned(),
                    content,
                    delivery: Some("replace".to_owned()),
                    stream_id,
                });
            } else if let Some(event) = tool_event(&value, true) {
                parsed.events.push(event);
            }
        }
        "turn.failed" | "error" => {
            let message = text_field(&value, &["message", "error", "detail"])
                .or_else(|| {
                    value
                        .get("error")
                        .and_then(|err| text_field(err, &["message", "detail"]))
                })
                .unwrap_or_else(|| format!("codex {kind}"));
            parsed.failure = Some(message);
        }
        _ => {}
    }
    Some(parsed)
}

/// 一行 JSONL 投影出的事件与会话状态。
#[derive(Debug, Default, Clone)]
pub struct ParsedCodexLine {
    /// 需要推送给上层的事件（尚未脱敏）。
    pub events: Vec<NormalizedTurnEvent>,
    /// `thread.started` 里的 `thread_id`。
    pub native_session_id: Option<String>,
    /// `agent_message` 的完整文本，覆盖式更新最终回答。
    pub final_text: Option<String>,
    /// `turn.failed` / `error` 的失败说明。
    pub failure: Option<String>,
}

fn tool_event(value: &Value, completed: bool) -> Option<NormalizedTurnEvent> {
    let item = value.get("item").unwrap_or(value);
    let item_type = item.get("type").and_then(Value::as_str)?;
    if !matches!(item_type, "command_execution" | "mcp_tool_call" | "file_change") {
        return None;
    }
    let tool = item
        .get("command")
        .or_else(|| item.get("tool"))
        .or_else(|| item.get("name"))
        .and_then(Value::as_str)
        .unwrap_or(item_type)
        .to_owned();
    let call_id = item
        .get("id")
        .or_else(|| item.get("call_id"))
        .or_else(|| value.get("item_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let summary = text_field(item, &["aggregated_output", "output", "summary", "command"]);
    if completed {
        let ok = item
            .get("status")
            .and_then(Value::as_str)
            .map(|status| !matches!(status, "failed" | "error"))
            .or_else(|| item.get("ok").and_then(Value::as_bool))
            .unwrap_or(true);
        Some(NormalizedTurnEvent::ToolCompleted {
            tool,
            call_id,
            ok,
            summary,
        })
    } else {
        Some(NormalizedTurnEvent::ToolStarted {
            tool,
            call_id,
            summary,
        })
    }
}

fn text_field(value: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(text) = value.get(*key).and_then(Value::as_str) {
            return Some(text.to_owned());
        }
    }
    None
}

fn sanitize_mcp_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.starts_with(|ch: char| ch.is_ascii_digit()) {
        out.insert(0, 'm');
    }
    out
}

fn push_toml_basic(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use super::*;
    use crate::redact::SecretString;
    use crate::{CancelSignal, EngineRunHooks};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};
    use woohaa3_protocol::EngineKind;

    fn sample_request(dir: &Path, binary: &Path) -> EngineRunRequest {
        EngineRunRequest {
            turn_id: "turn-codex".to_owned(),
            session_id: "session-1".to_owned(),
            engine: EngineKind::Codex,
            base_url: "https://example.test/v1".to_owned(),
            api_key: SecretString::new("sk-test-secret-do-not-leak"),
            model: "gpt-test".to_owned(),
            wire_api: WireApi::Responses,
            reasoning_effort: Some("high".to_owned()),
            mcp: Some(EngineMcpConfig {
                name: "canvas tools".to_owned(),
                url: "https://mcp.example.test/rpc".to_owned(),
                bearer_token: Some(SecretString::new("bearer-test-secret-do-not-leak")),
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
                ("OPENAI_API_KEY".to_owned(), "should-not-override".to_owned()),
                ("CODEX_HOME".to_owned(), "/tmp/should-not-override".to_owned()),
                ("HOME".to_owned(), "/tmp/should-not-override".to_owned()),
                (
                    "WOOHAA3_CODEX_MCP_BEARER".to_owned(),
                    "should-not-override".to_owned(),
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

    #[test]
    fn render_config_toml_supports_both_wire_apis_and_never_embeds_secrets() {
        let api_key = "sk-test-secret-do-not-leak";
        let bearer = "bearer-test-secret-do-not-leak";
        let mcp = EngineMcpConfig {
            name: "canvas tools".to_owned(),
            url: "https://mcp.example.test/rpc?q=\"quoted\"".to_owned(),
            bearer_token: Some(SecretString::new(bearer)),
        };

        for wire in [WireApi::Responses, WireApi::Chat] {
            let rendered = render_config_toml("https://example.test/v1", wire, Some(&mcp));
            assert!(rendered.contains("model_provider = \"woohaa3\""));
            assert!(rendered.contains("analytics.enabled = false"));
            assert!(rendered.contains("feedback.enabled = false"));
            assert!(rendered.contains("[model_providers.woohaa3]"));
            assert!(rendered.contains("name = \"Woohaa3 controlled transport\""));
            assert!(rendered.contains("base_url = \"https://example.test/v1\""));
            assert!(rendered.contains(&format!("wire_api = \"{}\"", wire.as_str())));
            assert!(rendered.contains("env_key = \"OPENAI_API_KEY\""));
            assert!(rendered.contains("requires_openai_auth = false"));
            assert!(rendered.contains("[mcp_servers.canvas_tools]"));
            assert!(rendered.contains("startup_timeout_sec = 20"));
            assert!(rendered.contains("default_tools_approval_mode = \"approve\""));
            assert!(rendered.contains(&format!("bearer_token_env_var = \"{MCP_BEARER_ENV}\"")));
            assert!(rendered.contains("\\\"quoted\\\""));
            assert!(!rendered.contains("api_key"));
            assert!(!rendered.contains("bearer_token ="));
            assert!(!rendered.contains(api_key));
            assert!(!rendered.contains(bearer));
        }

        let without_bearer = render_config_toml(
            "https://example.test/v1",
            WireApi::Responses,
            Some(&EngineMcpConfig {
                name: "plain".to_owned(),
                url: "https://mcp.example.test".to_owned(),
                bearer_token: None,
            }),
        );
        assert!(without_bearer.contains("[mcp_servers.plain]"));
        assert!(!without_bearer.contains("bearer_token"));
        assert!(!without_bearer.contains(MCP_BEARER_ENV));
    }

    #[test]
    fn parse_codex_json_line_projects_known_events_and_rejects_plain_text() {
        let started = parse_codex_json_line(r#"{"type":"thread.started","thread_id":"thr_1"}"#)
            .unwrap();
        assert_eq!(started.native_session_id.as_deref(), Some("thr_1"));
        assert!(matches!(
            &started.events[0],
            NormalizedTurnEvent::Stage { stage, .. } if stage == "started"
        ));

        let tool = parse_codex_json_line(
            r#"{"type":"item.started","item":{"type":"command_execution","id":"c1","command":"ls"}}"#,
        )
        .unwrap();
        assert!(matches!(
            &tool.events[0],
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "ls" && call_id.as_deref() == Some("c1")
        ));

        let message = parse_codex_json_line(
            r#"{"type":"item.completed","item":{"type":"agent_message","id":"m1","text":"hello"}}"#,
        )
        .unwrap();
        assert_eq!(message.final_text.as_deref(), Some("hello"));
        assert!(matches!(
            &message.events[0],
            NormalizedTurnEvent::Message { role, delivery, stream_id, .. }
                if role == "assistant"
                    && delivery.as_deref() == Some("replace")
                    && stream_id.as_deref() == Some("m1")
        ));

        let done = parse_codex_json_line(
            r#"{"type":"item.completed","item":{"type":"mcp_tool_call","id":"m2","tool":"canvas","status":"failed"}}"#,
        )
        .unwrap();
        assert!(matches!(
            &done.events[0],
            NormalizedTurnEvent::ToolCompleted { ok: false, .. }
        ));

        let failed = parse_codex_json_line(r#"{"type":"turn.failed","message":"boom"}"#).unwrap();
        assert_eq!(failed.failure.as_deref(), Some("boom"));
        assert!(parse_codex_json_line("not json").is_none());
    }

    #[tokio::test]
    async fn run_isolates_home_parses_jsonl_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let canvas = dir.path().join("canvas");
        let bin = canvas.join(".woohaa3").join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let script = dir.path().join("fake-codex");
        write_script(
            &script,
            r#"#!/bin/sh
set -eu
printf '%s\n' "$HOME" > "$WOOHAA3_PROBE_DIR/home"
printf '%s\n' "$CODEX_HOME" > "$WOOHAA3_PROBE_DIR/codex_home"
printf '%s\n' "$OPENAI_API_KEY" > "$WOOHAA3_PROBE_DIR/api_key"
printf '%s\n' "$WOOHAA3_CODEX_MCP_BEARER" > "$WOOHAA3_PROBE_DIR/bearer"
printf '%s\n' "$PATH" > "$WOOHAA3_PROBE_DIR/path"
printf '%s\n' "$PWD" > "$WOOHAA3_PROBE_DIR/cwd"
printf '%s\n' "$WOOHAA3_WORKSPACE_ROOT" > "$WOOHAA3_PROBE_DIR/workspace_env"
printf '%s\n' "$*" > "$WOOHAA3_PROBE_DIR/args"
if [ -f "$CODEX_HOME/config.toml" ]; then
  cp "$CODEX_HOME/config.toml" "$WOOHAA3_PROBE_DIR/config.toml"
fi
cat <<'EOF'
{"type":"thread.started","thread_id":"thr_probe"}
{"type":"item.started","item":{"type":"command_execution","id":"c1","command":"echo sk-test-secret-do-not-leak"}}
{"type":"item.completed","item":{"type":"command_execution","id":"c1","command":"echo","status":"completed","aggregated_output":"ok"}}
{"type":"item.completed","item":{"type":"agent_message","id":"m1","text":"answer sk-test-secret-do-not-leak"}}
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
        assert_eq!(
            std::fs::read_to_string(probe.join("home")).unwrap().trim(),
            home.path().to_string_lossy()
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("codex_home"))
                .unwrap()
                .trim(),
            home.path().to_string_lossy()
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("api_key")).unwrap().trim(),
            "sk-test-secret-do-not-leak"
        );
        assert_eq!(
            std::fs::read_to_string(probe.join("bearer")).unwrap().trim(),
            "bearer-test-secret-do-not-leak"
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
        assert!(args.contains("exec"));
        assert!(args.contains("--json"));
        assert!(args.contains("--skip-git-repo-check"));
        assert!(args.contains("--dangerously-bypass-approvals-and-sandbox"));
        assert!(args.contains("model_reasoning_effort=high"));
        assert!(args.contains(&canvas.display().to_string()));
        assert!(args.contains("say hello"));

        let config = std::fs::read_to_string(probe.join("config.toml")).unwrap();
        assert!(config.contains("wire_api = \"responses\""));
        assert!(!config.contains("sk-test-secret-do-not-leak"));
        assert!(!config.contains("bearer-test-secret-do-not-leak"));
        assert!(home.path().join("config.toml").is_file());

        assert_eq!(outcome.native_session_id.as_deref(), Some("thr_probe"));
        assert_eq!(outcome.exit_code, Some(0));
        let final_text = outcome.final_text.unwrap();
        assert!(final_text.contains("***REDACTED***"));
        assert!(!final_text.contains("sk-test-secret-do-not-leak"));
        assert!(!final_text.contains("bearer-test-secret-do-not-leak"));
        assert!(spawned.lock().unwrap().is_some());

        let rendered = format!("{:?}", events.lock().unwrap());
        assert!(rendered.contains("started"));
        assert!(rendered.contains("tool-started") || rendered.contains("ToolStarted"));
        assert!(!rendered.contains("sk-test-secret-do-not-leak"));
        assert!(!rendered.contains("bearer-test-secret-do-not-leak"));
    }

    #[tokio::test]
    async fn run_returns_binary_not_found_and_process_failed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("canvas")).unwrap();
        let missing = sample_request(dir.path(), &dir.path().join("missing-codex"));
        let home = IsolatedEngineHome::create(dir.path(), "turn-missing").unwrap();
        let redactor = Redactor::new(Vec::<String>::new());
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };
        let err = run(&missing, &home, &redactor, &hooks).await.unwrap_err();
        assert!(matches!(err, EngineError::BinaryNotFound(_)));

        let script = dir.path().join("failing-codex");
        write_script(
            &script,
            r#"#!/bin/sh
echo '{"type":"turn.failed","message":"boom sk-test-secret-do-not-leak"}'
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
                assert!(!message.contains("sk-test-secret-do-not-leak"));
                assert!(message.contains("***REDACTED***"));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn run_cancel_kills_blocked_process() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("canvas")).unwrap();
        let script = dir.path().join("blocked-codex");
        write_script(
            &script,
            r#"#!/bin/sh
echo "$$" > "$WOOHAA3_PROBE_DIR/pid"
sleep 30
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
                    if dir.path().join("pid").is_file() || started.elapsed() > Duration::from_secs(2) {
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
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !woohaa3_proc::process_alive(pid),
            "取消后阻塞进程应已被杀掉"
        );
    }
}
