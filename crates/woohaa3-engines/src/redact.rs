//! 凭据包装、文本脱敏与 base URL 校验。
//!
//! [`SecretString`] 故意不实现 [`serde::Serialize`]，避免 API key / bearer token
//! 被调试日志或配置落盘意外带出。需要明文时只能显式调用 [`SecretString::expose`]。

use std::fmt;

use woohaa3_protocol::NormalizedTurnEvent;

use crate::EngineError;

const REDACTED: &str = "[REDACTED]";
const REDACTED_SPAN: &str = "***REDACTED***";

/// 只存在于内存中的敏感字符串。
///
/// [`Debug`] 与 [`Display`] 永远输出 `[REDACTED]`。没有 `Serialize` 实现。
#[derive(Clone)]
pub struct SecretString {
    value: String,
}

impl SecretString {
    /// 包装一段敏感文本。
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }

    /// 显式取出明文。调用方负责不要把它写入日志、事件或配置文件。
    pub fn expose(&self) -> &str {
        &self.value
    }

    /// 明文是否为空。
    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// 把一组敏感串从引擎输出里替换掉。
///
/// 空串与长度小于 4 的片段会被丢弃：它们太容易误伤普通文本，也没有作为凭据的意义。
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    /// 按长度降序排列，先遮盖更长的凭据，避免短串先替换后把长串拆碎。
    secrets: Vec<String>,
}

impl Redactor {
    /// 从候选敏感串构造。重复项只保留一份。
    pub fn new(candidates: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let mut secrets: Vec<String> = candidates
            .into_iter()
            .map(Into::into)
            .filter(|secret| secret.chars().count() >= 4)
            .collect();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();
        Self { secrets }
    }

    /// 将所有敏感串替换为 `***REDACTED***`。
    ///
    /// 匹配发生在原文上，替换标记本身不会再次被扫描，因此凭据即使是标记的子串也不会残留。
    pub fn redact(&self, text: &str) -> String {
        if self.secrets.is_empty() || text.is_empty() {
            return text.to_owned();
        }

        let mut ranges = Vec::new();
        for secret in &self.secrets {
            let mut start = 0;
            while let Some(pos) = text[start..].find(secret.as_str()) {
                let abs = start + pos;
                ranges.push((abs, abs + secret.len()));
                start = abs + secret.len();
                if start >= text.len() {
                    break;
                }
            }
        }
        if ranges.is_empty() {
            return text.to_owned();
        }

        ranges.sort_by_key(|range| (range.0, std::cmp::Reverse(range.1)));
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in ranges {
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                last.1 = last.1.max(end);
                continue;
            }
            merged.push((start, end));
        }

        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end) in merged {
            out.push_str(&text[cursor..start]);
            out.push_str(REDACTED_SPAN);
            cursor = end;
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// 脱敏事件里的全部文本、摘要与错误信息。
    pub fn redact_event(&self, event: NormalizedTurnEvent) -> NormalizedTurnEvent {
        match event {
            NormalizedTurnEvent::Message {
                role,
                content,
                delivery,
                stream_id,
            } => NormalizedTurnEvent::Message {
                role: self.redact(&role),
                content: self.redact(&content),
                delivery: self.redact_opt(delivery),
                stream_id: self.redact_opt(stream_id),
            },
            NormalizedTurnEvent::Stage {
                stage,
                detail,
                summary,
            } => NormalizedTurnEvent::Stage {
                stage: self.redact(&stage),
                detail: self.redact_opt(detail),
                summary: self.redact_opt(summary),
            },
            NormalizedTurnEvent::ToolStarted {
                tool,
                call_id,
                summary,
            } => NormalizedTurnEvent::ToolStarted {
                tool: self.redact(&tool),
                call_id: self.redact_opt(call_id),
                summary: self.redact_opt(summary),
            },
            NormalizedTurnEvent::ToolCompleted {
                tool,
                call_id,
                ok,
                summary,
            } => NormalizedTurnEvent::ToolCompleted {
                tool: self.redact(&tool),
                call_id: self.redact_opt(call_id),
                ok,
                summary: self.redact_opt(summary),
            },
            NormalizedTurnEvent::Completed {
                final_text,
                native_session_id,
                exit_code,
            } => NormalizedTurnEvent::Completed {
                final_text: self.redact_opt(final_text),
                native_session_id: self.redact_opt(native_session_id),
                exit_code,
            },
            NormalizedTurnEvent::Failed { code, message } => NormalizedTurnEvent::Failed {
                code: self.redact(&code),
                message: self.redact(&message),
            },
            NormalizedTurnEvent::Cancelled { reason } => NormalizedTurnEvent::Cancelled {
                reason: self.redact_opt(reason),
            },
        }
    }

    fn redact_opt(&self, value: Option<String>) -> Option<String> {
        value.map(|text| self.redact(&text))
    }
}

/// 校验引擎上游 base URL。
///
/// 允许 `https`，以及 host 为 `127.0.0.1` / `localhost` / `[::1]` / `::1` 的 loopback `http`。
/// 拒绝空串、内嵌用户名或密码、以及其他 scheme（包括非 loopback 的 `http`）。
///
/// 成功时返回解析后的 URL（不含 userinfo）。错误文本只描述原因，不回显原始输入，
/// 以免被拒绝的 URL 把凭据带进日志。
pub fn validate_base_url(raw: &str) -> Result<String, EngineError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(EngineError::InvalidBaseUrl("base URL 不能为空".to_owned()));
    }

    let url = reqwest::Url::parse(raw)
        .map_err(|err| EngineError::InvalidBaseUrl(format!("base URL 无法解析: {err}")))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(EngineError::InvalidBaseUrl(
            "base URL 禁止内嵌用户名或密码".to_owned(),
        ));
    }

    match url.scheme() {
        "https" => {}
        "http" if is_loopback_host(url.host_str()) => {}
        "http" => {
            return Err(EngineError::InvalidBaseUrl(
                "http base URL 只允许 loopback（127.0.0.1、localhost、[::1]、::1）".to_owned(),
            ));
        }
        other => {
            return Err(EngineError::InvalidBaseUrl(format!(
                "不允许的 base URL scheme `{other}`"
            )));
        }
    }

    Ok(url.as_str().to_owned())
}

fn is_loopback_host(host: Option<&str>) -> bool {
    matches!(
        host,
        Some("127.0.0.1") | Some("localhost") | Some("[::1]") | Some("::1")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const API_KEY: &str = "sk-test-secret-do-not-leak";
    const BEARER: &str = "bearer-test-secret-do-not-leak";

    #[test]
    fn secret_string_debug_and_display_are_always_redacted() {
        let secret = SecretString::new(API_KEY);
        assert_eq!(secret.expose(), API_KEY);
        assert!(!secret.is_empty());
        assert!(SecretString::new("").is_empty());

        let debug = format!("{secret:?}");
        let pretty = format!("{secret:#?}");
        let displayed = secret.to_string();
        for rendered in [&debug, &pretty, &displayed] {
            assert_eq!(rendered, "[REDACTED]");
            assert!(!rendered.contains(API_KEY));
            assert!(!rendered.contains("sk-test"));
        }
    }

    #[test]
    fn redactor_drops_empty_and_short_secrets_and_masks_the_rest() {
        let redactor = Redactor::new(["", "ab", "xyz", API_KEY, BEARER, API_KEY]);
        assert_eq!(redactor.secrets.len(), 2);

        let text = format!("key={API_KEY} token={BEARER} short=ab xyz stays");
        let masked = redactor.redact(&text);
        assert!(!masked.contains(API_KEY));
        assert!(!masked.contains(BEARER));
        assert!(masked.contains("***REDACTED***"));
        assert!(masked.contains("short=ab"));
        assert!(masked.contains("xyz stays"));
        assert_eq!(redactor.redact("nothing-to-hide"), "nothing-to-hide");
    }

    #[test]
    fn redactor_masks_overlapping_secrets_without_leaving_fragments() {
        let redactor = Redactor::new(["secret-value", "secret"]);
        let masked = redactor.redact("prefix secret-value suffix");
        assert_eq!(masked, "prefix ***REDACTED*** suffix");
        assert!(!masked.contains("secret"));
    }

    #[test]
    fn redact_event_masks_text_summaries_and_errors() {
        let redactor = Redactor::new([API_KEY]);
        let events = [
            NormalizedTurnEvent::Message {
                role: "assistant".to_owned(),
                content: format!("see {API_KEY}"),
                delivery: Some(format!("final-{API_KEY}")),
                stream_id: Some("stream-1".to_owned()),
            },
            NormalizedTurnEvent::Stage {
                stage: "prepare".to_owned(),
                detail: Some(format!("detail {API_KEY}")),
                summary: Some(format!("summary {API_KEY}")),
            },
            NormalizedTurnEvent::ToolStarted {
                tool: "bash".to_owned(),
                call_id: Some("c1".to_owned()),
                summary: Some(format!("start {API_KEY}")),
            },
            NormalizedTurnEvent::ToolCompleted {
                tool: "bash".to_owned(),
                call_id: Some(format!("call-{API_KEY}")),
                ok: false,
                summary: Some(format!("done {API_KEY}")),
            },
            NormalizedTurnEvent::Completed {
                final_text: Some(format!("answer {API_KEY}")),
                native_session_id: Some("native-1".to_owned()),
                exit_code: Some(0),
            },
            NormalizedTurnEvent::Failed {
                code: "engine_failed".to_owned(),
                message: format!("boom {API_KEY}"),
            },
            NormalizedTurnEvent::Cancelled {
                reason: Some(format!("stop {API_KEY}")),
            },
        ];

        for event in events {
            let rendered = format!("{:?}", redactor.redact_event(event));
            assert!(!rendered.contains(API_KEY), "{rendered}");
            assert!(rendered.contains("***REDACTED***"), "{rendered}");
        }
    }

    #[test]
    fn validate_base_url_allows_https_and_loopback_http() {
        for raw in [
            "https://example.test/v1",
            "https://api.example.test",
            "http://127.0.0.1:8080",
            "http://localhost/v1",
            "http://[::1]:9/v1",
            "https://[::1]/v1",
        ] {
            let parsed = validate_base_url(raw).unwrap_or_else(|err| panic!("{raw}: {err}"));
            assert!(parsed.starts_with("https://") || parsed.starts_with("http://"));
            assert!(!parsed.contains('@'), "{parsed}");
        }
    }

    #[test]
    fn validate_base_url_rejects_empty_userinfo_and_non_loopback() {
        let rejected = [
            "",
            "   ",
            "not a url",
            "file:///tmp/secret",
            "ftp://example.test/model",
            "http://example.test/v1",
            "http://127.0.0.2/v1",
            "https://user:secret-pass@example.test/v1",
            "https://user@example.test/v1",
            "http://localhost:secret-pass@127.0.0.1/v1",
        ];
        for raw in rejected {
            let err = validate_base_url(raw).expect_err(raw);
            let rendered = err.to_string();
            assert!(
                matches!(err, EngineError::InvalidBaseUrl(_)),
                "{raw} -> {rendered}"
            );
            assert!(!rendered.contains("secret-pass"), "{rendered}");
            if raw.contains("secret-pass") {
                assert!(!rendered.contains(raw), "{rendered}");
            }
        }
    }
}
