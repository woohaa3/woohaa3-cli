//! 内置轻量 Rust `remote-http` 引擎。
//!
//! 直接在进程内通过 `reqwest` 驱动三类纯 HTTP 流式协议，替代原 JS `gemini` ADK 与
//! 纯 HTTP OpenAI-compatible 执行器：
//! - [`RemoteHttpProtocol::OpenAiChat`]：`POST {base_url}/chat/completions`（SSE）
//! - [`RemoteHttpProtocol::OpenAiResponses`]：`POST {base_url}/responses`（SSE）
//! - [`RemoteHttpProtocol::GeminiGenerateContent`]：`POST {base_url}/models/{model}:streamGenerateContent?alt=sse`（SSE）
//!
//! 关键约束：
//! - `deadline_ms == 0` 表示不设置整体请求超时，以支持长推理（仅响应 [`CancelSignal`] 与底层 socket 读取）；
//! - 支持 Streamable HTTP MCP（首轮 `initialize` + `tools/list`，工具调用循环执行 `tools/call` 并回填消息历史）；
//! - 全部异步网络与流读取均用 `tokio::select!` 监听 [`CancelSignal`]，取消即刻中断；
//! - 全部事件、返回文本与错误均经过 [`Redactor`] 脱敏，凭据永不落盘，且 API Key 与 MCP Bearer 严格隔离。

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::time::Instant;
use woohaa3_protocol::NormalizedTurnEvent;

use crate::redact::{Redactor, SecretString, validate_base_url};
use crate::{CancelSignal, EngineError, EngineMcpConfig, EngineRunHooks, EngineRunOutcome};

/// 默认最大工具调用轮次。
pub const DEFAULT_MAX_TOOL_ROUNDS: usize = 16;

const REDACTED: &str = "[REDACTED]";
const CONNECT_TIMEOUT_SECS: u64 = 30;
const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_SUMMARY_CHARS: usize = 240;

/// 支持的远程 HTTP 流式推理协议。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteHttpProtocol {
    /// OpenAI Chat Completions API（`POST {base_url}/chat/completions`, `stream: true`）。
    OpenAiChat,
    /// OpenAI Responses API（`POST {base_url}/responses`, `stream: true`）。
    OpenAiResponses,
    /// Google Gemini GenerateContent SSE API（`POST {base_url}/models/{model}:streamGenerateContent?alt=sse`）。
    GeminiGenerateContent,
}

impl RemoteHttpProtocol {
    /// wire 字符串表示。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChat => "openai_chat",
            Self::OpenAiResponses => "openai_responses",
            Self::GeminiGenerateContent => "gemini_generate_content",
        }
    }

    /// 兼容常见协议别名解析。
    pub fn from_wire(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "openai_chat" | "openai-chat" | "chat" | "chat-completions" | "chat_completions" => {
                Some(Self::OpenAiChat)
            }
            "openai_responses" | "openai-responses" | "responses" => Some(Self::OpenAiResponses),
            "gemini" | "gemini_generate_content" | "gemini-generate-content" => {
                Some(Self::GeminiGenerateContent)
            }
            _ => None,
        }
    }
}

impl fmt::Display for RemoteHttpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RemoteHttpProtocol {
    type Err = EngineError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_wire(s).ok_or_else(|| {
            EngineError::InvalidConfig(format!(
                "不支持的 remote-http 协议 `{s}`，期望 openai_chat / openai_responses / gemini_generate_content"
            ))
        })
    }
}

/// Streamable HTTP MCP 服务端规格。
///
/// 不实现 [`Serialize`]，[`fmt::Debug`] 对 `bearer_token` 与 `extra_headers` 的值严格脱敏。
#[derive(Clone)]
pub struct McpServerSpec {
    /// MCP server 逻辑名。
    pub name: String,
    /// Streamable HTTP MCP URL（会经 [`validate_base_url`] 校验）。
    pub url: String,
    /// 可选 Bearer token（仅发送给 MCP 端点，绝不发给模型端点）。
    pub bearer_token: Option<SecretString>,
    /// 允许暴露和调用的工具白名单；为空表示允许 `tools/list` 返回的全部工具。
    pub allowed_tools: Vec<String>,
    /// 发往 MCP 端点的可选附加请求头。
    pub extra_headers: BTreeMap<String, String>,
}

impl McpServerSpec {
    /// 构造基础 MCP server 规格。
    pub fn new(url: impl Into<String>, bearer_token: Option<SecretString>) -> Self {
        Self {
            name: "woohaa".to_owned(),
            url: url.into(),
            bearer_token,
            allowed_tools: Vec::new(),
            extra_headers: BTreeMap::new(),
        }
    }

    /// 从通用 [`EngineMcpConfig`] 构造。
    pub fn from_engine_mcp(cfg: &EngineMcpConfig) -> Self {
        Self {
            name: cfg.name.clone(),
            url: cfg.url.clone(),
            bearer_token: cfg.bearer_token.clone(),
            allowed_tools: Vec::new(),
            extra_headers: BTreeMap::new(),
        }
    }
}

impl fmt::Debug for McpServerSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .extra_headers
            .keys()
            .map(|k| (k.as_str(), REDACTED))
            .collect();
        f.debug_struct("McpServerSpec")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("bearer_token", &self.bearer_token)
            .field("allowed_tools", &self.allowed_tools)
            .field("extra_headers", &redacted_headers)
            .finish()
    }
}

/// 一次 `remote-http` 推理请求。
///
/// 不实现 [`Serialize`]，[`fmt::Debug`] 对 `api_key` 与 `extra_headers` 值严格脱敏。
#[derive(Clone)]
pub struct RemoteHttpRequest {
    /// 目标协议。
    pub protocol: RemoteHttpProtocol,
    /// 模型上游 base URL（经 [`validate_base_url`] 校验）。
    pub base_url: String,
    /// 模型上游 API Key。
    pub api_key: SecretString,
    /// 模型名。
    pub model: String,
    /// 可选系统提示词。
    pub system_prompt: Option<String>,
    /// 本轮用户提示词（可与 `messages` 组合使用）。
    pub prompt: String,
    /// 可选历史消息列表（支持标准 `{ role, content }` 或协议原生消息项）。
    pub messages: Vec<Value>,
    /// 可选 Streamable HTTP MCP server。
    pub mcp: Option<McpServerSpec>,
    /// 整体截止时间（毫秒）。`0` 表示无整体超时限制，以支持长推理。
    pub deadline_ms: u64,
    /// 最大工具调用轮次，默认 [`DEFAULT_MAX_TOOL_ROUNDS`]（`16`）。
    pub max_tool_rounds: usize,
    /// 额外请求头。
    pub extra_headers: BTreeMap<String, String>,
    /// 可选推理强度（如 `"low"` / `"medium"` / `"high"`）。
    pub reasoning_effort: Option<String>,
}

impl RemoteHttpRequest {
    /// 使用推荐默认值构造请求（`deadline_ms = 0`，`max_tool_rounds = 16`）。
    pub fn new(
        protocol: RemoteHttpProtocol,
        base_url: impl Into<String>,
        api_key: SecretString,
        model: impl Into<String>,
        prompt: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            base_url: base_url.into(),
            api_key,
            model: model.into(),
            system_prompt: None,
            prompt: prompt.into(),
            messages: Vec::new(),
            mcp: None,
            deadline_ms: 0,
            max_tool_rounds: DEFAULT_MAX_TOOL_ROUNDS,
            extra_headers: BTreeMap::new(),
            reasoning_effort: None,
        }
    }
}

impl fmt::Debug for RemoteHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .extra_headers
            .keys()
            .map(|k| (k.as_str(), REDACTED))
            .collect();
        f.debug_struct("RemoteHttpRequest")
            .field("protocol", &self.protocol)
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .field("model", &self.model)
            .field("system_prompt_len", &self.system_prompt.as_ref().map(String::len))
            .field("prompt_len", &self.prompt.len())
            .field("messages_count", &self.messages.len())
            .field("mcp", &self.mcp)
            .field("deadline_ms", &self.deadline_ms)
            .field("max_tool_rounds", &self.max_tool_rounds)
            .field("extra_headers", &redacted_headers)
            .field("reasoning_effort", &self.reasoning_effort)
            .finish()
    }
}

/// 令牌用量统计（按轮次累加）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenUsage {
    /// 输入 token 数。
    pub input_tokens: Option<u64>,
    /// 输出 token 数。
    pub output_tokens: Option<u64>,
    /// 总 token 数。
    pub total_tokens: Option<u64>,
    /// 推理（thinking / reasoning）token 数。
    pub reasoning_tokens: Option<u64>,
}

impl TokenUsage {
    fn merge_round(&mut self, other: &TokenUsage) {
        add_opt(&mut self.input_tokens, other.input_tokens);
        add_opt(&mut self.output_tokens, other.output_tokens);
        add_opt(&mut self.total_tokens, other.total_tokens);
        add_opt(&mut self.reasoning_tokens, other.reasoning_tokens);
    }
}

fn add_opt(dst: &mut Option<u64>, src: Option<u64>) {
    if let Some(v) = src {
        *dst = Some(dst.unwrap_or(0).saturating_add(v));
    }
}

/// `remote-http` 执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteHttpOutcome {
    /// 已脱敏的最终助手文本。
    pub final_text: String,
    /// 可选已脱敏推理文本。
    pub reasoning_text: Option<String>,
    /// 最后一轮模型结束原因。
    pub finish_reason: Option<String>,
    /// 可选上游响应 id。
    pub response_id: Option<String>,
    /// 跨轮次累计用量。
    pub usage: TokenUsage,
    /// 实际执行过的工具调用轮次数。
    pub tool_rounds: usize,
    /// 实际执行过的工具调用总次数。
    pub tool_calls_executed: usize,
}

impl RemoteHttpOutcome {
    /// 转换为引擎统一结果 [`EngineRunOutcome`]。
    pub fn into_engine_outcome(self) -> EngineRunOutcome {
        EngineRunOutcome {
            final_text: if self.final_text.is_empty() {
                None
            } else {
                Some(self.final_text)
            },
            native_session_id: self.response_id,
            exit_code: Some(0),
        }
    }
}

/// 构造包含 API key、MCP bearer token 与敏感自定义头值的脱敏器。
pub fn build_redactor(req: &RemoteHttpRequest) -> Redactor {
    let mut secrets = vec![req.api_key.expose().to_owned()];
    if let Some(token) = req.mcp.as_ref().and_then(|mcp| mcp.bearer_token.as_ref()) {
        secrets.push(token.expose().to_owned());
    }
    for (k, v) in &req.extra_headers {
        if is_sensitive_header_name(k) {
            secrets.push(v.clone());
        }
    }
    if let Some(mcp) = &req.mcp {
        for (k, v) in &mcp.extra_headers {
            if is_sensitive_header_name(k) {
                secrets.push(v.clone());
            }
        }
    }
    Redactor::new(secrets)
}

fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("auth")
        || lower.contains("key")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("cookie")
}

/// 将 `deadline_ms` 转换为绝对截止时间点；`0` 返回 `None`（无整体超时限制）。
pub fn effective_deadline(deadline_ms: u64) -> Option<Instant> {
    if deadline_ms == 0 {
        None
    } else {
        Some(Instant::now() + Duration::from_millis(deadline_ms))
    }
}

/// 构造 `reqwest::Client`。
///
/// 当 `deadline_ms == 0` 时**绝不**设置总请求超时，仅保留连接超时，
/// 以支持长时间推理与慢速 SSE 流式输出；取消与截止时间由 [`CancelSignal`] 与 `tokio::select!` 精确控制。
pub fn build_http_client(deadline_ms: u64) -> Result<reqwest::Client, EngineError> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS));
    if deadline_ms > 0 {
        builder = builder.timeout(Duration::from_millis(deadline_ms));
    }
    builder
        .build()
        .map_err(|err| EngineError::Protocol(format!("构造 HTTP 客户端失败: {err}")))
}

/// 执行一次完整的 `remote-http` 流式推理（含可选 MCP 工具循环与取消支持）。
pub async fn run(
    req: &RemoteHttpRequest,
    hooks: &EngineRunHooks,
) -> Result<RemoteHttpOutcome, EngineError> {
    let validated_base = validate_base_url(&req.base_url)?;
    if req.model.trim().is_empty() {
        return Err(EngineError::InvalidConfig("model 不能为空".to_owned()));
    }
    if req.prompt.trim().is_empty() && req.messages.is_empty() {
        return Err(EngineError::InvalidConfig(
            "prompt 与 messages 不能同时为空".to_owned(),
        ));
    }
    if let Some(mcp) = &req.mcp {
        validate_base_url(&mcp.url)?;
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let redactor = build_redactor(req);
    let client = build_http_client(req.deadline_ms)?;
    let deadline = effective_deadline(req.deadline_ms);

    // 1. 如配置了 MCP，先在首轮前完成 initialize + tools/list 发现工具。
    let mut mcp_client = match &req.mcp {
        Some(spec) => {
            let validated_mcp_url = validate_base_url(&spec.url)?;
            let mut c = McpHttpClient::new(
                client.clone(),
                validated_mcp_url,
                spec.bearer_token.clone(),
                spec.allowed_tools.clone(),
                spec.extra_headers.clone(),
            );
            c.initialize(&hooks.cancel, deadline, &redactor).await?;
            let tools = c.list_tools(&hooks.cancel, deadline, &redactor).await?;
            Some((c, tools))
        }
        None => None,
    };

    let discovered_tools: Vec<McpToolDef> = mcp_client
        .as_ref()
        .map(|(_, tools)| tools.clone())
        .unwrap_or_default();

    // 2. 初始化协议会话历史。
    let mut conversation = ConversationState::new(req);
    let mut total_usage = TokenUsage::default();
    let mut all_text = String::new();
    let mut all_reasoning = String::new();
    let mut last_finish_reason: Option<String> = None;
    let mut last_response_id: Option<String> = None;
    let mut tool_rounds = 0usize;
    let mut tool_calls_executed = 0usize;

    let endpoint_url = build_endpoint_url(req.protocol, &validated_base, &req.model);
    let model_headers = build_model_headers(req)?;

    // 3. 模型流式推理 <-> MCP 工具执行主循环。
    loop {
        check_cancel_and_deadline(&hooks.cancel, deadline)?;

        let body = conversation.build_request_body(req, &discovered_tools);
        let stream_id = format!("remote-http-r{}", tool_rounds + 1);

        let round_out = stream_model_round(
            &client,
            req.protocol,
            &endpoint_url,
            &model_headers,
            &body,
            &stream_id,
            &redactor,
            hooks,
            deadline,
        )
        .await?;

        total_usage.merge_round(&round_out.usage);
        if let Some(id) = round_out.response_id {
            last_response_id = Some(id);
        }
        if let Some(reason) = round_out.finish_reason {
            last_finish_reason = Some(reason);
        }
        if !round_out.text.is_empty() {
            all_text.push_str(&round_out.text);
        }
        if !round_out.reasoning.is_empty() {
            all_reasoning.push_str(&round_out.reasoning);
        }

        if round_out.tool_calls.is_empty() {
            break;
        }

        let Some((mcp, _)) = mcp_client.as_mut() else {
            // 未配置 MCP 时无法执行工具调用，安全终止循环。
            break;
        };

        if tool_rounds >= req.max_tool_rounds {
            last_finish_reason = Some("max_tool_rounds".to_owned());
            break;
        }
        tool_rounds += 1;

        let mut tool_results = Vec::with_capacity(round_out.tool_calls.len());
        for tc in &round_out.tool_calls {
            check_cancel_and_deadline(&hooks.cancel, deadline)?;

            let args_summary = truncate_summary(&redactor.redact(&tc.arguments));
            hooks.emit(redactor.redact_event(NormalizedTurnEvent::ToolStarted {
                tool: tc.name.clone(),
                call_id: Some(tc.id.clone()),
                summary: Some(args_summary),
            }));

            let exec_result = match serde_json::from_str::<Value>(&tc.arguments) {
                Ok(args_val) => {
                    mcp.call_tool(&tc.name, args_val, &hooks.cancel, deadline, &redactor)
                        .await?
                }
                Err(err) => McpToolCallOutput {
                    content: format!("工具参数不是合法 JSON: {err}"),
                    is_error: true,
                },
            };

            tool_calls_executed += 1;
            let redacted_content = redactor.redact(&exec_result.content);
            let result_summary = truncate_summary(&redacted_content);

            hooks.emit(redactor.redact_event(NormalizedTurnEvent::ToolCompleted {
                tool: tc.name.clone(),
                call_id: Some(tc.id.clone()),
                ok: !exec_result.is_error,
                summary: Some(result_summary),
            }));

            tool_results.push(ExecutedToolCall {
                call: tc.clone(),
                content: redacted_content,
                is_error: exec_result.is_error,
            });
        }

        conversation.append_tool_round(&round_out.text, &round_out.raw_model_parts, &tool_results);
    }

    let final_text = redactor.redact(&all_text);
    let reasoning_text = if all_reasoning.is_empty() {
        None
    } else {
        Some(redactor.redact(&all_reasoning))
    };

    Ok(RemoteHttpOutcome {
        final_text,
        reasoning_text,
        finish_reason: last_finish_reason,
        response_id: last_response_id,
        usage: total_usage,
        tool_rounds,
        tool_calls_executed,
    })
}

fn check_cancel_and_deadline(
    cancel: &CancelSignal,
    deadline: Option<Instant>,
) -> Result<(), EngineError> {
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    if let Some(dl) = deadline
        && Instant::now() >= dl
    {
        return Err(EngineError::Protocol("remote-http 请求超过 deadline_ms".to_owned()));
    }
    Ok(())
}

async fn race_cancel_and_deadline<F, T>(
    cancel: &CancelSignal,
    deadline: Option<Instant>,
    fut: F,
) -> Result<T, EngineError>
where
    F: std::future::Future<Output = Result<T, EngineError>>,
{
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }
    match deadline {
        None => {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(EngineError::Cancelled),
                res = fut => res,
            }
        }
        Some(dl) => {
            if Instant::now() >= dl {
                return Err(EngineError::Protocol(
                    "remote-http 请求超过 deadline_ms".to_owned(),
                ));
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Err(EngineError::Cancelled),
                _ = tokio::time::sleep_until(dl) => Err(EngineError::Protocol(
                    "remote-http 请求超过 deadline_ms".to_owned(),
                )),
                res = fut => res,
            }
        }
    }
}

fn build_endpoint_url(protocol: RemoteHttpProtocol, base_url: &str, model: &str) -> String {
    let base = base_url.trim_end_matches('/');
    match protocol {
        RemoteHttpProtocol::OpenAiChat => {
            if base.ends_with("/chat/completions") {
                base.to_owned()
            } else {
                format!("{base}/chat/completions")
            }
        }
        RemoteHttpProtocol::OpenAiResponses => {
            if base.ends_with("/responses") {
                base.to_owned()
            } else {
                format!("{base}/responses")
            }
        }
        RemoteHttpProtocol::GeminiGenerateContent => {
            let model_clean = model.trim().trim_start_matches("models/");
            format!("{base}/models/{model_clean}:streamGenerateContent?alt=sse")
        }
    }
}

fn build_model_headers(req: &RemoteHttpRequest) -> Result<HeaderMap, EngineError> {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));

    for (k, v) in &req.extra_headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|_| EngineError::InvalidConfig(format!("非法请求头名 `{k}`")))?;
        let value = HeaderValue::from_str(v)
            .map_err(|_| EngineError::InvalidConfig(format!("请求头 `{k}` 包含非法字符")))?;
        headers.insert(name, value);
    }

    match req.protocol {
        RemoteHttpProtocol::OpenAiChat | RemoteHttpProtocol::OpenAiResponses => {
            let auth = format!("Bearer {}", req.api_key.expose());
            let value = HeaderValue::from_str(&auth)
                .map_err(|_| EngineError::InvalidConfig("API key 包含非法 header 字符".to_owned()))?;
            headers.insert(AUTHORIZATION, value);
        }
        RemoteHttpProtocol::GeminiGenerateContent => {
            let value = HeaderValue::from_str(req.api_key.expose())
                .map_err(|_| EngineError::InvalidConfig("API key 包含非法 header 字符".to_owned()))?;
            headers.insert(HeaderName::from_static("x-goog-api-key"), value);
        }
    }

    Ok(headers)
}

fn truncate_summary(text: &str) -> String {
    let mut chars = text.chars();
    let taken: String = chars.by_ref().take(MAX_SUMMARY_CHARS).collect();
    if chars.next().is_some() {
        format!("{taken}…")
    } else {
        taken
    }
}

// ---------------------------------------------------------------------------
// 增量 SSE 解析器（字节级分行，安全跨越 chunk 与 UTF-8 多字节边界）
// ---------------------------------------------------------------------------

/// 解析出的一条完整 SSE 事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// 可选 `event:` 字段。
    pub event: Option<String>,
    /// 合并后的 `data:` 文本（多行以 `\n` 连接）。
    pub data: String,
}

/// 跨 TCP / HTTP chunk 边界的增量 SSE 解析器。
#[derive(Debug, Default)]
pub struct SseParser {
    byte_buf: Vec<u8>,
    event_type: Option<String>,
    data_lines: Vec<String>,
}

impl SseParser {
    /// 创建新的解析器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一段原始字节，返回本次完整解析出的全部 SSE 事件。
    pub fn push(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.byte_buf.extend_from_slice(chunk);
        let mut out = Vec::new();
        let mut cursor = 0;

        while let Some(rel_nl) = self.byte_buf[cursor..].iter().position(|&b| b == b'\n') {
            let nl_pos = cursor + rel_nl;
            let mut line_bytes = &self.byte_buf[cursor..nl_pos];
            if line_bytes.ends_with(b"\r") {
                line_bytes = &line_bytes[..line_bytes.len() - 1];
            }
            let line = String::from_utf8_lossy(line_bytes).into_owned();
            if let Some(ev) = self.process_line(&line) {
                out.push(ev);
            }
            cursor = nl_pos + 1;
        }

        if cursor > 0 {
            self.byte_buf.drain(..cursor);
        }
        out
    }

    /// 在字节流 EOF 时刷新末尾未带换行符的残留数据。
    pub fn finish(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        if !self.byte_buf.is_empty() {
            let mut tail = std::mem::take(&mut self.byte_buf);
            if tail.ends_with(b"\r") {
                tail.pop();
            }
            let line = String::from_utf8_lossy(&tail).into_owned();
            if let Some(ev) = self.process_line(&line) {
                out.push(ev);
            }
        }
        if let Some(ev) = self.flush_event() {
            out.push(ev);
        }
        out
    }

    fn process_line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.flush_event();
        }
        if line.starts_with(':') {
            return None;
        }
        let (field, raw_val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_type = Some(raw_val.to_owned());
            }
            "data" => {
                self.data_lines.push(raw_val.to_owned());
            }
            _ => {}
        }
        None
    }

    fn flush_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            self.event_type = None;
            return None;
        }
        let data = self.data_lines.join("\n");
        self.data_lines.clear();
        let event = self.event_type.take();
        Some(SseEvent { event, data })
    }
}

// ---------------------------------------------------------------------------
// 协议会话状态与单轮 SSE 聚合
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct PendingToolCall {
    id: String,
    name: String,
    arguments: String,
    /// Gemini 响应中可能附带的 `thoughtSignature` 等字段，用于原样回传。
    raw_part: Option<Value>,
}

#[derive(Debug, Clone)]
struct ExecutedToolCall {
    call: PendingToolCall,
    content: String,
    is_error: bool,
}

#[derive(Debug, Default)]
struct RoundOutput {
    text: String,
    reasoning: String,
    tool_calls: Vec<PendingToolCall>,
    /// Gemini 单轮原始 model parts（含文本和 functionCall），方便原样回填。
    raw_model_parts: Vec<Value>,
    usage: TokenUsage,
    finish_reason: Option<String>,
    response_id: Option<String>,
}

enum ConversationState {
    OpenAiChat {
        messages: Vec<Value>,
    },
    OpenAiResponses {
        instructions: Option<String>,
        input: Vec<Value>,
    },
    Gemini {
        system_instruction: Option<String>,
        contents: Vec<Value>,
    },
}

impl ConversationState {
    fn new(req: &RemoteHttpRequest) -> Self {
        match req.protocol {
            RemoteHttpProtocol::OpenAiChat => {
                let mut messages = Vec::new();
                if let Some(sys) = req
                    .system_prompt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    messages.push(json!({ "role": "system", "content": sys }));
                }
                messages.extend(req.messages.iter().cloned());
                if !req.prompt.trim().is_empty() {
                    messages.push(json!({ "role": "user", "content": req.prompt }));
                }
                Self::OpenAiChat { messages }
            }
            RemoteHttpProtocol::OpenAiResponses => {
                let instructions = req
                    .system_prompt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let mut input = req.messages.clone();
                if !req.prompt.trim().is_empty() {
                    input.push(json!({ "role": "user", "content": req.prompt }));
                }
                Self::OpenAiResponses {
                    instructions,
                    input,
                }
            }
            RemoteHttpProtocol::GeminiGenerateContent => {
                let mut system_parts = Vec::new();
                if let Some(sys) = req
                    .system_prompt
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    system_parts.push(sys.to_owned());
                }
                let mut contents = Vec::new();
                for msg in &req.messages {
                    if msg.get("parts").and_then(Value::as_array).is_some() {
                        contents.push(msg.clone());
                        continue;
                    }
                    let role = msg.get("role").and_then(Value::as_str).unwrap_or("user");
                    let text = msg
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    if role == "system" {
                        if !text.trim().is_empty() {
                            system_parts.push(text.to_owned());
                        }
                        continue;
                    }
                    let gemini_role = if role == "assistant" || role == "model" {
                        "model"
                    } else {
                        "user"
                    };
                    contents.push(json!({
                        "role": gemini_role,
                        "parts": [{ "text": text }]
                    }));
                }
                if !req.prompt.trim().is_empty() {
                    contents.push(json!({
                        "role": "user",
                        "parts": [{ "text": req.prompt }]
                    }));
                }
                let system_instruction = if system_parts.is_empty() {
                    None
                } else {
                    Some(system_parts.join("\n\n"))
                };
                Self::Gemini {
                    system_instruction,
                    contents,
                }
            }
        }
    }

    fn build_request_body(&self, req: &RemoteHttpRequest, tools: &[McpToolDef]) -> Value {
        match self {
            Self::OpenAiChat { messages } => {
                let mut body = Map::new();
                body.insert("model".to_owned(), Value::String(req.model.clone()));
                body.insert("messages".to_owned(), Value::Array(messages.clone()));
                body.insert("stream".to_owned(), Value::Bool(true));
                body.insert(
                    "stream_options".to_owned(),
                    json!({ "include_usage": true }),
                );
                if let Some(effort) = req
                    .reasoning_effort
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    body.insert(
                        "reasoning_effort".to_owned(),
                        Value::String(effort.to_owned()),
                    );
                }
                if !tools.is_empty() {
                    let defs: Vec<Value> = tools
                        .iter()
                        .map(|t| {
                            json!({
                                "type": "function",
                                "function": {
                                    "name": t.name,
                                    "description": t.description,
                                    "parameters": t.input_schema
                                }
                            })
                        })
                        .collect();
                    body.insert("tools".to_owned(), Value::Array(defs));
                }
                Value::Object(body)
            }
            Self::OpenAiResponses {
                instructions,
                input,
            } => {
                let mut body = Map::new();
                body.insert("model".to_owned(), Value::String(req.model.clone()));
                body.insert("input".to_owned(), Value::Array(input.clone()));
                body.insert("stream".to_owned(), Value::Bool(true));
                if let Some(instr) = instructions {
                    body.insert("instructions".to_owned(), Value::String(instr.clone()));
                }
                if let Some(effort) = req
                    .reasoning_effort
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    body.insert("reasoning".to_owned(), json!({ "effort": effort }));
                }
                if !tools.is_empty() {
                    let defs: Vec<Value> = tools
                        .iter()
                        .map(|t| {
                            json!({
                                "type": "function",
                                "name": t.name,
                                "description": t.description,
                                "parameters": t.input_schema
                            })
                        })
                        .collect();
                    body.insert("tools".to_owned(), Value::Array(defs));
                }
                Value::Object(body)
            }
            Self::Gemini {
                system_instruction,
                contents,
            } => {
                let mut body = Map::new();
                body.insert("contents".to_owned(), Value::Array(contents.clone()));
                if let Some(sys) = system_instruction {
                    body.insert(
                        "systemInstruction".to_owned(),
                        json!({ "parts": [{ "text": sys }] }),
                    );
                }
                if let Some(effort) = req
                    .reasoning_effort
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let level = match effort.to_ascii_lowercase().as_str() {
                        "minimal" | "low" => "LOW",
                        "medium" => "MEDIUM",
                        _ => "HIGH",
                    };
                    body.insert(
                        "generationConfig".to_owned(),
                        json!({
                            "thinkingConfig": {
                                "includeThoughts": true,
                                "thinkingLevel": level
                            }
                        }),
                    );
                }
                if !tools.is_empty() {
                    let decls: Vec<Value> = tools
                        .iter()
                        .map(|t| {
                            json!({
                                "name": t.name,
                                "description": t.description,
                                "parameters": sanitize_gemini_schema(&t.input_schema)
                            })
                        })
                        .collect();
                    body.insert(
                        "tools".to_owned(),
                        json!([{ "functionDeclarations": decls }]),
                    );
                }
                Value::Object(body)
            }
        }
    }

    fn append_tool_round(
        &mut self,
        round_text: &str,
        raw_model_parts: &[Value],
        executed: &[ExecutedToolCall],
    ) {
        match self {
            Self::OpenAiChat { messages } => {
                let tool_calls: Vec<Value> = executed
                    .iter()
                    .map(|item| {
                        json!({
                            "id": item.call.id,
                            "type": "function",
                            "function": {
                                "name": item.call.name,
                                "arguments": item.call.arguments
                            }
                        })
                    })
                    .collect();
                let content = if round_text.is_empty() {
                    Value::Null
                } else {
                    Value::String(round_text.to_owned())
                };
                messages.push(json!({
                    "role": "assistant",
                    "content": content,
                    "tool_calls": tool_calls
                }));
                for item in executed {
                    messages.push(json!({
                        "role": "tool",
                        "tool_call_id": item.call.id,
                        "content": item.content
                    }));
                }
            }
            Self::OpenAiResponses { input, .. } => {
                for item in executed {
                    input.push(json!({
                        "type": "function_call",
                        "call_id": item.call.id,
                        "name": item.call.name,
                        "arguments": item.call.arguments
                    }));
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": item.call.id,
                        "output": item.content
                    }));
                }
            }
            Self::Gemini { contents, .. } => {
                let model_parts = if !raw_model_parts.is_empty() {
                    raw_model_parts.to_vec()
                } else {
                    let mut parts = Vec::new();
                    if !round_text.is_empty() {
                        parts.push(json!({ "text": round_text }));
                    }
                    for item in executed {
                        if let Some(raw) = &item.call.raw_part {
                            parts.push(raw.clone());
                        } else {
                            let args = serde_json::from_str::<Value>(&item.call.arguments)
                                .unwrap_or_else(|_| json!({}));
                            parts.push(json!({
                                "functionCall": {
                                    "id": item.call.id,
                                    "name": item.call.name,
                                    "args": args
                                }
                            }));
                        }
                    }
                    parts
                };
                contents.push(json!({
                    "role": "model",
                    "parts": model_parts
                }));

                let response_parts: Vec<Value> = executed
                    .iter()
                    .map(|item| {
                        let parsed_result = serde_json::from_str::<Value>(&item.content)
                            .unwrap_or_else(|_| Value::String(item.content.clone()));
                        let mut fr = Map::new();
                        fr.insert("name".to_owned(), Value::String(item.call.name.clone()));
                        if !item.call.id.is_empty() {
                            fr.insert("id".to_owned(), Value::String(item.call.id.clone()));
                        }
                        fr.insert(
                            "response".to_owned(),
                            json!({
                                "result": parsed_result,
                                "isError": item.is_error
                            }),
                        );
                        json!({ "functionResponse": Value::Object(fr) })
                    })
                    .collect();
                contents.push(json!({
                    "role": "user",
                    "parts": response_parts
                }));
            }
        }
    }
}

fn sanitize_gemini_schema(schema: &Value) -> Value {
    match schema {
        Value::Object(map) => {
            let mut cleaned = Map::new();
            for (k, v) in map {
                if k == "$schema" || k == "additionalProperties" {
                    continue;
                }
                cleaned.insert(k.clone(), sanitize_gemini_schema(v));
            }
            if !cleaned.contains_key("type") {
                cleaned.insert("type".to_owned(), Value::String("object".to_owned()));
            }
            Value::Object(cleaned)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sanitize_gemini_schema).collect()),
        other => other.clone(),
    }
}

#[allow(clippy::too_many_arguments)]
async fn stream_model_round(
    client: &reqwest::Client,
    protocol: RemoteHttpProtocol,
    url: &str,
    headers: &HeaderMap,
    body: &Value,
    stream_id: &str,
    redactor: &Redactor,
    hooks: &EngineRunHooks,
    deadline: Option<Instant>,
) -> Result<RoundOutput, EngineError> {
    let mut resp = race_cancel_and_deadline(&hooks.cancel, deadline, async {
        client
            .post(url)
            .headers(headers.clone())
            .json(body)
            .send()
            .await
            .map_err(|err| {
                EngineError::Protocol(redactor.redact(&format!("上游 HTTP 请求失败: {err}")))
            })
    })
    .await?;

    let status = resp.status();
    if !status.is_success() {
        let err_body = race_cancel_and_deadline(&hooks.cancel, deadline, async {
            resp.text().await.map_err(|err| {
                EngineError::Protocol(redactor.redact(&format!("读取上游错误响应失败: {err}")))
            })
        })
        .await?;
        let snippet = truncate_summary(&redactor.redact(err_body.trim()));
        return Err(EngineError::Protocol(format!(
            "上游返回 HTTP {}：{}",
            status.as_u16(),
            snippet
        )));
    }

    let mut parser = SseParser::new();
    let mut acc = StreamAccumulator::new(protocol, stream_id.to_owned());

    loop {
        let maybe_chunk = race_cancel_and_deadline(&hooks.cancel, deadline, async {
            resp.chunk().await.map_err(|err| {
                EngineError::Protocol(redactor.redact(&format!("读取 SSE 流失败: {err}")))
            })
        })
        .await?;

        match maybe_chunk {
            Some(bytes) => {
                let events = parser.push(&bytes);
                for ev in events {
                    if acc.feed(&ev, redactor, hooks)? {
                        return Ok(acc.finish());
                    }
                }
            }
            None => {
                for ev in parser.finish() {
                    if acc.feed(&ev, redactor, hooks)? {
                        break;
                    }
                }
                return Ok(acc.finish());
            }
        }
    }
}

struct StreamAccumulator {
    protocol: RemoteHttpProtocol,
    stream_id: String,
    text: String,
    reasoning: String,
    usage: TokenUsage,
    finish_reason: Option<String>,
    response_id: Option<String>,
    /// OpenAI Chat: 按 tool_call index 聚合增量片段。
    chat_tool_calls: BTreeMap<usize, PendingToolCall>,
    /// OpenAI Responses: 按 output_index 或 item_id 聚合函数调用。
    responses_calls_by_index: BTreeMap<usize, PendingToolCall>,
    responses_index_by_item_id: BTreeMap<String, usize>,
    responses_saw_text_delta: bool,
    /// Gemini: 顺序记录 functionCall 及原始 model parts。
    gemini_tool_calls: Vec<PendingToolCall>,
    gemini_model_parts: Vec<Value>,
}

impl StreamAccumulator {
    fn new(protocol: RemoteHttpProtocol, stream_id: String) -> Self {
        Self {
            protocol,
            stream_id,
            text: String::new(),
            reasoning: String::new(),
            usage: TokenUsage::default(),
            finish_reason: None,
            response_id: None,
            chat_tool_calls: BTreeMap::new(),
            responses_calls_by_index: BTreeMap::new(),
            responses_index_by_item_id: BTreeMap::new(),
            responses_saw_text_delta: false,
            gemini_tool_calls: Vec::new(),
            gemini_model_parts: Vec::new(),
        }
    }

    /// 处理一条 SSE 事件；若流显式结束（`[DONE]`）返回 `Ok(true)`。
    fn feed(
        &mut self,
        event: &SseEvent,
        redactor: &Redactor,
        hooks: &EngineRunHooks,
    ) -> Result<bool, EngineError> {
        let data = event.data.trim();
        if data.is_empty() {
            return Ok(false);
        }
        if data == "[DONE]" {
            return Ok(true);
        }

        let value: Value = serde_json::from_str(data).map_err(|err| {
            EngineError::Protocol(redactor.redact(&format!("SSE JSON 解析失败: {err}")))
        })?;

        if let Some(err_obj) = value.get("error").filter(|v| !v.is_null()) {
            let msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| err_obj.to_string());
            return Err(EngineError::Protocol(redactor.redact(&format!(
                "上游流式错误: {msg}"
            ))));
        }

        match self.protocol {
            RemoteHttpProtocol::OpenAiChat => self.feed_openai_chat(&value, redactor, hooks),
            RemoteHttpProtocol::OpenAiResponses => {
                self.feed_openai_responses(event.event.as_deref(), &value, redactor, hooks)?;
            }
            RemoteHttpProtocol::GeminiGenerateContent => {
                self.feed_gemini(&value, redactor, hooks);
            }
        }
        Ok(false)
    }

    fn emit_text_delta(&mut self, delta: &str, redactor: &Redactor, hooks: &EngineRunHooks) {
        if delta.is_empty() {
            return;
        }
        let redacted = redactor.redact(delta);
        self.text.push_str(&redacted);
        hooks.emit(redactor.redact_event(NormalizedTurnEvent::Message {
            role: "assistant".to_owned(),
            content: redacted,
            delivery: Some("append".to_owned()),
            stream_id: Some(self.stream_id.clone()),
        }));
    }

    fn emit_reasoning_delta(&mut self, delta: &str, redactor: &Redactor, hooks: &EngineRunHooks) {
        if delta.is_empty() {
            return;
        }
        let redacted = redactor.redact(delta);
        self.reasoning.push_str(&redacted);
        hooks.emit(redactor.redact_event(NormalizedTurnEvent::Stage {
            stage: "reasoning".to_owned(),
            detail: Some(redacted),
            summary: None,
        }));
    }

    fn feed_openai_chat(&mut self, value: &Value, redactor: &Redactor, hooks: &EngineRunHooks) {
        if let Some(id) = value.get("id").and_then(Value::as_str)
            && !id.is_empty()
        {
            self.response_id = Some(id.to_owned());
        }

        if let Some(usage) = value.get("usage").and_then(Value::as_object) {
            if let Some(v) = usage.get("prompt_tokens").and_then(Value::as_u64) {
                self.usage.input_tokens = Some(v);
            }
            if let Some(v) = usage.get("completion_tokens").and_then(Value::as_u64) {
                self.usage.output_tokens = Some(v);
            }
            if let Some(v) = usage.get("total_tokens").and_then(Value::as_u64) {
                self.usage.total_tokens = Some(v);
            }
            if let Some(v) = usage
                .get("completion_tokens_details")
                .and_then(|d| d.get("reasoning_tokens"))
                .and_then(Value::as_u64)
            {
                self.usage.reasoning_tokens = Some(v);
            }
        }

        let Some(choices) = value.get("choices").and_then(Value::as_array) else {
            return;
        };
        for choice in choices {
            if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str)
                && !reason.is_empty()
            {
                self.finish_reason = Some(reason.to_owned());
            }

            let Some(delta) = choice.get("delta").and_then(Value::as_object) else {
                continue;
            };

            if let Some(reasoning) = delta
                .get("reasoning_content")
                .or_else(|| delta.get("reasoning"))
                .and_then(Value::as_str)
            {
                self.emit_reasoning_delta(reasoning, redactor, hooks);
            }

            if let Some(content) = delta.get("content").and_then(Value::as_str) {
                self.emit_text_delta(content, redactor, hooks);
            }

            if let Some(tool_calls) = delta.get("tool_calls").and_then(Value::as_array) {
                for tc in tool_calls {
                    let index = tc
                        .get("index")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let entry = self
                        .chat_tool_calls
                        .entry(index)
                        .or_insert_with(|| PendingToolCall {
                            id: String::new(),
                            name: String::new(),
                            arguments: String::new(),
                            raw_part: None,
                        });
                    if let Some(id) = tc.get("id").and_then(Value::as_str)
                        && !id.is_empty()
                    {
                        entry.id = id.to_owned();
                    }
                    if let Some(func) = tc.get("function").and_then(Value::as_object) {
                        if let Some(name) = func.get("name").and_then(Value::as_str)
                            && !name.is_empty()
                        {
                            entry.name.push_str(name);
                        }
                        if let Some(args) = func.get("arguments").and_then(Value::as_str) {
                            entry.arguments.push_str(args);
                        }
                    }
                }
            }
        }
    }

    fn feed_openai_responses(
        &mut self,
        sse_event: Option<&str>,
        value: &Value,
        redactor: &Redactor,
        hooks: &EngineRunHooks,
    ) -> Result<(), EngineError> {
        let ev_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(sse_event)
            .unwrap_or_default();

        match ev_type {
            "response.created" | "response.in_progress" => {
                if let Some(id) = value
                    .get("response")
                    .and_then(|r| r.get("id"))
                    .and_then(Value::as_str)
                {
                    self.response_id = Some(id.to_owned());
                }
            }
            "response.output_text.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    self.responses_saw_text_delta = true;
                    self.emit_text_delta(delta, redactor, hooks);
                }
            }
            "response.output_text.done" => {
                if !self.responses_saw_text_delta
                    && let Some(text) = value.get("text").and_then(Value::as_str)
                {
                    self.emit_text_delta(text, redactor, hooks);
                }
            }
            "response.reasoning_summary_text.delta"
            | "response.reasoning_text.delta"
            | "response.reasoning.delta" => {
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    self.emit_reasoning_delta(delta, redactor, hooks);
                }
            }
            "response.output_item.added" => {
                if let Some(item) = value.get("item").and_then(Value::as_object)
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let output_index = value
                        .get("output_index")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize)
                        .unwrap_or(self.responses_calls_by_index.len());
                    let call_id = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let name = item
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let arguments = item
                        .get("arguments")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    if let Some(item_id) = item.get("id").and_then(Value::as_str) {
                        self.responses_index_by_item_id
                            .insert(item_id.to_owned(), output_index);
                    }
                    self.responses_calls_by_index.insert(
                        output_index,
                        PendingToolCall {
                            id: call_id,
                            name,
                            arguments,
                            raw_part: None,
                        },
                    );
                }
            }
            "response.function_call_arguments.delta" => {
                let output_index = self.resolve_responses_call_index(value);
                let entry = self
                    .responses_calls_by_index
                    .entry(output_index)
                    .or_insert_with(|| PendingToolCall {
                        id: value
                            .get("call_id")
                            .or_else(|| value.get("item_id"))
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        name: value
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned(),
                        arguments: String::new(),
                        raw_part: None,
                    });
                if let Some(delta) = value.get("delta").and_then(Value::as_str) {
                    entry.arguments.push_str(delta);
                }
            }
            "response.function_call_arguments.done" => {
                let output_index = self.resolve_responses_call_index(value);
                let entry = self
                    .responses_calls_by_index
                    .entry(output_index)
                    .or_insert_with(|| PendingToolCall {
                        id: String::new(),
                        name: String::new(),
                        arguments: String::new(),
                        raw_part: None,
                    });
                if let Some(call_id) = value
                    .get("call_id")
                    .or_else(|| value.get("item_id"))
                    .and_then(Value::as_str)
                    && !call_id.is_empty()
                    && entry.id.is_empty()
                {
                    entry.id = call_id.to_owned();
                }
                if let Some(name) = value.get("name").and_then(Value::as_str)
                    && !name.is_empty()
                {
                    entry.name = name.to_owned();
                }
                if let Some(args) = value.get("arguments").and_then(Value::as_str) {
                    entry.arguments = args.to_owned();
                }
            }
            "response.output_item.done" => {
                if let Some(item) = value.get("item").and_then(Value::as_object)
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    let output_index = self.resolve_responses_call_index(value);
                    let entry = self
                        .responses_calls_by_index
                        .entry(output_index)
                        .or_insert_with(|| PendingToolCall {
                            id: String::new(),
                            name: String::new(),
                            arguments: String::new(),
                            raw_part: None,
                        });
                    if let Some(call_id) = item
                        .get("call_id")
                        .or_else(|| item.get("id"))
                        .and_then(Value::as_str)
                        && !call_id.is_empty()
                    {
                        entry.id = call_id.to_owned();
                    }
                    if let Some(name) = item.get("name").and_then(Value::as_str)
                        && !name.is_empty()
                    {
                        entry.name = name.to_owned();
                    }
                    if let Some(args) = item.get("arguments").and_then(Value::as_str)
                        && !args.is_empty()
                    {
                        entry.arguments = args.to_owned();
                    }
                }
            }
            "response.completed" | "response.incomplete" => {
                if let Some(resp) = value.get("response").and_then(Value::as_object) {
                    if let Some(id) = resp.get("id").and_then(Value::as_str) {
                        self.response_id = Some(id.to_owned());
                    }
                    if let Some(status) = resp.get("status").and_then(Value::as_str) {
                        self.finish_reason = Some(match status {
                            "completed" => "stop".to_owned(),
                            "incomplete" => resp
                                .get("incomplete_details")
                                .and_then(|d| d.get("reason"))
                                .and_then(Value::as_str)
                                .unwrap_or("length")
                                .to_owned(),
                            other => other.to_owned(),
                        });
                    }
                    if let Some(usage) = resp.get("usage").and_then(Value::as_object) {
                        if let Some(v) = usage.get("input_tokens").and_then(Value::as_u64) {
                            self.usage.input_tokens = Some(v);
                        }
                        if let Some(v) = usage.get("output_tokens").and_then(Value::as_u64) {
                            self.usage.output_tokens = Some(v);
                        }
                        if let Some(v) = usage.get("total_tokens").and_then(Value::as_u64) {
                            self.usage.total_tokens = Some(v);
                        }
                        if let Some(v) = usage
                            .get("output_tokens_details")
                            .and_then(|d| d.get("reasoning_tokens"))
                            .and_then(Value::as_u64)
                        {
                            self.usage.reasoning_tokens = Some(v);
                        }
                    }
                    // 若服务端未发 output_item 事件，仅在 completed.output 里给全量 function_call，兜底吸收。
                    if self.responses_calls_by_index.is_empty()
                        && let Some(output_items) = resp.get("output").and_then(Value::as_array)
                    {
                        for (idx, item) in output_items.iter().enumerate() {
                            if item.get("type").and_then(Value::as_str) == Some("function_call") {
                                let id = item
                                    .get("call_id")
                                    .or_else(|| item.get("id"))
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let name = item
                                    .get("name")
                                    .and_then(Value::as_str)
                                    .unwrap_or_default()
                                    .to_owned();
                                let arguments = item
                                    .get("arguments")
                                    .and_then(Value::as_str)
                                    .unwrap_or("{}")
                                    .to_owned();
                                self.responses_calls_by_index.insert(
                                    idx,
                                    PendingToolCall {
                                        id,
                                        name,
                                        arguments,
                                        raw_part: None,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            "response.failed" => {
                let msg = value
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .and_then(|e| e.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("Responses API 返回失败");
                return Err(EngineError::Protocol(redactor.redact(msg)));
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve_responses_call_index(&self, value: &Value) -> usize {
        if let Some(idx) = value.get("output_index").and_then(Value::as_u64) {
            return idx as usize;
        }
        if let Some(item_id) = value.get("item_id").and_then(Value::as_str)
            && let Some(&idx) = self.responses_index_by_item_id.get(item_id)
        {
            return idx;
        }
        self.responses_calls_by_index
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
    }

    fn feed_gemini(&mut self, value: &Value, redactor: &Redactor, hooks: &EngineRunHooks) {
        if let Some(id) = value.get("responseId").and_then(Value::as_str)
            && !id.is_empty()
        {
            self.response_id = Some(id.to_owned());
        }

        if let Some(usage) = value.get("usageMetadata").and_then(Value::as_object) {
            if let Some(v) = usage.get("promptTokenCount").and_then(Value::as_u64) {
                self.usage.input_tokens = Some(v);
            }
            if let Some(v) = usage.get("candidatesTokenCount").and_then(Value::as_u64) {
                self.usage.output_tokens = Some(v);
            }
            if let Some(v) = usage.get("totalTokenCount").and_then(Value::as_u64) {
                self.usage.total_tokens = Some(v);
            }
            if let Some(v) = usage.get("thoughtsTokenCount").and_then(Value::as_u64) {
                self.usage.reasoning_tokens = Some(v);
            }
        }

        let Some(candidates) = value.get("candidates").and_then(Value::as_array) else {
            return;
        };
        for cand in candidates {
            if let Some(reason) = cand.get("finishReason").and_then(Value::as_str)
                && !reason.is_empty()
            {
                self.finish_reason = Some(reason.to_owned());
            }
            let Some(parts) = cand
                .get("content")
                .and_then(|c| c.get("parts"))
                .and_then(Value::as_array)
            else {
                continue;
            };
            for part in parts {
                let is_thought = part
                    .get("thought")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    if is_thought {
                        self.emit_reasoning_delta(text, redactor, hooks);
                    } else {
                        self.emit_text_delta(text, redactor, hooks);
                        self.gemini_model_parts.push(part.clone());
                    }
                }
                if let Some(fc) = part.get("functionCall").and_then(Value::as_object) {
                    let name = fc
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned();
                    let id = fc
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                        .unwrap_or_else(|| format!("gemini-call-{}", uuid::Uuid::new_v4()));
                    let args_val = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                    let arguments =
                        serde_json::to_string(&args_val).unwrap_or_else(|_| "{}".to_owned());
                    self.gemini_model_parts.push(part.clone());
                    self.gemini_tool_calls.push(PendingToolCall {
                        id,
                        name,
                        arguments,
                        raw_part: Some(part.clone()),
                    });
                }
            }
        }
    }

    fn finish(self) -> RoundOutput {
        let mut tool_calls = match self.protocol {
            RemoteHttpProtocol::OpenAiChat => self.chat_tool_calls.into_values().collect(),
            RemoteHttpProtocol::OpenAiResponses => {
                self.responses_calls_by_index.into_values().collect()
            }
            RemoteHttpProtocol::GeminiGenerateContent => self.gemini_tool_calls,
        };
        for tc in &mut tool_calls {
            if tc.id.is_empty() {
                tc.id = format!("call-{}", uuid::Uuid::new_v4());
            }
            if tc.arguments.trim().is_empty() {
                tc.arguments = "{}".to_owned();
            }
        }
        RoundOutput {
            text: self.text,
            reasoning: self.reasoning,
            tool_calls,
            raw_model_parts: self.gemini_model_parts,
            usage: self.usage,
            finish_reason: self.finish_reason,
            response_id: self.response_id,
        }
    }
}

// ---------------------------------------------------------------------------
// Streamable HTTP MCP 客户端（initialize / tools/list / tools/call）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct McpToolDef {
    name: String,
    description: String,
    input_schema: Value,
}

#[derive(Debug, Clone)]
struct McpToolCallOutput {
    content: String,
    is_error: bool,
}

struct McpHttpClient {
    client: reqwest::Client,
    url: String,
    bearer_token: Option<SecretString>,
    allowed_tools: Vec<String>,
    extra_headers: BTreeMap<String, String>,
    session_id: Option<String>,
    next_id: u64,
}

impl McpHttpClient {
    fn new(
        client: reqwest::Client,
        url: String,
        bearer_token: Option<SecretString>,
        allowed_tools: Vec<String>,
        extra_headers: BTreeMap<String, String>,
    ) -> Self {
        Self {
            client,
            url,
            bearer_token,
            allowed_tools,
            extra_headers,
            session_id: None,
            next_id: 1,
        }
    }

    fn next_request_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn build_headers(&self) -> Result<HeaderMap, EngineError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        for (k, v) in &self.extra_headers {
            let name = HeaderName::from_bytes(k.as_bytes())
                .map_err(|_| EngineError::InvalidConfig(format!("非法 MCP 请求头名 `{k}`")))?;
            let value = HeaderValue::from_str(v)
                .map_err(|_| EngineError::InvalidConfig(format!("MCP 请求头 `{k}` 值非法")))?;
            headers.insert(name, value);
        }
        if let Some(token) = &self.bearer_token {
            let auth = format!("Bearer {}", token.expose());
            let value = HeaderValue::from_str(&auth).map_err(|_| {
                EngineError::InvalidConfig("MCP bearer token 包含非法 header 字符".to_owned())
            })?;
            headers.insert(AUTHORIZATION, value);
        }
        if let Some(sid) = &self.session_id
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            headers.insert(HeaderName::from_static("mcp-session-id"), val);
        }
        Ok(headers)
    }

    async fn rpc_call(
        &mut self,
        method: &str,
        params: Value,
        cancel: &CancelSignal,
        deadline: Option<Instant>,
        redactor: &Redactor,
    ) -> Result<Value, EngineError> {
        let id = self.next_request_id();
        let headers = self.build_headers()?;
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });

        let resp = race_cancel_and_deadline(cancel, deadline, async {
            self.client
                .post(&self.url)
                .headers(headers)
                .json(&body)
                .send()
                .await
                .map_err(|err| {
                    EngineError::Protocol(redactor.redact(&format!("MCP {method} 请求失败: {err}")))
                })
        })
        .await?;

        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.trim().is_empty())
        {
            self.session_id = Some(sid.to_owned());
        }

        let status = resp.status();
        let raw_text = race_cancel_and_deadline(cancel, deadline, async {
            resp.text().await.map_err(|err| {
                EngineError::Protocol(redactor.redact(&format!("MCP {method} 读取响应失败: {err}")))
            })
        })
        .await?;

        if !status.is_success() {
            return Err(EngineError::Protocol(format!(
                "MCP {method} 返回 HTTP {}：{}",
                status.as_u16(),
                truncate_summary(&redactor.redact(raw_text.trim()))
            )));
        }

        let payload = parse_mcp_jsonrpc_payload(&raw_text).ok_or_else(|| {
            EngineError::Protocol(format!("MCP {method} 响应无法解析为 JSON-RPC"))
        })?;

        if let Some(err) = payload.get("error").filter(|v| !v.is_null()) {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| err.to_string());
            return Err(EngineError::Protocol(redactor.redact(&format!(
                "MCP {method} 失败: {msg}"
            ))));
        }

        Ok(payload.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn initialize(
        &mut self,
        cancel: &CancelSignal,
        deadline: Option<Instant>,
        redactor: &Redactor,
    ) -> Result<(), EngineError> {
        let _ = self
            .rpc_call(
                "initialize",
                json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {
                        "name": "woohaa3-remote-http",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
                cancel,
                deadline,
                redactor,
            )
            .await?;
        Ok(())
    }

    async fn list_tools(
        &mut self,
        cancel: &CancelSignal,
        deadline: Option<Instant>,
        redactor: &Redactor,
    ) -> Result<Vec<McpToolDef>, EngineError> {
        let result = self
            .rpc_call("tools/list", json!({}), cancel, deadline, redactor)
            .await?;
        let mut defs = Vec::new();
        if let Some(items) = result.get("tools").and_then(Value::as_array) {
            for item in items {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if !self.allowed_tools.is_empty()
                    && !self.allowed_tools.iter().any(|allowed| allowed == name)
                {
                    continue;
                }
                let description = item
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let input_schema = item
                    .get("inputSchema")
                    .or_else(|| item.get("input_schema"))
                    .cloned()
                    .unwrap_or_else(|| json!({ "type": "object", "properties": {} }));
                defs.push(McpToolDef {
                    name: name.to_owned(),
                    description,
                    input_schema,
                });
            }
        }
        Ok(defs)
    }

    async fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        cancel: &CancelSignal,
        deadline: Option<Instant>,
        redactor: &Redactor,
    ) -> Result<McpToolCallOutput, EngineError> {
        if !self.allowed_tools.is_empty()
            && !self.allowed_tools.iter().any(|allowed| allowed == name)
        {
            return Ok(McpToolCallOutput {
                content: format!("工具 `{name}` 不在本轮允许的 MCP 工具范围内"),
                is_error: true,
            });
        }

        let rpc_res = self
            .rpc_call(
                "tools/call",
                json!({
                    "name": name,
                    "arguments": arguments,
                }),
                cancel,
                deadline,
                redactor,
            )
            .await;

        match rpc_res {
            Err(EngineError::Cancelled) => Err(EngineError::Cancelled),
            Err(err) => Ok(McpToolCallOutput {
                content: redactor.redact(&err.to_string()),
                is_error: true,
            }),
            Ok(result) => {
                let is_error = result
                    .get("isError")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let content = if let Some(parts) = result.get("content").and_then(Value::as_array) {
                    let mut text = String::new();
                    for part in parts {
                        if let Some(t) = part.get("text").and_then(Value::as_str) {
                            text.push_str(t);
                        } else if !part.is_null() {
                            text.push_str(&part.to_string());
                        }
                    }
                    text
                } else {
                    result.to_string()
                };
                Ok(McpToolCallOutput { content, is_error })
            }
        }
    }
}

/// 解析 Streamable HTTP MCP 响应：兼容纯 JSON 与 SSE (`data: {...}`) 包装。
fn parse_mcp_jsonrpc_payload(text: &str) -> Option<Value> {
    let trimmed = text.trim();
    if trimmed.starts_with('{')
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
        && (parsed.get("result").is_some() || parsed.get("error").is_some())
    {
        return Some(parsed);
    }
    let mut parser = SseParser::new();
    let mut events = parser.push(trimmed.as_bytes());
    events.extend(parser.finish());
    for ev in events {
        let data = ev.data.trim();
        if data.is_empty() || data == "[DONE]" {
            continue;
        }
        if let Ok(parsed) = serde_json::from_str::<Value>(data)
            && (parsed.get("result").is_some() || parsed.get("error").is_some())
        {
            return Some(parsed);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;

    struct RawHttpRequest {
        method: String,
        path: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn read_http_request(stream: &mut TcpStream) -> RawHttpRequest {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP headers");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };

        let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let mut lines = header_text.lines();
        let request_line = lines.next().unwrap();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap().to_owned();
        let path = parts.next().unwrap().to_owned();

        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);

        let body_start = header_end + 4;
        let mut body = buf[body_start..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        RawHttpRequest {
            method,
            path,
            headers,
            body,
        }
    }

    async fn write_chunked_sse(stream: &mut TcpStream, chunks: &[&[u8]], delay_ms: u64) {
        let head = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: text/event-stream\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n"
        );
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        for chunk in chunks {
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let frame_head = format!("{:x}\r\n", chunk.len());
            stream.write_all(frame_head.as_bytes()).await.unwrap();
            stream.write_all(chunk).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();
        }
        stream.write_all(b"0\r\n\r\n").await.unwrap();
        stream.flush().await.unwrap();
    }

    async fn write_json_response(
        stream: &mut TcpStream,
        extra_headers: &[(&str, &str)],
        body: &Value,
    ) {
        let payload = serde_json::to_vec(body).unwrap();
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            payload.len()
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
    }

    fn collect_hooks() -> (EngineRunHooks, Arc<Mutex<Vec<NormalizedTurnEvent>>>) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let hooks = EngineRunHooks {
            on_event: Arc::new(move |ev| {
                sink.lock().unwrap().push(ev);
            }),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };
        (hooks, events)
    }

    #[test]
    fn sse_parser_handles_split_chunks_utf8_and_done() {
        let full = "event: delta\r\ndata: {\"text\":\"你好世界\"}\r\n\r\n: keepalive\n\ndata: [DONE]\n\n";
        let bytes = full.as_bytes();
        let mut parser = SseParser::new();
        let mut events = Vec::new();
        // 每次只喂 2 字节，强制切分多字节 UTF-8 与 \r\n 边界。
        for piece in bytes.chunks(2) {
            events.extend(parser.push(piece));
        }
        events.extend(parser.finish());

        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event.as_deref(), Some("delta"));
        assert_eq!(events[0].data, "{\"text\":\"你好世界\"}");
        assert_eq!(events[1].event, None);
        assert_eq!(events[1].data, "[DONE]");
    }

    #[test]
    fn request_and_mcp_debug_never_leak_secrets() {
        let mut req = RemoteHttpRequest::new(
            RemoteHttpProtocol::OpenAiChat,
            "https://api.openai.com/v1",
            SecretString::new("sk-top-secret-model-key-999"),
            "gpt-5",
            "hello",
        );
        req.extra_headers
            .insert("x-api-proxy-key".to_owned(), "proxy-secret-value-888".to_owned());
        req.mcp = Some(McpServerSpec::new(
            "http://127.0.0.1:9001/mcp",
            Some(SecretString::new("mcp-bearer-secret-777")),
        ));

        let rendered = format!("{req:?}");
        assert!(!rendered.contains("sk-top-secret-model-key-999"), "{rendered}");
        assert!(!rendered.contains("proxy-secret-value-888"), "{rendered}");
        assert!(!rendered.contains("mcp-bearer-secret-777"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
    }

    #[tokio::test]
    async fn openai_chat_sse_streaming_and_redaction() {
        let secret_key = "sk-openai-live-secret-do-not-leak";
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            assert_eq!(req.method, "POST");
            assert_eq!(req.path, "/v1/chat/completions");
            assert_eq!(
                req.headers.get("authorization").map(String::as_str),
                Some("Bearer sk-openai-live-secret-do-not-leak")
            );
            let body: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(body["model"], "gpt-5-mini");
            assert_eq!(body["stream"], true);
            assert_eq!(body["messages"][0]["role"], "system");
            assert_eq!(body["messages"][1]["role"], "user");

            let sse_payload = format!(
                "data: {{\"id\":\"chatcmpl-1\",\"choices\":[{{\"delta\":{{\"reasoning_content\":\"思考中\"}},\"finish_reason\":null}}]}}\n\n\
                 data: {{\"id\":\"chatcmpl-1\",\"choices\":[{{\"delta\":{{\"content\":\"你好，\"}},\"finish_reason\":null}}]}}\n\n\
                 data: {{\"id\":\"chatcmpl-1\",\"choices\":[{{\"delta\":{{\"content\":\"不要泄漏 {secret_key}！\"}},\"finish_reason\":\"stop\"}}],\"usage\":{{\"prompt_tokens\":12,\"completion_tokens\":8,\"total_tokens\":20}}}}\n\n\
                 data: [DONE]\n\n"
            );
            let raw = sse_payload.as_bytes();
            // 故意按奇数字节切片，跨中文 UTF-8 字符边界。
            let slices: Vec<&[u8]> = raw.chunks(17).collect();
            write_chunked_sse(&mut stream, &slices, 0).await;
        });

        let mut req = RemoteHttpRequest::new(
            RemoteHttpProtocol::OpenAiChat,
            format!("http://{addr}/v1"),
            SecretString::new(secret_key),
            "gpt-5-mini",
            "打个招呼",
        );
        req.system_prompt = Some("你是测试助手".to_owned());

        let (hooks, events) = collect_hooks();
        let outcome = run(&req, &hooks).await.expect("OpenAI Chat SSE 应成功");

        assert_eq!(outcome.final_text, "你好，不要泄漏 ***REDACTED***！");
        assert!(!outcome.final_text.contains(secret_key));
        assert_eq!(outcome.reasoning_text.as_deref(), Some("思考中"));
        assert_eq!(outcome.finish_reason.as_deref(), Some("stop"));
        assert_eq!(outcome.response_id.as_deref(), Some("chatcmpl-1"));
        assert_eq!(outcome.usage.input_tokens, Some(12));
        assert_eq!(outcome.usage.output_tokens, Some(8));
        assert_eq!(outcome.usage.total_tokens, Some(20));

        let recorded = events.lock().unwrap().clone();
        assert!(recorded.len() >= 3);
        for ev in recorded.iter() {
            let debug = format!("{ev:?}");
            assert!(!debug.contains(secret_key), "事件泄漏密钥: {debug}");
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn openai_responses_sse_and_mcp_tool_loop() {
        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();

        let mcp_server = tokio::spawn(async move {
            // 1. initialize
            let (mut s1, _) = mcp_listener.accept().await.unwrap();
            let r1 = read_http_request(&mut s1).await;
            let b1: Value = serde_json::from_slice(&r1.body).unwrap();
            assert_eq!(b1["method"], "initialize");
            write_json_response(
                &mut s1,
                &[("mcp-session-id", "sess-resp-1")],
                &json!({ "jsonrpc": "2.0", "id": b1["id"], "result": { "protocolVersion": MCP_PROTOCOL_VERSION } }),
            )
            .await;

            // 2. tools/list
            let (mut s2, _) = mcp_listener.accept().await.unwrap();
            let r2 = read_http_request(&mut s2).await;
            assert_eq!(
                r2.headers.get("mcp-session-id").map(String::as_str),
                Some("sess-resp-1")
            );
            let b2: Value = serde_json::from_slice(&r2.body).unwrap();
            assert_eq!(b2["method"], "tools/list");
            write_json_response(
                &mut s2,
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": b2["id"],
                    "result": {
                        "tools": [{
                            "name": "get_weather",
                            "description": "获取天气",
                            "inputSchema": {
                                "type": "object",
                                "properties": { "city": { "type": "string" } },
                                "required": ["city"]
                            }
                        }]
                    }
                }),
            )
            .await;

            // 3. tools/call
            let (mut s3, _) = mcp_listener.accept().await.unwrap();
            let r3 = read_http_request(&mut s3).await;
            let b3: Value = serde_json::from_slice(&r3.body).unwrap();
            assert_eq!(b3["method"], "tools/call");
            assert_eq!(b3["params"]["name"], "get_weather");
            assert_eq!(b3["params"]["arguments"]["city"], "Beijing");
            write_json_response(
                &mut s3,
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": b3["id"],
                    "result": {
                        "content": [{ "type": "text", "text": "晴，22°C" }],
                        "isError": false
                    }
                }),
            )
            .await;
        });

        let model_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let model_addr = model_listener.local_addr().unwrap();

        let model_server = tokio::spawn(async move {
            // Round 1: function_call streamed via deltas
            let (mut s1, _) = model_listener.accept().await.unwrap();
            let r1 = read_http_request(&mut s1).await;
            assert_eq!(r1.path, "/v1/responses");
            let b1: Value = serde_json::from_slice(&r1.body).unwrap();
            assert_eq!(b1["tools"][0]["name"], "get_weather");

            let r1_sse = concat!(
                "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_1\"}}\n\n",
                "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"fc_1\",\"type\":\"function_call\",\"call_id\":\"call_w1\",\"name\":\"get_weather\",\"arguments\":\"\"}}\n\n",
                "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"item_id\":\"fc_1\",\"delta\":\"{\\\"city\\\":\"}\n\n",
                "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"output_index\":0,\"item_id\":\"fc_1\",\"delta\":\"\\\"Beijing\\\"}\"}\n\n",
                "event: response.function_call_arguments.done\ndata: {\"type\":\"response.function_call_arguments.done\",\"output_index\":0,\"item_id\":\"fc_1\",\"arguments\":\"{\\\"city\\\":\\\"Beijing\\\"}\"}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_1\",\"status\":\"completed\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"total_tokens\":15}}}\n\n"
            );
            write_chunked_sse(&mut s1, &[r1_sse.as_bytes()], 0).await;

            // Round 2: verify function_call_output and stream final answer
            let (mut s2, _) = model_listener.accept().await.unwrap();
            let r2 = read_http_request(&mut s2).await;
            let b2: Value = serde_json::from_slice(&r2.body).unwrap();
            let inputs = b2["input"].as_array().unwrap();
            assert!(inputs.iter().any(|item| {
                item["type"] == "function_call_output"
                    && item["call_id"] == "call_w1"
                    && item["output"] == "晴，22°C"
            }));

            let r2_sse = concat!(
                "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"北京今天晴，22°C。\"}\n\n",
                "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_2\",\"status\":\"completed\",\"usage\":{\"input_tokens\":20,\"output_tokens\":9,\"total_tokens\":29}}}\n\n"
            );
            write_chunked_sse(&mut s2, &[r2_sse.as_bytes()], 0).await;
        });

        let mut req = RemoteHttpRequest::new(
            RemoteHttpProtocol::OpenAiResponses,
            format!("http://{model_addr}/v1"),
            SecretString::new("sk-resp-secret-1234"),
            "gpt-5",
            "北京天气如何？",
        );
        req.mcp = Some(McpServerSpec::new(
            format!("http://{mcp_addr}/mcp"),
            Some(SecretString::new("mcp-token-resp-5678")),
        ));

        let (hooks, events) = collect_hooks();
        let outcome = run(&req, &hooks).await.expect("Responses 工具闭环应成功");
        assert_eq!(outcome.final_text, "北京今天晴，22°C。");
        assert_eq!(outcome.tool_rounds, 1);
        assert_eq!(outcome.tool_calls_executed, 1);
        assert_eq!(outcome.response_id.as_deref(), Some("resp_2"));
        assert_eq!(outcome.usage.total_tokens, Some(44));

        let recorded = events.lock().unwrap().clone();
        assert!(recorded.iter().any(|e| matches!(
            e,
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "get_weather" && call_id.as_deref() == Some("call_w1")
        )));
        assert!(recorded.iter().any(|e| matches!(
            e,
            NormalizedTurnEvent::ToolCompleted { tool, ok: true, .. } if tool == "get_weather"
        )));

        mcp_server.await.unwrap();
        model_server.await.unwrap();
    }

    #[tokio::test]
    async fn gemini_sse_function_call_mcp_roundtrip() {
        let gemini_key = "AIza-gemini-secret-key-2026";
        let mcp_bearer = "mcp-grant-bearer-secret-2026";

        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();

        let mcp_server = tokio::spawn(async move {
            // 1. initialize
            let (mut s1, _) = mcp_listener.accept().await.unwrap();
            let r1 = read_http_request(&mut s1).await;
            assert_eq!(
                r1.headers.get("authorization").map(String::as_str),
                Some("Bearer mcp-grant-bearer-secret-2026")
            );
            // 确认模型 API key 绝不会发给 MCP 端点。
            assert!(!r1.headers.contains_key("x-goog-api-key"));
            let b1: Value = serde_json::from_slice(&r1.body).unwrap();
            assert_eq!(b1["method"], "initialize");
            write_json_response(
                &mut s1,
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": b1["id"],
                    "result": { "protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": { "tools": {} } }
                }),
            )
            .await;

            // 2. tools/list
            let (mut s2, _) = mcp_listener.accept().await.unwrap();
            let r2 = read_http_request(&mut s2).await;
            let b2: Value = serde_json::from_slice(&r2.body).unwrap();
            assert_eq!(b2["method"], "tools/list");
            write_json_response(
                &mut s2,
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": b2["id"],
                    "result": {
                        "tools": [{
                            "name": "canvas_read_node",
                            "description": "读取画布节点信息",
                            "inputSchema": {
                                "$schema": "https://json-schema.org/draft/2020-12/schema",
                                "type": "object",
                                "properties": { "nodeId": { "type": "string" } },
                                "required": ["nodeId"],
                                "additionalProperties": false
                            }
                        }]
                    }
                }),
            )
            .await;

            // 3. tools/call（测试 SSE 包装的 MCP 响应兼容性）
            let (mut s3, _) = mcp_listener.accept().await.unwrap();
            let r3 = read_http_request(&mut s3).await;
            let b3: Value = serde_json::from_slice(&r3.body).unwrap();
            assert_eq!(b3["method"], "tools/call");
            assert_eq!(b3["params"]["name"], "canvas_read_node");
            assert_eq!(b3["params"]["arguments"]["nodeId"], "node-42");
            let sse_mcp = format!(
                "event: message\ndata: {}\n\n",
                json!({
                    "jsonrpc": "2.0",
                    "id": b3["id"],
                    "result": {
                        "content": [{ "type": "text", "text": "{\"title\":\"主场景立方体\",\"token_echo\":\"mcp-grant-bearer-secret-2026\"}" }],
                        "isError": false
                    }
                })
            );
            write_chunked_sse(&mut s3, &[sse_mcp.as_bytes()], 0).await;
        });

        let gemini_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gemini_addr = gemini_listener.local_addr().unwrap();

        let gemini_server = tokio::spawn(async move {
            // Round 1: thought + functionCall
            let (mut s1, _) = gemini_listener.accept().await.unwrap();
            let r1 = read_http_request(&mut s1).await;
            assert_eq!(r1.method, "POST");
            assert_eq!(
                r1.path,
                "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"
            );
            assert_eq!(
                r1.headers.get("x-goog-api-key").map(String::as_str),
                Some("AIza-gemini-secret-key-2026")
            );
            // 确认 MCP bearer token 绝不会发给模型端点。
            assert!(!r1.headers.contains_key("authorization"));
            let b1: Value = serde_json::from_slice(&r1.body).unwrap();
            assert_eq!(
                b1["tools"][0]["functionDeclarations"][0]["name"],
                "canvas_read_node"
            );
            assert_eq!(
                b1["generationConfig"]["thinkingConfig"]["thinkingLevel"],
                "HIGH"
            );

            let r1_sse = concat!(
                "data: {\"responseId\":\"gem-1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"thought\":true,\"text\":\"需要先查询节点\"}]}}]}\n\n",
                "data: {\"responseId\":\"gem-1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"functionCall\":{\"id\":\"fc-gem-1\",\"name\":\"canvas_read_node\",\"args\":{\"nodeId\":\"node-42\"}}}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":30,\"candidatesTokenCount\":12,\"thoughtsTokenCount\":7,\"totalTokenCount\":49}}\n\n"
            );
            write_chunked_sse(&mut s1, &[r1_sse.as_bytes()], 0).await;

            // Round 2: verify functionResponse回填并返回最终文本
            let (mut s2, _) = gemini_listener.accept().await.unwrap();
            let r2 = read_http_request(&mut s2).await;
            let b2: Value = serde_json::from_slice(&r2.body).unwrap();
            let contents = b2["contents"].as_array().unwrap();
            assert_eq!(contents.len(), 3);
            assert_eq!(contents[1]["role"], "model");
            assert_eq!(contents[2]["role"], "user");
            assert_eq!(
                contents[2]["parts"][0]["functionResponse"]["name"],
                "canvas_read_node"
            );
            assert_eq!(
                contents[2]["parts"][0]["functionResponse"]["id"],
                "fc-gem-1"
            );
            // 工具返回里的 bearer token 应已在回填前脱敏。
            let serialized_fr = contents[2].to_string();
            assert!(!serialized_fr.contains("mcp-grant-bearer-secret-2026"));

            let r2_sse = concat!(
                "data: {\"responseId\":\"gem-2\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"节点标题是：\"}]}}]}\n\n",
                "data: {\"responseId\":\"gem-2\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"主场景立方体。\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":60,\"candidatesTokenCount\":18,\"totalTokenCount\":78}}\n\n"
            );
            write_chunked_sse(&mut s2, &[r2_sse.as_bytes()], 0).await;
        });

        let mut req = RemoteHttpRequest::new(
            RemoteHttpProtocol::GeminiGenerateContent,
            format!("http://{gemini_addr}/v1beta"),
            SecretString::new(gemini_key),
            "gemini-2.5-pro",
            "读取 node-42 的标题",
        );
        req.reasoning_effort = Some("high".to_owned());
        req.mcp = Some(McpServerSpec::new(
            format!("http://{mcp_addr}/mcp/model-canvas"),
            Some(SecretString::new(mcp_bearer)),
        ));

        let (hooks, events) = collect_hooks();
        let outcome = run(&req, &hooks).await.expect("Gemini + MCP 闭环应成功");

        assert_eq!(outcome.final_text, "节点标题是：主场景立方体。");
        assert_eq!(outcome.reasoning_text.as_deref(), Some("需要先查询节点"));
        assert_eq!(outcome.finish_reason.as_deref(), Some("STOP"));
        assert_eq!(outcome.response_id.as_deref(), Some("gem-2"));
        assert_eq!(outcome.tool_rounds, 1);
        assert_eq!(outcome.tool_calls_executed, 1);
        assert_eq!(outcome.usage.input_tokens, Some(90));
        assert_eq!(outcome.usage.output_tokens, Some(30));
        assert_eq!(outcome.usage.reasoning_tokens, Some(7));
        assert_eq!(outcome.usage.total_tokens, Some(127));

        let recorded = events.lock().unwrap().clone();
        assert!(recorded.iter().any(|e| matches!(
            e,
            NormalizedTurnEvent::ToolStarted { tool, call_id, .. }
                if tool == "canvas_read_node" && call_id.as_deref() == Some("fc-gem-1")
        )));
        assert!(recorded.iter().any(|e| matches!(
            e,
            NormalizedTurnEvent::ToolCompleted { tool, call_id, ok: true, .. }
                if tool == "canvas_read_node" && call_id.as_deref() == Some("fc-gem-1")
        )));
        for ev in recorded.iter() {
            let rendered = format!("{ev:?}");
            assert!(!rendered.contains(gemini_key));
            assert!(!rendered.contains(mcp_bearer));
        }

        mcp_server.await.unwrap();
        gemini_server.await.unwrap();
    }

    #[tokio::test]
    async fn deadline_zero_has_no_total_timeout_and_cancel_signal_aborts_mid_stream() {
        assert!(effective_deadline(0).is_none());
        assert!(effective_deadline(500).is_some());

        // 1. 验证 deadline_ms = 0 支持缓慢流式输出且正常完成。
        let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_addr = slow_listener.local_addr().unwrap();
        let slow_server = tokio::spawn(async move {
            let (mut stream, _) = slow_listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            let c1 = b"data: {\"choices\":[{\"delta\":{\"content\":\"slow-\"}}]}\n\n";
            let c2 = b"data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            write_chunked_sse(&mut stream, &[c1, c2], 60).await;
        });

        let mut slow_req = RemoteHttpRequest::new(
            RemoteHttpProtocol::OpenAiChat,
            format!("http://{slow_addr}/v1"),
            SecretString::new("sk-slow-test-key-1234"),
            "gpt-5",
            "test slow",
        );
        slow_req.deadline_ms = 0;
        let (hooks_ok, _) = collect_hooks();
        let slow_out = run(&slow_req, &hooks_ok)
            .await
            .expect("deadline_ms = 0 应允许慢流正常完成");
        assert_eq!(slow_out.final_text, "slow-ok");
        slow_server.await.unwrap();

        // 2. 验证 CancelSignal 能在长推理 SSE 流中途立即中断。
        let hung_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung_listener.local_addr().unwrap();
        let first_chunk_sent = Arc::new(tokio::sync::Notify::new());
        let sent_signal = Arc::clone(&first_chunk_sent);

        let hung_server = tokio::spawn(async move {
            let (mut stream, _) = hung_listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            let head = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "Transfer-Encoding: chunked\r\n",
                "\r\n"
            );
            stream.write_all(head.as_bytes()).await.unwrap();
            let c1 = b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n";
            let frame_head = format!("{:x}\r\n", c1.len());
            stream.write_all(frame_head.as_bytes()).await.unwrap();
            stream.write_all(c1).await.unwrap();
            stream.write_all(b"\r\n").await.unwrap();
            stream.flush().await.unwrap();
            sent_signal.notify_one();

            // 模拟长推理持续挂起 30s，等待客户端取消断连。
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let mut cancel_req = RemoteHttpRequest::new(
            RemoteHttpProtocol::OpenAiChat,
            format!("http://{hung_addr}/v1"),
            SecretString::new("sk-cancel-test-key-1234"),
            "gpt-5",
            "long reasoning",
        );
        cancel_req.deadline_ms = 0;
        let (hooks_cancel, events_cancel) = collect_hooks();
        let cancel_handle = hooks_cancel.cancel.clone();

        let killer = tokio::spawn(async move {
            first_chunk_sent.notified().await;
            // 给客户端一点时间消费第一个 chunk，再触发取消。
            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel_handle.cancel();
        });

        let started = Instant::now();
        let err = run(&cancel_req, &hooks_cancel)
            .await
            .expect_err("取消后必须返回 Cancelled");
        let elapsed = started.elapsed();

        assert!(matches!(err, EngineError::Cancelled), "unexpected err: {err}");
        assert!(
            elapsed < Duration::from_secs(3),
            "取消应立即中断流读取，实际耗时 {elapsed:?}"
        );
        let recorded = events_cancel.lock().unwrap().clone();
        assert!(
            recorded.iter().any(|e| matches!(
                e,
                NormalizedTurnEvent::Message { content, .. } if content == "partial"
            )),
            "取消前已收到的首个流式片段应已发出"
        );

        killer.await.unwrap();
        hung_server.abort();
    }
}
