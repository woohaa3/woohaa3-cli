//! 执行 / turn / 事件游标的 wire types。
//!
//! 这一层描述"一次 turn 的生命周期"以及从内核流向主仓的事件信封。所有字段命名
//! 与主仓账本（Rollout JSONL / SQLite 索引）保持一致。
//!
//! 引擎接入类型（[`EngineKind`]、[`EngineEndpointConfig`]、[`WorkspaceRunSpec`]、
//! [`NormalizedTurnEvent`]）同样只描述 wire 形状。`api_key` 与 MCP `bearer_token`
//! 允许从外部请求反序列化进内存，但 [`Serialize`] 与 [`Debug`] 一律脱敏，避免
//! 凭据落入账本、配置落盘或诊断日志。

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::ProtocolError;

/// turn 的类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnKind {
    /// 代理（多步工具调用）turn。
    Agent,
    /// 纯生成（单次补全）turn。
    Generation,
}

impl TurnKind {
    /// wire 上的字符串表示。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Generation => "generation",
        }
    }
}

impl fmt::Display for TurnKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// turn 的状态机状态。
///
/// 该枚举对未知取值前向兼容：反序列化时任何无法识别的字符串都会降级为
/// [`TurnStatus::Unknown`]，而不会让整条事件流解码失败。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum TurnStatus {
    /// 已入队，等待执行。
    Queued,
    /// 正在执行。
    Running,
    /// 正在物化产物（写盘 / 上传）。
    Materializing,
    /// 成功结束。
    Succeeded,
    /// 失败结束。
    Failed,
    /// 被取消。
    Cancelled,
    /// 未知状态（来自更新版本的对端）。
    #[default]
    Unknown,
}

impl TurnStatus {
    /// wire 上的字符串表示。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Materializing => "materializing",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    /// 从 wire 字符串解析，未知值降级为 [`TurnStatus::Unknown`]。
    pub fn from_wire(raw: &str) -> Self {
        match raw {
            "queued" => Self::Queued,
            "running" => Self::Running,
            "materializing" => Self::Materializing,
            "succeeded" => Self::Succeeded,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            _ => Self::Unknown,
        }
    }

    /// 是否为终态（不会再变化）。
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Cancelled)
    }

    /// 是否处于活动（未结束）状态。
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Queued | Self::Running | Self::Materializing)
    }
}

impl Serialize for TurnStatus {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TurnStatus {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&raw))
    }
}

impl fmt::Display for TurnStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 事件信封：内核按单调递增 [`EventEnvelope::cursor`] 产出的一条账本事件。
///
/// # 与 `woohaa3-kernel` 的兼容性
///
/// `woohaa3-kernel` 目前以结构体字面量构造本类型：
///
/// ```ignore
/// EventEnvelope {
///     session_id, turn_id, cursor, boot_id, event_type,
///     payload_json: payload_json.into(),
/// }
/// ```
///
/// 因此这里**必须**保留 `payload_json: String` 字段，不能把 payload 改成
/// `serde_json::Value`，否则内核无法编译。需要结构化 payload 的调用方可以使用
/// [`EventEnvelope::payload`] / [`EventEnvelope::with_payload_value`]，或在跨版本
/// 边界使用携带 `executable_identity` 与结构化 `payload` 的 [`EventEnvelopeV2`]。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// 会话 id。
    pub session_id: String,
    /// turn id。
    pub turn_id: String,
    /// 会话内的单调递增游标。
    pub cursor: u64,
    /// 产生该事件的进程 boot id，用于 fencing 与去重。
    pub boot_id: String,
    /// 事件类型，例如 `accepted` / `completed`。
    pub event_type: String,
    /// 事件的原始 JSON payload（已序列化的 JSON 文本）。
    pub payload_json: String,
}

impl EventEnvelope {
    /// 按内核语义构造事件信封。
    pub fn new(
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        cursor: u64,
        boot_id: impl Into<String>,
        event_type: impl Into<String>,
        payload_json: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            cursor,
            boot_id: boot_id.into(),
            event_type: event_type.into(),
            payload_json: payload_json.into(),
        }
    }

    /// 把 `payload_json` 解析为 [`serde_json::Value`]。
    pub fn payload(&self) -> Result<Value, ProtocolError> {
        serde_json::from_str(&self.payload_json).map_err(ProtocolError::InvalidEventPayload)
    }

    /// 用结构化 JSON 覆盖 payload。
    pub fn set_payload_value(&mut self, payload: &Value) -> Result<(), ProtocolError> {
        self.payload_json = serde_json::to_string(payload)?;
        Ok(())
    }

    /// 用结构化 JSON 覆盖 payload（builder 风格）。
    pub fn with_payload_value(mut self, payload: Value) -> Result<Self, ProtocolError> {
        self.set_payload_value(&payload)?;
        Ok(self)
    }

    /// 编码为一行 JSONL（不含行尾换行符）。
    pub fn to_jsonl(&self) -> Result<String, ProtocolError> {
        crate::jsonrpc::encode_jsonl_line(self)
    }

    /// 从一行 JSONL 解码。
    pub fn from_jsonl(line: &str) -> Result<Self, ProtocolError> {
        crate::jsonrpc::decode_jsonl_line(line)
    }
}

/// 完整版事件信封（v2 wire shape）。
///
/// 在 [`EventEnvelope`] 的基础上补齐了两块信息：
///
/// * `executable_identity` —— 产出该事件的可执行文件身份（路径 + 摘要），用于
///   主仓侧校验 CLI 二进制版本；
/// * `payload` —— 结构化 payload，而不是预先序列化的字符串。
///
/// 之所以单独建类型而不是直接扩展 [`EventEnvelope`]：`woohaa3-kernel` 仍以
/// 结构体字面量构造旧信封，新增必填字段会破坏其编译。两者之间可用
/// [`EventEnvelopeV2::from_envelope`] / [`EventEnvelopeV2::to_legacy_envelope`]
/// 互转。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelopeV2 {
    /// 会话 id。
    pub session_id: String,
    /// turn id。
    pub turn_id: String,
    /// 会话内的单调递增游标。
    pub cursor: u64,
    /// 产生该事件的进程 boot id。
    pub boot_id: String,
    /// 产出该事件的可执行文件身份。
    pub executable_identity: String,
    /// 事件类型。
    pub event_type: String,
    /// 结构化事件 payload。
    pub payload: Value,
}

impl EventEnvelopeV2 {
    /// 构造完整事件信封。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        cursor: u64,
        boot_id: impl Into<String>,
        executable_identity: impl Into<String>,
        event_type: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            cursor,
            boot_id: boot_id.into(),
            executable_identity: executable_identity.into(),
            event_type: event_type.into(),
            payload,
        }
    }

    /// 从旧信封 + 可执行文件身份升级为完整信封。
    pub fn from_envelope(
        envelope: &EventEnvelope,
        executable_identity: impl Into<String>,
    ) -> Result<Self, ProtocolError> {
        Ok(Self {
            session_id: envelope.session_id.clone(),
            turn_id: envelope.turn_id.clone(),
            cursor: envelope.cursor,
            boot_id: envelope.boot_id.clone(),
            executable_identity: executable_identity.into(),
            event_type: envelope.event_type.clone(),
            payload: envelope.payload()?,
        })
    }

    /// 降级为内核兼容信封；`executable_identity` 在旧形状中无处存放，会被丢弃。
    pub fn to_legacy_envelope(&self) -> Result<EventEnvelope, ProtocolError> {
        Ok(EventEnvelope::new(
            self.session_id.clone(),
            self.turn_id.clone(),
            self.cursor,
            self.boot_id.clone(),
            self.event_type.clone(),
            serde_json::to_string(&self.payload)?,
        ))
    }

    /// 编码为一行 JSONL（不含行尾换行符）。
    pub fn to_jsonl(&self) -> Result<String, ProtocolError> {
        crate::jsonrpc::encode_jsonl_line(self)
    }

    /// 从一行 JSONL 解码。
    pub fn from_jsonl(line: &str) -> Result<Self, ProtocolError> {
        crate::jsonrpc::decode_jsonl_line(line)
    }
}

/// 外部传入的目标 CLI 引擎。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    /// OpenAI Codex CLI。
    Codex,
    /// Anthropic Claude Code CLI。
    Claude,
    /// DeepSeek `dsh` CLI。
    Dsh,
    /// OpenCode CLI。
    Opencode,
}

impl EngineKind {
    /// wire 上的字符串表示。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::Claude => "claude",
            Self::Dsh => "dsh",
            Self::Opencode => "opencode",
        }
    }

    /// 从 wire 字符串解析；未知值返回 [`None`]。
    pub fn from_wire(s: &str) -> Option<Self> {
        match s {
            "codex" => Some(Self::Codex),
            "claude" => Some(Self::Claude),
            "dsh" => Some(Self::Dsh),
            "opencode" => Some(Self::Opencode),
            _ => None,
        }
    }
}

impl fmt::Display for EngineKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EngineKind {
    type Err = ParseEngineKindError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_wire(s).ok_or_else(|| ParseEngineKindError(s.to_owned()))
    }
}

/// [`EngineKind::from_str`] 遇到未知引擎时的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("未知引擎 `{0}`，期望 codex、claude、dsh 或 opencode")]
pub struct ParseEngineKindError(pub String);

/// Codex 等引擎使用的上游 wire API。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WireApi {
    /// OpenAI Responses API。默认值。
    #[default]
    Responses,
    /// OpenAI Chat Completions API。
    Chat,
}

impl WireApi {
    /// wire 上的字符串表示。
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Responses => "responses",
            Self::Chat => "chat",
        }
    }
}

impl fmt::Display for WireApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WireApi {
    type Err = ParseWireApiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "responses" => Ok(Self::Responses),
            "chat" => Ok(Self::Chat),
            other => Err(ParseWireApiError(other.to_owned())),
        }
    }
}

/// [`WireApi::from_str`] 遇到未知 wire API 时的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("未知 wire API `{0}`，期望 responses 或 chat")]
pub struct ParseWireApiError(pub String);

/// 宿主透传的可选 MCP 端点。
///
/// `bearer_token` 可以从外部 JSON-RPC 请求反序列化进内存，但序列化时永远省略，
/// [`Debug`] 也只打印 `Some("[REDACTED]")`。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpEndpointConfig {
    /// MCP server 名称。
    pub name: String,
    /// MCP server URL。
    pub url: String,
    /// 可选 bearer token。只接受反序列化，禁止再序列化出去。
    #[serde(default, skip_serializing)]
    pub bearer_token: Option<String>,
}

impl fmt::Debug for McpEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bearer_token = self.bearer_token.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("McpEndpointConfig")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("bearer_token", &bearer_token)
            .finish()
    }
}

/// 外部模型端点。`api_key` 只存在于内存中的反序列化结果里。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEndpointConfig {
    /// 上游 base URL。
    pub base_url: String,
    /// 模型名。
    pub model: String,
    /// API key。允许从请求反序列化，但 [`Serialize`] 永远跳过。
    #[serde(default, skip_serializing)]
    pub api_key: String,
    /// 上游 wire API，缺省为 [`WireApi::Responses`]。
    #[serde(default)]
    pub wire_api: WireApi,
    /// 可选推理强度。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_effort: Option<String>,
    /// 可选 MCP 端点。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpEndpointConfig>,
}

impl fmt::Debug for EngineEndpointConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineEndpointConfig")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field("wire_api", &self.wire_api)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("mcp", &self.mcp)
            .finish()
    }
}

fn default_auto_install() -> bool {
    true
}

/// 引擎安装选项。缺省自动安装。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineInstallOptions {
    /// 未安装时是否自动安装。缺省 `true`。
    #[serde(default = "default_auto_install")]
    pub auto_install: bool,
    /// 显式 lockfile 路径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock_path: Option<String>,
    /// 包缓存目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_dir: Option<String>,
    /// 已有引擎二进制路径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_bin: Option<String>,
    /// 已有 Node 二进制路径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_bin: Option<String>,
}

impl Default for EngineInstallOptions {
    fn default() -> Self {
        Self {
            auto_install: default_auto_install(),
            lock_path: None,
            pkg_dir: None,
            engine_bin: None,
            node_bin: None,
        }
    }
}

/// 一次引擎运行要挂载的 workspace 身份。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WorkspaceRunSpec {
    /// workspace 根目录。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    /// owner。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// canvas id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canvas_id: Option<String>,
    /// 请求 id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// run key。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_key: Option<String>,
    /// 角色。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// 允许的工具范围。
    #[serde(default)]
    pub tool_scope: Vec<String>,
    /// workspace generation。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// 已准备 workspace 的摘要。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared_hash: Option<String>,
    /// turn socket 路径。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_socket: Option<String>,
}

/// 各引擎 CLI 输出投影后的统一流式事件。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum NormalizedTurnEvent {
    /// 一条角色消息。
    Message {
        /// 消息角色。
        role: String,
        /// 消息正文。
        content: String,
        /// 可选投递方式。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<String>,
        /// 可选流 id。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_id: Option<String>,
    },
    /// 阶段进度。
    Stage {
        /// 阶段名。
        stage: String,
        /// 可选详情。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// 可选摘要。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    /// 工具调用开始。
    ToolStarted {
        /// 工具名。
        tool: String,
        /// 可选调用 id。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// 可选摘要。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    /// 工具调用结束。
    ToolCompleted {
        /// 工具名。
        tool: String,
        /// 可选调用 id。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        /// 是否成功。
        ok: bool,
        /// 可选摘要。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
    },
    /// turn 成功结束。
    Completed {
        /// 可选最终文本。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        final_text: Option<String>,
        /// 可选原生会话 id。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        native_session_id: Option<String>,
        /// 可选退出码。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    /// turn 失败。
    Failed {
        /// 稳定错误码。
        code: String,
        /// 人类可读错误信息。
        message: String,
    },
    /// turn 被取消。
    Cancelled {
        /// 可选取消原因。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl NormalizedTurnEvent {
    /// 事件类型标签，与内部 tagged serde 的 `type` 字段一致。
    pub const fn event_type(&self) -> &'static str {
        match self {
            Self::Message { .. } => "message",
            Self::Stage { .. } => "stage",
            Self::ToolStarted { .. } => "tool-started",
            Self::ToolCompleted { .. } => "tool-completed",
            Self::Completed { .. } => "completed",
            Self::Failed { .. } => "failed",
            Self::Cancelled { .. } => "cancelled",
        }
    }

    /// 序列化为带 `type` 标签的 JSON 文本。
    pub fn to_payload_json(&self) -> Result<String, ProtocolError> {
        Ok(serde_json::to_string(self)?)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn turn_kind_uses_snake_case() {
        assert_eq!(
            serde_json::to_value(TurnKind::Agent).unwrap(),
            json!("agent")
        );
        assert_eq!(
            serde_json::to_value(TurnKind::Generation).unwrap(),
            json!("generation")
        );
        assert_eq!(TurnKind::Agent.as_str(), "agent");
    }

    #[test]
    fn turn_status_round_trips_and_maps_unknown() {
        for status in [
            TurnStatus::Queued,
            TurnStatus::Running,
            TurnStatus::Materializing,
            TurnStatus::Succeeded,
            TurnStatus::Failed,
            TurnStatus::Cancelled,
            TurnStatus::Unknown,
        ] {
            let encoded = serde_json::to_string(&status).unwrap();
            let decoded: TurnStatus = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, status);
        }
        assert_eq!(TurnStatus::from_wire("queued"), TurnStatus::Queued);
        assert_eq!(
            serde_json::from_str::<TurnStatus>("\"from-the-future\"").unwrap(),
            TurnStatus::Unknown
        );
    }

    #[test]
    fn turn_status_terminal_and_active_classification() {
        assert!(TurnStatus::Succeeded.is_terminal());
        assert!(TurnStatus::Failed.is_terminal());
        assert!(TurnStatus::Cancelled.is_terminal());
        assert!(TurnStatus::Queued.is_active());
        assert!(TurnStatus::Running.is_active());
        assert!(TurnStatus::Materializing.is_active());
        assert!(!TurnStatus::Unknown.is_terminal());
        assert!(!TurnStatus::Unknown.is_active());
    }

    /// 锁定与 `woohaa3-kernel::RuntimeKernel::next_event` 一致的字面量构造方式。
    #[test]
    fn kernel_style_struct_literal_still_compiles_and_works() {
        let envelope = EventEnvelope {
            session_id: "s-1".to_owned(),
            turn_id: "t-1".to_owned(),
            cursor: 1,
            boot_id: "boot-1".to_owned(),
            event_type: "accepted".to_owned(),
            payload_json: "{}".to_owned(),
        };
        assert_eq!(envelope.cursor, 1);
        assert_eq!(envelope.payload().unwrap(), json!({}));
    }

    #[test]
    fn payload_helpers_convert_between_string_and_value() {
        let mut envelope = EventEnvelope::new("s", "t", 3, "boot", "completed", "{}");
        envelope
            .set_payload_value(&json!({"answer": 42}))
            .expect("set payload");
        assert_eq!(envelope.payload().unwrap(), json!({"answer": 42}));

        let built = EventEnvelope::new("s", "t", 4, "boot", "completed", "null")
            .with_payload_value(json!([1, 2]))
            .unwrap();
        assert_eq!(built.payload().unwrap(), json!([1, 2]));
    }

    #[test]
    fn invalid_event_payload_is_reported() {
        let envelope = EventEnvelope::new("s", "t", 1, "boot", "accepted", "{not json");
        assert!(matches!(
            envelope.payload(),
            Err(ProtocolError::InvalidEventPayload(_))
        ));
    }

    #[test]
    fn envelope_round_trips_through_jsonl() {
        let envelope = EventEnvelope::new("s", "t", 9, "boot", "accepted", "{\"a\":1}");
        let line = envelope.to_jsonl().unwrap();
        assert_eq!(
            EventEnvelope::from_jsonl(&format!("{line}\n")).unwrap(),
            envelope
        );
    }

    #[test]
    fn envelope_v2_carries_executable_identity_and_structured_payload() {
        let v2 = EventEnvelopeV2::new(
            "s-1",
            "t-1",
            7,
            "boot-1",
            "/usr/local/bin/woohaa3-cli@sha256:abc",
            "completed",
            json!({"ok": true}),
        );
        let value = serde_json::to_value(&v2).unwrap();
        assert_eq!(
            value["executable_identity"],
            json!("/usr/local/bin/woohaa3-cli@sha256:abc")
        );
        assert_eq!(value["payload"], json!({"ok": true}));

        let decoded: EventEnvelopeV2 = serde_json::from_str(&v2.to_jsonl().unwrap()).unwrap();
        assert_eq!(decoded, v2);
    }

    #[test]
    fn envelope_v2_converts_to_and_from_legacy_envelope() {
        let legacy = EventEnvelope::new("s", "t", 2, "boot", "accepted", "{}");
        let v2 = EventEnvelopeV2::from_envelope(&legacy, "cli@sha256:abc").unwrap();
        assert_eq!(v2.executable_identity, "cli@sha256:abc");
        assert_eq!(v2.payload, json!({}));

        let back = v2.to_legacy_envelope().unwrap();
        assert_eq!(back, legacy);
    }

    #[test]
    fn engine_kind_and_wire_api_round_trip() {
        for kind in [
            EngineKind::Codex,
            EngineKind::Claude,
            EngineKind::Dsh,
            EngineKind::Opencode,
        ] {
            let encoded = serde_json::to_string(&kind).unwrap();
            assert_eq!(encoded, format!("\"{}\"", kind.as_str()));
            assert_eq!(kind.to_string(), kind.as_str());
            assert_eq!(serde_json::from_str::<EngineKind>(&encoded).unwrap(), kind);
            assert_eq!(EngineKind::from_wire(kind.as_str()), Some(kind));
            assert_eq!(kind.as_str().parse::<EngineKind>().unwrap(), kind);
        }
        assert_eq!(EngineKind::from_wire("gpt"), None);
        assert!("gpt".parse::<EngineKind>().is_err());

        assert_eq!(WireApi::default(), WireApi::Responses);
        for api in [WireApi::Responses, WireApi::Chat] {
            let encoded = serde_json::to_string(&api).unwrap();
            assert_eq!(encoded, format!("\"{}\"", api.as_str()));
            assert_eq!(api.to_string(), api.as_str());
            assert_eq!(serde_json::from_str::<WireApi>(&encoded).unwrap(), api);
            assert_eq!(api.as_str().parse::<WireApi>().unwrap(), api);
        }
        assert!("completions".parse::<WireApi>().is_err());
    }

    #[test]
    fn endpoint_secrets_never_appear_in_json_or_debug() {
        const API_KEY: &str = "sk-test-secret-do-not-leak";
        const BEARER: &str = "bearer-test-secret-do-not-leak";

        let inbound = json!({
            "base_url": "https://example.test/v1",
            "model": "gpt-test",
            "api_key": API_KEY,
            "wire_api": "chat",
            "reasoning_effort": "high",
            "mcp": {
                "name": "canvas",
                "url": "https://mcp.example.test",
                "bearer_token": BEARER
            }
        });
        let endpoint: EngineEndpointConfig = serde_json::from_value(inbound).unwrap();
        assert_eq!(endpoint.api_key, API_KEY);
        assert_eq!(
            endpoint
                .mcp
                .as_ref()
                .and_then(|mcp| mcp.bearer_token.as_deref()),
            Some(BEARER)
        );

        let encoded = serde_json::to_value(&endpoint).unwrap();
        let encoded_text = encoded.to_string();
        assert!(encoded.get("api_key").is_none());
        assert!(encoded["mcp"].get("bearer_token").is_none());
        assert!(!encoded_text.contains(API_KEY));
        assert!(!encoded_text.contains(BEARER));
        assert!(!encoded_text.contains("api_key"));
        assert!(!encoded_text.contains("bearer_token"));
        assert_eq!(encoded["wire_api"], json!("chat"));
        assert_eq!(encoded["reasoning_effort"], json!("high"));

        let mcp_text = serde_json::to_string(endpoint.mcp.as_ref().unwrap()).unwrap();
        assert!(!mcp_text.contains(BEARER));
        assert!(!mcp_text.contains("bearer_token"));

        let debug = format!("{endpoint:?}");
        let pretty = format!("{endpoint:#?}");
        for rendered in [&debug, &pretty] {
            assert!(!rendered.contains(API_KEY), "{rendered}");
            assert!(!rendered.contains(BEARER), "{rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
        assert!(debug.contains("api_key: \"[REDACTED]\""));
        assert!(debug.contains("bearer_token: Some(\"[REDACTED]\")"));
    }

    #[test]
    fn install_and_workspace_specs_apply_defaults() {
        let install: EngineInstallOptions = serde_json::from_str("{}").unwrap();
        assert_eq!(install, EngineInstallOptions::default());
        assert!(install.auto_install);
        assert_eq!(
            serde_json::to_value(&install).unwrap(),
            json!({"auto_install": true})
        );

        let workspace: WorkspaceRunSpec = serde_json::from_str("{}").unwrap();
        assert_eq!(workspace, WorkspaceRunSpec::default());
        assert!(workspace.tool_scope.is_empty());
        assert_eq!(
            serde_json::to_value(&WorkspaceRunSpec {
                root: Some("/canvas".to_owned()),
                tool_scope: vec!["bash".to_owned()],
                generation: Some(3),
                ..WorkspaceRunSpec::default()
            })
            .unwrap(),
            json!({"root": "/canvas", "tool_scope": ["bash"], "generation": 3})
        );
    }

    #[test]
    fn normalized_turn_events_serialize_and_report_type() {
        let events = [
            NormalizedTurnEvent::Message {
                role: "assistant".to_owned(),
                content: "hello".to_owned(),
                delivery: Some("final".to_owned()),
                stream_id: Some("s1".to_owned()),
            },
            NormalizedTurnEvent::Stage {
                stage: "prepare".to_owned(),
                detail: None,
                summary: Some("ready".to_owned()),
            },
            NormalizedTurnEvent::ToolStarted {
                tool: "bash".to_owned(),
                call_id: Some("c1".to_owned()),
                summary: None,
            },
            NormalizedTurnEvent::ToolCompleted {
                tool: "bash".to_owned(),
                call_id: None,
                ok: false,
                summary: Some("exit 1".to_owned()),
            },
            NormalizedTurnEvent::Completed {
                final_text: Some("done".to_owned()),
                native_session_id: None,
                exit_code: Some(0),
            },
            NormalizedTurnEvent::Failed {
                code: "engine_failed".to_owned(),
                message: "boom".to_owned(),
            },
            NormalizedTurnEvent::Cancelled { reason: None },
        ];

        for event in &events {
            let payload = event.to_payload_json().unwrap();
            let value: Value = serde_json::from_str(&payload).unwrap();
            assert_eq!(value["type"], json!(event.event_type()));
            let decoded: NormalizedTurnEvent = serde_json::from_str(&payload).unwrap();
            assert_eq!(&decoded, event);
        }

        assert_eq!(
            events[0].to_payload_json().unwrap(),
            r#"{"type":"message","role":"assistant","content":"hello","delivery":"final","stream_id":"s1"}"#
        );
        assert_eq!(
            NormalizedTurnEvent::Completed {
                final_text: None,
                native_session_id: None,
                exit_code: None,
            }
            .to_payload_json()
            .unwrap(),
            r#"{"type":"completed"}"#
        );
        assert_eq!(
            NormalizedTurnEvent::Cancelled { reason: None }.event_type(),
            "cancelled"
        );
        assert_eq!(events[2].event_type(), "tool-started");
        assert_eq!(events[3].event_type(), "tool-completed");
    }
}
