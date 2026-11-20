//! 执行 / turn / 事件游标的 wire types。
//!
//! 这一层描述"一次 turn 的生命周期"以及从内核流向主仓的事件信封。所有字段命名
//! 与主仓账本（Rollout JSONL / SQLite 索引）保持一致。
//!
//! 引擎接入类型（[`EngineKind`]、[`EngineEndpointConfig`]、[`WorkspaceRunSpec`]、
//! [`NormalizedTurnEvent`]）同样只描述 wire 形状。`api_key` 与 MCP `bearer_token`
//! 允许从外部请求反序列化进内存，但 [`Serialize`] 与 [`Debug`] 一律脱敏，避免
//! 凭据落入账本、配置落盘或诊断日志。

use std::collections::BTreeMap;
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

/// `identity.json` v2 的固定 schema 版本号。
pub const DAEMON_IDENTITY_SCHEMA_VERSION: u32 = 2;

/// Daemon 身份快照（`<state>/runtime/identity.json`，`schemaVersion = 2`）。
///
/// 序列化遵循 `camelCase` wire 规范（同时接受 `snake_case` 别名反序列化）。
/// `token` 允许经 `Serialize` / `Deserialize` 正常读写 `identity.json`，
/// 但在 [`fmt::Debug`] 输出中一律脱敏为 `"[REDACTED]"`。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DaemonIdentityV2 {
    /// 身份快照 schema 版本，固定为 [`DAEMON_IDENTITY_SCHEMA_VERSION`]（`2`）。
    #[serde(alias = "schema_version")]
    pub schema_version: u32,
    /// 工作区逻辑键。
    #[serde(alias = "workspace_key")]
    pub workspace_key: String,
    /// Daemon 进程 PID。
    pub pid: u32,
    /// IPC 端点路径（Unix Domain Socket 路径或 Windows Named Pipe 名称）。
    #[serde(alias = "socket_path")]
    pub socket_path: String,
    /// 认证令牌（通常为 32 字节随机 hex）；`Debug` 脱敏，`Serialize`/`Deserialize` 正常落盘。
    pub token: String,
    /// 启动时间戳（Unix 毫秒）。
    #[serde(alias = "started_at")]
    pub started_at: u64,
    /// 运行时语义版本号（例如 `0.1.0`）。
    #[serde(alias = "runtime_version")]
    pub runtime_version: String,
    /// 运行时构建标识（例如二进制 SHA-256 摘要，用于升级 drain 判定）。
    #[serde(default, alias = "runtime_build")]
    pub runtime_build: String,
    /// 当前 daemon 进程的唯一 boot id。
    #[serde(default, alias = "boot_id")]
    pub boot_id: String,
    /// 状态目录路径。
    #[serde(default, alias = "state_dir")]
    pub state_dir: String,
}

impl DaemonIdentityV2 {
    /// 构造 `schema_version = 2` 的身份快照。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        workspace_key: impl Into<String>,
        pid: u32,
        socket_path: impl Into<String>,
        token: impl Into<String>,
        started_at: u64,
        runtime_version: impl Into<String>,
        runtime_build: impl Into<String>,
        boot_id: impl Into<String>,
        state_dir: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: DAEMON_IDENTITY_SCHEMA_VERSION,
            workspace_key: workspace_key.into(),
            pid,
            socket_path: socket_path.into(),
            token: token.into(),
            started_at,
            runtime_version: runtime_version.into(),
            runtime_build: runtime_build.into(),
            boot_id: boot_id.into(),
            state_dir: state_dir.into(),
        }
    }

    /// 检查快照是否满足 v2 最小合法性约束（schema 版本、非空身份字段、有效 PID 与时间戳）。
    pub fn is_valid(&self) -> bool {
        self.schema_version == DAEMON_IDENTITY_SCHEMA_VERSION
            && !self.workspace_key.trim().is_empty()
            && self.pid > 0
            && !self.socket_path.trim().is_empty()
            && !self.token.trim().is_empty()
            && self.started_at > 0
            && !self.runtime_version.trim().is_empty()
    }
}

impl fmt::Debug for DaemonIdentityV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonIdentityV2")
            .field("schema_version", &self.schema_version)
            .field("workspace_key", &self.workspace_key)
            .field("pid", &self.pid)
            .field("socket_path", &self.socket_path)
            .field("token", &"[REDACTED]")
            .field("started_at", &self.started_at)
            .field("runtime_version", &self.runtime_version)
            .field("runtime_build", &self.runtime_build)
            .field("boot_id", &self.boot_id)
            .field("state_dir", &self.state_dir)
            .finish()
    }
}

/// Host Bridge 回调鉴权凭据（`token` / `workspace_key` / 可选 HMAC `hl1` `lease_id`）。
///
/// 允许正常序列化与反序列化用于本机 IPC 传输，但 [`fmt::Debug`] 对 `token` 脱敏。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBridgeAuth {
    /// Host Bridge 认证令牌。
    pub token: String,
    /// 工作区逻辑键。
    #[serde(alias = "workspaceKey")]
    pub workspace_key: String,
    /// 可选宿主签发的 HMAC `hl1` 回合租约 id。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "leaseId")]
    pub lease_id: Option<String>,
}

impl HostBridgeAuth {
    /// 构造 Host Bridge 鉴权信息。
    pub fn new(
        token: impl Into<String>,
        workspace_key: impl Into<String>,
        lease_id: Option<String>,
    ) -> Self {
        Self {
            token: token.into(),
            workspace_key: workspace_key.into(),
            lease_id,
        }
    }
}

impl fmt::Debug for HostBridgeAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBridgeAuth")
            .field("token", &"[REDACTED]")
            .field("workspace_key", &self.workspace_key)
            .field("lease_id", &self.lease_id)
            .finish()
    }
}

/// `turn.adopt` RPC 请求参数（基于 SQLite CAS 租约接管在途回合）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnAdoptParams {
    /// 目标回合 id。
    #[serde(alias = "turnId")]
    pub turn_id: String,
    /// 接管者唯一标识（例如宿主实例 id）。
    #[serde(alias = "ownerId")]
    pub owner_id: String,
    /// 租约有效期（毫秒）；缺省由 daemon 采用默认 TTL。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "ttlMs")]
    pub ttl_ms: Option<u64>,
}

/// `turn.adopt` RPC 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnAdoptResult {
    /// 本次调用是否成功获得或续约了接管租约。
    pub adopted: bool,
    /// 目标回合 id。
    #[serde(alias = "turnId")]
    pub turn_id: String,
    /// 当前持有租约的 owner id（抢占失败时可用于诊断当前持有者）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "ownerId")]
    pub owner_id: Option<String>,
    /// 当前租约截止时间戳（Unix 毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "leaseUntilMs")]
    pub lease_until_ms: Option<u64>,
    /// 回合当前状态（若存在）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TurnStatus>,
    /// 回合最新持久化事件游标（若存在）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "lastCursor")]
    pub last_cursor: Option<u64>,
}

/// `turn.drain` RPC 请求参数（等待单个或全部在途回合排空）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnDrainParams {
    /// 可选目标回合 id；省略时排空全部在途回合。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "turnId")]
    pub turn_id: Option<String>,
    /// 可选最长等待超时（毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "timeoutMs")]
    pub timeout_ms: Option<u64>,
}

/// `turn.drain` RPC 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnDrainResult {
    /// 是否已在超时前完成排空。
    pub drained: bool,
    /// 若按单回合排空，回传该回合 id。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "turnId")]
    pub turn_id: Option<String>,
    /// 若按单回合排空，回传该回合最新状态。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TurnStatus>,
    /// 返回时仍处于活跃状态的回合数量。
    #[serde(default, alias = "remainingActive")]
    pub remaining_active: usize,
}

/// `turn.list` RPC 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnListParams {
    /// 可选按会话 id 过滤。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "sessionId")]
    pub session_id: Option<String>,
    /// 可选按状态过滤。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TurnStatus>,
    /// 可选返回条数上限。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// `turn.list` 返回的单条回合摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnSummary {
    /// 回合 id。
    #[serde(alias = "turnId")]
    pub turn_id: String,
    /// 会话 id。
    #[serde(alias = "sessionId")]
    pub session_id: String,
    /// 回合类型。
    pub kind: TurnKind,
    /// 回合状态。
    pub status: TurnStatus,
    /// 创建或最近写入该回合的 daemon boot id。
    #[serde(alias = "bootId")]
    pub boot_id: String,
    /// 最近事件游标。
    #[serde(alias = "lastCursor")]
    pub last_cursor: u64,
    /// 可选已准备输入摘要哈希。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "preparedHash")]
    pub prepared_hash: Option<String>,
    /// 创建时间戳（Unix 毫秒）。
    #[serde(alias = "createdAt")]
    pub created_at: u64,
    /// 最近更新时间戳（Unix 毫秒）。
    #[serde(alias = "updatedAt")]
    pub updated_at: u64,
}

/// `turn.list` RPC 响应。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TurnListResult {
    /// 符合条件的回合列表。
    #[serde(default)]
    pub turns: Vec<TurnSummary>,
}

fn default_proc_kind() -> String {
    "stdio".to_owned()
}

/// `proc.ensure` RPC 请求参数（启动或复用受监管的本机长驻子进程）。
///
/// `env` 与 `http_headers` 可能包含短期凭据，因此 [`fmt::Debug`] 仅输出键名并脱敏值。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcEnsureParams {
    /// 可选显式进程 id；省略时由 daemon 基于 `(adapter_id, owner, connection_id)` 派生。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "processId")]
    pub process_id: Option<String>,
    /// 适配器标识（如 `opencode-server`、`codebuddy-server`）。
    #[serde(alias = "adapterId")]
    pub adapter_id: String,
    /// 归属者标识。
    pub owner: String,
    /// 连接标识。
    #[serde(alias = "connectionId")]
    pub connection_id: String,
    /// 可选触发请求 id。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "requestId")]
    pub request_id: Option<String>,
    /// 可选关联回合 id。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "turnId")]
    pub turn_id: Option<String>,
    /// 要启动的可执行文件。
    pub command: String,
    /// 命令行参数。
    #[serde(default)]
    pub args: Vec<String>,
    /// 子进程工作目录。
    pub cwd: String,
    /// 附加环境变量。
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// 传输模式（`"http"` 或 `"stdio"`）。
    #[serde(default = "default_proc_kind")]
    pub kind: String,
    /// HTTP 模式端口范围下界（含）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "portMin")]
    pub port_min: Option<u16>,
    /// HTTP 模式端口范围上界（含）。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "portMax")]
    pub port_max: Option<u16>,
    /// 可选 HTTP 请求头。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "httpHeaders")]
    pub http_headers: Option<BTreeMap<String, String>>,
}

impl fmt::Debug for ProcEnsureParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.keys().map(String::as_str).collect();
        let header_keys: Option<Vec<&str>> = self
            .http_headers
            .as_ref()
            .map(|headers| headers.keys().map(String::as_str).collect());
        f.debug_struct("ProcEnsureParams")
            .field("process_id", &self.process_id)
            .field("adapter_id", &self.adapter_id)
            .field("owner", &self.owner)
            .field("connection_id", &self.connection_id)
            .field("request_id", &self.request_id)
            .field("turn_id", &self.turn_id)
            .field("command", &self.command)
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("env_keys", &env_keys)
            .field("kind", &self.kind)
            .field("port_min", &self.port_min)
            .field("port_max", &self.port_max)
            .field("http_header_keys", &header_keys)
            .finish()
    }
}

/// 受监管进程记录视图（对应 `StateStore::processes` 及 `proc.*` 响应）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcRecordView {
    /// 进程稳定 id。
    #[serde(alias = "processId")]
    pub process_id: String,
    /// 关联回合 id。
    #[serde(alias = "turnId")]
    pub turn_id: String,
    /// 操作系统 PID。
    pub pid: i64,
    /// 操作系统进程组 PGID（Windows 上通常与 PID 一致或为 0）。
    pub pgid: i64,
    /// 启动该进程的 daemon boot id。
    #[serde(alias = "bootId")]
    pub boot_id: String,
    /// 启动时间戳（Unix 毫秒）。
    #[serde(alias = "startedAt")]
    pub started_at: u64,
    /// 当前状态（例如 `running`、`stopping`、`stopped`、`exited`、`unknown`）。
    pub status: String,
    /// 可选适配器标识。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "adapterId")]
    pub adapter_id: Option<String>,
    /// 可选归属者标识。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// 可选连接标识。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "connectionId")]
    pub connection_id: Option<String>,
    /// 可选传输模式（`http` / `stdio`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// HTTP 模式回环地址。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "loopbackUrl")]
    pub loopback_url: Option<String>,
    /// Stdio 模式本地端点路径。
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "stdioPath")]
    pub stdio_path: Option<String>,
}

/// `proc.query` RPC 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcQueryResult {
    /// 是否找到匹配进程记录。
    pub found: bool,
    /// 匹配到的进程视图。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcRecordView>,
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

    #[test]
    fn daemon_identity_v2_uses_camel_case_and_redacts_debug_token() {
        const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let identity = DaemonIdentityV2::new(
            "ws-main",
            4242,
            "/tmp/woohaa3/daemon.sock",
            TOKEN,
            1_730_000_000_000,
            "0.1.0",
            "sha256:deadbeef",
            "boot-1",
            "/tmp/woohaa3",
        );
        assert_eq!(identity.schema_version, DAEMON_IDENTITY_SCHEMA_VERSION);
        assert_eq!(identity.schema_version, 2);
        assert!(identity.is_valid());

        let value = serde_json::to_value(&identity).unwrap();
        assert_eq!(value["schemaVersion"], json!(2));
        assert_eq!(value["workspaceKey"], json!("ws-main"));
        assert_eq!(value["pid"], json!(4242));
        assert_eq!(value["socketPath"], json!("/tmp/woohaa3/daemon.sock"));
        assert_eq!(value["token"], json!(TOKEN));
        assert_eq!(value["startedAt"], json!(1_730_000_000_000_u64));
        assert_eq!(value["runtimeVersion"], json!("0.1.0"));
        assert_eq!(value["runtimeBuild"], json!("sha256:deadbeef"));
        assert_eq!(value["bootId"], json!("boot-1"));
        assert_eq!(value["stateDir"], json!("/tmp/woohaa3"));

        let decoded: DaemonIdentityV2 = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, identity);

        // 也接受 snake_case 别名反序列化
        let snake_decoded: DaemonIdentityV2 = serde_json::from_value(json!({
            "schema_version": 2,
            "workspace_key": "ws-snake",
            "pid": 100,
            "socket_path": "/tmp/s.sock",
            "token": TOKEN,
            "started_at": 12345,
            "runtime_version": "0.1.0"
        }))
        .unwrap();
        assert_eq!(snake_decoded.workspace_key, "ws-snake");
        assert!(snake_decoded.is_valid());

        // 缺少 schemaVersion 时拒绝反序列化
        let legacy = json!({
            "workspaceKey": "ws-main",
            "pid": 100,
            "socketPath": "/tmp/s.sock",
            "token": TOKEN,
            "startedAt": 12345,
            "runtimeVersion": "0.1.0"
        });
        assert!(serde_json::from_value::<DaemonIdentityV2>(legacy).is_err());

        // Debug 必须脱敏 token
        let debug = format!("{identity:?}");
        let pretty = format!("{identity:#?}");
        for rendered in [&debug, &pretty] {
            assert!(!rendered.contains(TOKEN), "{rendered}");
            assert!(rendered.contains("[REDACTED]"), "{rendered}");
        }
    }

    #[test]
    fn host_bridge_auth_round_trips_and_redacts_debug() {
        const TOKEN: &str = "host-bridge-secret-token";
        let auth = HostBridgeAuth::new(TOKEN, "ws-1", Some("hl1.sig".to_owned()));
        let value = serde_json::to_value(&auth).unwrap();
        assert_eq!(value["token"], json!(TOKEN));
        assert_eq!(value["workspace_key"], json!("ws-1"));
        assert_eq!(value["lease_id"], json!("hl1.sig"));

        let decoded: HostBridgeAuth = serde_json::from_value(value).unwrap();
        assert_eq!(decoded, auth);

        let camel: HostBridgeAuth = serde_json::from_value(json!({
            "token": TOKEN,
            "workspaceKey": "ws-1",
            "leaseId": "hl1.sig"
        }))
        .unwrap();
        assert_eq!(camel, auth);

        let debug = format!("{auth:?}");
        assert!(!debug.contains(TOKEN));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn turn_control_and_proc_rpc_types_round_trip() {
        let adopt_params: TurnAdoptParams = serde_json::from_value(json!({
            "turnId": "t-1",
            "ownerId": "host-a",
            "ttlMs": 15000
        }))
        .unwrap();
        assert_eq!(adopt_params.turn_id, "t-1");
        assert_eq!(adopt_params.owner_id, "host-a");
        assert_eq!(adopt_params.ttl_ms, Some(15000));

        let adopt_result = TurnAdoptResult {
            adopted: true,
            turn_id: "t-1".to_owned(),
            owner_id: Some("host-a".to_owned()),
            lease_until_ms: Some(25_000),
            status: Some(TurnStatus::Running),
            last_cursor: Some(7),
        };
        let encoded = serde_json::to_string(&adopt_result).unwrap();
        assert_eq!(
            serde_json::from_str::<TurnAdoptResult>(&encoded).unwrap(),
            adopt_result
        );

        let drain_params: TurnDrainParams = serde_json::from_str("{}").unwrap();
        assert_eq!(drain_params, TurnDrainParams::default());
        let drain_result = TurnDrainResult {
            drained: true,
            turn_id: Some("t-1".to_owned()),
            status: Some(TurnStatus::Succeeded),
            remaining_active: 0,
        };
        assert_eq!(
            serde_json::from_value::<TurnDrainResult>(serde_json::to_value(&drain_result).unwrap())
                .unwrap(),
            drain_result
        );

        let list_params: TurnListParams = serde_json::from_value(json!({
            "sessionId": "s-1",
            "status": "running",
            "limit": 20
        }))
        .unwrap();
        assert_eq!(list_params.session_id.as_deref(), Some("s-1"));
        assert_eq!(list_params.status, Some(TurnStatus::Running));
        assert_eq!(list_params.limit, Some(20));

        let list_result = TurnListResult {
            turns: vec![TurnSummary {
                turn_id: "t-1".to_owned(),
                session_id: "s-1".to_owned(),
                kind: TurnKind::Agent,
                status: TurnStatus::Running,
                boot_id: "boot-1".to_owned(),
                last_cursor: 3,
                prepared_hash: Some("sha256:abc".to_owned()),
                created_at: 100,
                updated_at: 200,
            }],
        };
        assert_eq!(
            serde_json::from_value::<TurnListResult>(serde_json::to_value(&list_result).unwrap())
                .unwrap(),
            list_result
        );

        let mut env = BTreeMap::new();
        env.insert("OPENCODE_SERVER_PASSWORD".to_owned(), "super-secret".to_owned());
        let proc_ensure = ProcEnsureParams {
            process_id: None,
            adapter_id: "opencode-server".to_owned(),
            owner: "owner-1".to_owned(),
            connection_id: "conn-1".to_owned(),
            request_id: Some("req-1".to_owned()),
            turn_id: Some("t-1".to_owned()),
            command: "opencode".to_owned(),
            args: vec!["serve".to_owned()],
            cwd: "/tmp/ws".to_owned(),
            env,
            kind: "http".to_owned(),
            port_min: Some(42_000),
            port_max: Some(42_100),
            http_headers: None,
        };
        let proc_debug = format!("{proc_ensure:?}");
        assert!(!proc_debug.contains("super-secret"));
        assert!(proc_debug.contains("OPENCODE_SERVER_PASSWORD"));
        assert_eq!(
            serde_json::from_value::<ProcEnsureParams>(serde_json::to_value(&proc_ensure).unwrap())
                .unwrap(),
            proc_ensure
        );

        let query_result = ProcQueryResult {
            found: true,
            process: Some(ProcRecordView {
                process_id: "proc-1".to_owned(),
                turn_id: "t-1".to_owned(),
                pid: 1234,
                pgid: 1234,
                boot_id: "boot-1".to_owned(),
                started_at: 1000,
                status: "running".to_owned(),
                adapter_id: Some("opencode-server".to_owned()),
                owner: Some("owner-1".to_owned()),
                connection_id: Some("conn-1".to_owned()),
                kind: Some("http".to_owned()),
                loopback_url: Some("http://127.0.0.1:42000".to_owned()),
                stdio_path: None,
            }),
        };
        assert_eq!(
            serde_json::from_value::<ProcQueryResult>(
                serde_json::to_value(&query_result).unwrap()
            )
            .unwrap(),
            query_result
        );
    }
}
