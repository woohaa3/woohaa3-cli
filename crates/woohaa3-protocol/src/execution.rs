//! 执行 / turn / 事件游标的 wire types。
//!
//! 这一层描述"一次 turn 的生命周期"以及从内核流向主仓的事件信封。所有字段命名
//! 与主仓账本（Rollout JSONL / SQLite 索引）保持一致。

use std::fmt;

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
}
