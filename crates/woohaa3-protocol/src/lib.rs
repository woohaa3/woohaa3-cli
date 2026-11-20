//! # woohaa3-protocol
//!
//! 主仓 ⇄ `woohaa3-cli` 共享协议定义的单一事实来源（single source of truth）。
//!
//! 本 crate 只承载 **wire types**（可序列化的数据形状）与极少量纯函数编解码逻辑，
//! 不包含任何 I/O、进程管理或业务状态，因此可以被主仓、CLI、provider host 等
//! 多方同时依赖而不引入循环依赖。
//!
//! 模块划分：
//!
//! * [`jsonrpc`] — JSON-RPC 2.0 wire types 与 JSONL（行分隔 JSON）编解码。
//! * [`execution`] — turn / 事件游标语义：`TurnKind`、`TurnStatus`、`EventEnvelope`，
//!   以及引擎接入 wire types（`EngineKind`、端点 / 安装 / workspace 规格、规范化事件）。
//! * [`provider`] — `woohaa3-provider-v1` 插件协议：manifest、submit、status、artifact。
//!
//! 所有对外类型都通过 `serde` 派生 `Serialize` / `Deserialize`，字段名即 wire
//! 字段名（`snake_case`），未知的枚举值在可容错处会降级为 `Unknown` 以保持前向兼容。

pub mod execution;
pub mod jsonrpc;
pub mod provider;

pub use execution::{
    DAEMON_IDENTITY_SCHEMA_VERSION, DaemonIdentityV2, EngineEndpointConfig, EngineInstallOptions,
    EngineKind, EventEnvelope, EventEnvelopeV2, HostBridgeAuth, McpEndpointConfig,
    NormalizedTurnEvent, ParseEngineKindError, ParseWireApiError, ProcEnsureParams,
    ProcQueryResult, ProcRecordView, TurnAdoptParams, TurnAdoptResult, TurnDrainParams,
    TurnDrainResult, TurnKind, TurnListParams, TurnListResult, TurnStatus, TurnSummary, WireApi,
    WorkspaceRunSpec,
};
pub use jsonrpc::{
    decode_jsonl_line, decode_message, encode_jsonl_line, JsonRpcError, JsonRpcMessage,
    JsonRpcRequest, JsonRpcResponse, RequestId, RpcErrorCode, JSONRPC_VERSION,
};
pub use provider::{
    ProviderArtifactRef, ProviderManifest, ProviderModelDesc, ProviderStatusResult,
    ProviderSubmitRequest, ProviderSubmitResult, PROVIDER_PROTOCOL_V1,
};

/// 协议层错误：序列化失败、非法 JSON-RPC 报文、非法事件 payload。
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// 底层 JSON 序列化 / 反序列化失败。
    #[error("JSON 编解码失败: {0}")]
    Json(#[from] serde_json::Error),

    /// `jsonrpc` 字段不是 `"2.0"`。
    #[error("非法 JSON-RPC 版本 `{0}`，期望 `{JSONRPC_VERSION}`")]
    InvalidJsonRpcVersion(String),

    /// JSON-RPC 方法名为空。
    #[error("JSON-RPC 方法名不能为空")]
    EmptyMethod,

    /// 响应必须且只能包含 `result` 或 `error` 之一。
    #[error("JSON-RPC 响应必须且只能包含 `result` 或 `error` 之一")]
    AmbiguousResponse,

    /// `EventEnvelope::payload_json` 不是合法 JSON。
    #[error("事件 payload 不是合法 JSON: {0}")]
    InvalidEventPayload(#[source] serde_json::Error),

    /// provider manifest 声明的协议版本不是 `woohaa3-provider-v1`。
    #[error("不支持的 provider 协议版本 `{0}`，期望 `{PROVIDER_PROTOCOL_V1}`")]
    UnsupportedProviderProtocol(String),

    /// provider manifest 缺少 name / version。
    #[error("provider manifest 缺少 name 或 version")]
    MissingProviderIdentity,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn re_exports_are_reachable() {
        // 保证每个模块的核心类型都从 crate 根可访问（供其它 crate 直接使用）。
        let _ = TurnKind::Agent;
        let _ = TurnStatus::Unknown;
        let _ = EngineKind::Codex;
        let _ = WireApi::Responses;
        let _ = NormalizedTurnEvent::Cancelled { reason: None };
        let _ = RpcErrorCode::PARSE_ERROR;
        let _ = RpcErrorCode::UNAUTHORIZED;
        let _ = RpcErrorCode::WORKSPACE_MISMATCH;
        let _ = RpcErrorCode::WORKSPACE_UNAVAILABLE;
        let _ = TurnDrainParams::default();
        let _ = TurnListParams::default();
        let _ = TurnListResult::default();
        let _ = HostBridgeAuth::new("t", "ws", None);
        assert_eq!(DAEMON_IDENTITY_SCHEMA_VERSION, 2);
        assert_eq!(JSONRPC_VERSION, "2.0");
        assert_eq!(PROVIDER_PROTOCOL_V1, "woohaa3-provider-v1");
    }
}
