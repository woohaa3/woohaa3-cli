//! `woohaa3-provider-v1` 插件协议 wire types。
//!
//! provider 插件是一个独立进程，通过 JSON-RPC over stdio 向 CLI 暴露能力：
//!
//! 1. `provider.manifest` —— 握手，返回 [`ProviderManifest`]；
//! 2. `provider.submit` —— 提交一次生成任务，参数为 [`ProviderSubmitRequest`]，
//!    返回 [`ProviderSubmitResult`]；
//! 3. `provider.status` —— 轮询任务状态，返回 [`ProviderStatusResult`]，
//!    其中通过 [`ProviderArtifactRef`] 引用产出的文件。
//!
//! 所有结构对未知字段宽容（不使用 `deny_unknown_fields`），以便主仓与插件可以
//! 独立演进小版本。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ProtocolError;
use crate::execution::{TurnKind, TurnStatus};
use crate::jsonrpc::{JsonRpcRequest, RequestId};

/// 本模块实现的 provider 协议版本标识。
pub const PROVIDER_PROTOCOL_V1: &str = "woohaa3-provider-v1";

/// `provider.manifest` 方法名。
pub const METHOD_MANIFEST: &str = "provider.manifest";
/// `provider.submit` 方法名。
pub const METHOD_SUBMIT: &str = "provider.submit";
/// `provider.status` 方法名。
pub const METHOD_STATUS: &str = "provider.status";

/// provider 握手清单：声明协议版本、插件身份与可用模型。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderManifest {
    /// 协议版本，正常为 [`PROVIDER_PROTOCOL_V1`]。
    pub protocol: String,
    /// 插件名（稳定标识符）。
    pub name: String,
    /// 插件版本（semver 字符串）。
    pub version: String,
    /// 可选的人类可读描述。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// 插件暴露的模型列表。
    #[serde(default)]
    pub models: Vec<ProviderModelDesc>,
    /// 可选的能力标签，例如 `image-generation`、`streaming`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    /// Provider configuration schema, expressed as JSON Schema.
    #[serde(default)]
    pub config_schema: Value,
}

impl ProviderManifest {
    /// 以 [`PROVIDER_PROTOCOL_V1`] 为协议版本构造 manifest。
    pub fn new(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            protocol: PROVIDER_PROTOCOL_V1.to_owned(),
            name: name.into(),
            version: version.into(),
            description: None,
            models: Vec::new(),
            capabilities: Vec::new(),
            config_schema: Value::Null,
        }
    }

    /// 追加一个模型（builder 风格）。
    #[must_use]
    pub fn with_model(mut self, model: ProviderModelDesc) -> Self {
        self.models.push(model);
        self
    }

    /// 校验协议版本与必要字段。
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol != PROVIDER_PROTOCOL_V1 {
            return Err(ProtocolError::UnsupportedProviderProtocol(
                self.protocol.clone(),
            ));
        }
        if self.name.trim().is_empty() || self.version.trim().is_empty() {
            return Err(ProtocolError::MissingProviderIdentity);
        }
        Ok(())
    }
}

/// provider 暴露的单个模型描述。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderModelDesc {
    /// 模型 id（调用 [`ProviderSubmitRequest::model`] 时使用）。
    pub id: String,
    /// 展示名。
    pub display_name: String,
    /// 可选描述。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// 支持的输入 / 输出模态，例如 `text`、`image`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modalities: Vec<String>,
    /// 可选的最大上下文 token 数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_context_tokens: Option<u64>,
}

impl ProviderModelDesc {
    /// 构造仅含 id 与展示名的模型描述。
    pub fn new(id: impl Into<String>, display_name: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            display_name: display_name.into(),
            description: None,
            modalities: Vec::new(),
            max_context_tokens: None,
        }
    }

    /// 设置最大上下文 token 数（builder 风格）。
    #[must_use]
    pub fn with_tokens(mut self, max_context_tokens: u64) -> Self {
        self.max_context_tokens = Some(max_context_tokens);
        self
    }
}

/// `provider.submit` 请求参数。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderSubmitRequest {
    /// 目标模型 id。
    pub model: String,
    /// turn 类型（agent 或 generation）。
    pub kind: TurnKind,
    /// 结构化输入（prompt 及 provider 自定义字段）。
    pub input: Value,
    /// 可选的请求方 session id。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// 可选的请求方 turn id（provider 应尽量沿用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// 可选的幂等键，供 provider 去重。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

impl ProviderSubmitRequest {
    /// 构造提交请求。
    pub fn new(model: impl Into<String>, kind: TurnKind, input: Value) -> Self {
        Self {
            model: model.into(),
            kind,
            input,
            session_id: None,
            turn_id: None,
            idempotency_key: None,
        }
    }

    /// 序列化为 JSON-RPC params。
    pub fn to_params(&self) -> Result<Value, ProtocolError> {
        Ok(serde_json::to_value(self)?)
    }

    /// 构造 `provider.submit` JSON-RPC 请求。
    pub fn into_rpc_request(
        self,
        id: impl Into<RequestId>,
    ) -> Result<JsonRpcRequest, ProtocolError> {
        Ok(JsonRpcRequest::new(id, METHOD_SUBMIT).with_params(serde_json::to_value(self)?))
    }
}

/// `provider.submit` 的返回结果（受理回执）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderSubmitResult {
    /// provider 分配的 turn id（若请求带 turn_id 则通常沿用）。
    pub turn_id: String,
    /// 受理后的初始状态；通常为 [`TurnStatus::Queued`]。
    pub status: TurnStatus,
}

impl ProviderSubmitResult {
    /// 构造受理回执。
    pub fn new(turn_id: impl Into<String>, status: TurnStatus) -> Self {
        Self {
            turn_id: turn_id.into(),
            status,
        }
    }

    /// 从 JSON-RPC params / result 反序列化。
    pub fn from_params(value: Value) -> Result<Self, ProtocolError> {
        Ok(serde_json::from_value(value)?)
    }
}

/// `provider.status` 的返回结果。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProviderStatusResult {
    /// turn id。
    pub turn_id: String,
    /// 当前状态。
    pub status: TurnStatus,
    /// 已物化 / 可见的产物引用。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ProviderArtifactRef>,
    /// 失败原因（当 `status == Failed` 时）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 可选的人类可读进度信息。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl ProviderStatusResult {
    /// 构造状态结果（无产物、无错误）。
    pub fn new(turn_id: impl Into<String>, status: TurnStatus) -> Self {
        Self {
            turn_id: turn_id.into(),
            status,
            artifacts: Vec::new(),
            error: None,
            message: None,
        }
    }

    /// 从 JSON-RPC params / result 反序列化。
    pub fn from_params(value: Value) -> Result<Self, ProtocolError> {
        Ok(serde_json::from_value(value)?)
    }
}

/// provider 产出的单个文件引用。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderArtifactRef {
    /// 相对于 provider 工作目录（或产物根）的路径。
    pub path: String,
    /// MIME 类型，例如 `image/png`。
    pub media_type: String,
    /// 字节数。
    pub size: u64,
    /// 内容校验和，建议形如 `sha256:<hex>`。
    pub checksum: String,
}

impl ProviderArtifactRef {
    /// 构造产物引用。
    pub fn new(
        path: impl Into<String>,
        media_type: impl Into<String>,
        size: u64,
        checksum: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            media_type: media_type.into(),
            size,
            checksum: checksum.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn manifest_round_trips_with_protocol_tag_and_validation() {
        let manifest = ProviderManifest::new("woohaa3-image", "0.1.0")
            .with_model(ProviderModelDesc::new("flux", "FLUX.1").with_tokens(4096));
        manifest.validate().expect("valid manifest");

        let encoded = serde_json::to_string(&manifest).unwrap();
        let decoded: ProviderManifest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, manifest);
        assert_eq!(decoded.protocol, PROVIDER_PROTOCOL_V1);

        let mut bad = manifest.clone();
        bad.protocol = "woohaa3-provider-v9".to_owned();
        assert!(matches!(
            bad.validate(),
            Err(ProtocolError::UnsupportedProviderProtocol(_))
        ));
    }

    #[test]
    fn artifact_ref_uses_expected_wire_field_names() {
        let artifact = ProviderArtifactRef::new("out/a.png", "image/png", 2048, "sha256:deadbeef");
        let value = serde_json::to_value(&artifact).unwrap();
        assert_eq!(value["path"], json!("out/a.png"));
        assert_eq!(value["media_type"], json!("image/png"));
        assert_eq!(value["size"], json!(2048));
        assert_eq!(value["checksum"], json!("sha256:deadbeef"));
    }

    #[test]
    fn submit_request_becomes_json_rpc_request() {
        let request =
            ProviderSubmitRequest::new("flux", TurnKind::Generation, json!({"prompt": "hi"}))
                .into_rpc_request(11)
                .unwrap();
        assert_eq!(request.method, METHOD_SUBMIT);
        assert_eq!(request.params.as_ref().unwrap()["model"], json!("flux"));
        assert_eq!(
            request.params.as_ref().unwrap()["kind"],
            json!("generation")
        );
    }

    #[test]
    fn submit_result_parses_from_params() {
        let result =
            ProviderSubmitResult::from_params(json!({"turn_id": "t-1", "status": "queued"}))
                .unwrap();
        assert_eq!(result.turn_id, "t-1");
        assert_eq!(result.status, TurnStatus::Queued);
    }

    #[test]
    fn status_result_carries_artifacts_and_unknown_status() {
        let status = ProviderStatusResult::from_params(json!({
            "turn_id": "t-2",
            "status": "some-new-state",
            "artifacts": [
                {"path": "a.bin", "media_type": "application/octet-stream", "size": 1, "checksum": "sha256:x"}
            ]
        }))
        .unwrap();
        assert_eq!(status.status, TurnStatus::Unknown);
        assert_eq!(status.artifacts.len(), 1);
        assert_eq!(status.artifacts[0].size, 1);
        assert!(status.error.is_none());
    }
}
