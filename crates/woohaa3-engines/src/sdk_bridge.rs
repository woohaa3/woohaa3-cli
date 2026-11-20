//! `sdk-agent` Host Bridge 回调抽象与强类型契约。
//!
//! 本模块位于 `woohaa3-engines` 内，刻意不反向依赖 `woohaa3-cli`：
//! 上层（如 `woohaa3-cli` 中的 `HostBridgeClient`）只需实现 [`HostBridgeInvoker`]，
//! 即可通过 [`SdkAgentBridge`] 访问宿主侧的全部受控回调（凭据解析、原生绑定状态、
//! 连接探测/状态、工具授权签发/撤销、只读创作上下文）。
//!
//! 凭据纪律（对应 `docs/protocols/host-bridge-v1.md` §5.7 / §9）：
//! - [`ResolvedConnectionCredential`] 与 [`IssuedToolGrant`] 均不实现 [`serde::Serialize`]；
//! - [`SdkAgentBridge`]、[`ResolvedConnectionCredential`]、[`IssuedToolGrant`] 的 [`fmt::Debug`]
//!   对 `lease_id`、`api_key`、`bearer_token` 及自定义头的值一律脱敏输出 `[REDACTED]`。

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::sync::Arc;

use serde_json::{Map, Value, json};
use woohaa3_protocol::WireApi;

use crate::redact::SecretString;
use crate::{EngineError, EngineMcpConfig};

const REDACTED: &str = "[REDACTED]";
const HOST_LEASE_UNAVAILABLE_CODE: &str = "host-lease-unavailable";

/// Host Bridge 调用错误。
///
/// 保留宿主返回的稳定顶层错误码 [`Self::code`]；遵循 `host-bridge-v1.md` §6 语义，
/// 仅当 `code == Some("host-lease-unavailable")` 时 [`Self::retryable`] 为 `true`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BridgeInvokeError {
    /// 宿主领域错误码；缺失表示通道级或未知错误。
    pub code: Option<String>,
    /// 面向调用方的脱敏错误说明（不得包含明文凭据）。
    pub message: String,
    /// 是否可重试（仅 `host-lease-unavailable` 为 `true`）。
    pub retryable: bool,
}

impl BridgeInvokeError {
    /// 按可选领域错误码与消息构造错误。
    pub fn new(code: Option<String>, message: impl Into<String>) -> Self {
        let retryable = code.as_deref() == Some(HOST_LEASE_UNAVAILABLE_CODE);
        Self {
            code,
            message: message.into(),
            retryable,
        }
    }

    /// 构造带明确领域错误码的错误。
    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        let code = code.into();
        let retryable = code == HOST_LEASE_UNAVAILABLE_CODE;
        Self {
            code: Some(code),
            message: message.into(),
            retryable,
        }
    }

    /// 构造纯通道错误（无领域错误码，不可重试）。
    pub fn channel(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            retryable: false,
        }
    }

    /// 构造响应形状不符合契约时的协议错误。
    pub fn invalid_response(message: impl Into<String>) -> Self {
        Self::with_code("bridge-invalid-response", message)
    }

    /// 返回稳定错误码。
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }

    /// 是否可重试。
    pub fn is_retryable(&self) -> bool {
        self.retryable
    }
}

impl fmt::Display for BridgeInvokeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(code) = &self.code {
            write!(f, "[{code}] {}", self.message)
        } else {
            f.write_str(&self.message)
        }
    }
}

impl std::error::Error for BridgeInvokeError {}

impl From<BridgeInvokeError> for EngineError {
    fn from(err: BridgeInvokeError) -> Self {
        EngineError::Protocol(format!("host bridge 调用失败: {err}"))
    }
}

/// 异步 Host Bridge 调用抽象。
///
/// 由 `woohaa3-cli` 的 `HostBridgeClient` 或单元测试 mock 实现，
/// 避免 `woohaa3-engines` 反向依赖 `woohaa3-cli`。
pub trait HostBridgeInvoker: Send + Sync {
    /// 调用宿主桥方法并返回 `result` JSON 值。
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, BridgeInvokeError>> + Send;
}

impl<T: HostBridgeInvoker> HostBridgeInvoker for &T {
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, BridgeInvokeError>> + Send {
        (**self).call(method, params)
    }
}

impl<T: HostBridgeInvoker> HostBridgeInvoker for Arc<T> {
    fn call(
        &self,
        method: &str,
        params: Value,
    ) -> impl Future<Output = Result<Value, BridgeInvokeError>> + Send {
        (**self).call(method, params)
    }
}

/// 经 `connection.credential` 解析得到的模型连接凭据与协议元数据。
///
/// 不实现 [`serde::Serialize`]，[`fmt::Debug`] 对 `api_key` 与 `extra_headers` 的值严格脱敏。
#[derive(Clone)]
pub struct ResolvedConnectionCredential {
    /// 上游 base URL（若宿主未单独返回则可能为空串，由上层结合连接元数据补全）。
    pub base_url: String,
    /// 上游 API Key，只存于内存，需显式 [`SecretString::expose`]。
    pub api_key: SecretString,
    /// 目标模型名（宿主未指定时为空串）。
    pub model: String,
    /// 可选 OpenAI wire API（`responses` / `chat`）。
    pub wire_api: Option<WireApi>,
    /// 上游协议标识，例如 `"gemini"`、`"openai"`、`"responses"`、`"chat-completions"`、`"messages"`。
    pub protocol: String,
    /// 宿主下发的额外请求头。Debug 打印时值会被脱敏。
    pub extra_headers: BTreeMap<String, String>,
    /// 可选凭据代次（用于并发变更校验）。
    pub credential_epoch: Option<u64>,
}

impl fmt::Debug for ResolvedConnectionCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_headers: BTreeMap<&str, &str> = self
            .extra_headers
            .keys()
            .map(|k| (k.as_str(), REDACTED))
            .collect();
        f.debug_struct("ResolvedConnectionCredential")
            .field("base_url", &self.base_url)
            .field("api_key", &self.api_key)
            .field("model", &self.model)
            .field("wire_api", &self.wire_api)
            .field("protocol", &self.protocol)
            .field("extra_headers", &redacted_headers)
            .field("credential_epoch", &self.credential_epoch)
            .finish()
    }
}

/// `connection.probe` 响应摘要。
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionProbeResult {
    /// 连接探测是否成功。
    pub ok: bool,
    /// 可选探测延迟（毫秒）。
    pub latency_ms: Option<u64>,
    /// 可选失败说明（不含凭据）。
    pub error: Option<String>,
    /// 宿主返回的原始 JSON，供调用方按需读取扩展字段。
    pub raw: Value,
}

/// `connection.status` 响应摘要。
#[derive(Debug, Clone, PartialEq)]
pub struct ConnectionStatusResult {
    /// 连接状态字符串（如 `"ready"`、`"unknown"`、`"failed"`、`"unavailable"`）。
    pub status: String,
    /// 可选更新时间（ISO-8601 或时间戳字符串）。
    pub updated_at: Option<String>,
    /// 宿主返回的原始 JSON。
    pub raw: Value,
}

/// `tools.issue` 签发的本轮受控 MCP 工具授权。
///
/// 不实现 [`serde::Serialize`]，[`fmt::Debug`] 对 `bearer_token` 严格脱敏。
#[derive(Clone)]
pub struct IssuedToolGrant {
    /// 可选授权 id / workId，供 `tools_revoke` 使用。
    pub grant_id: Option<String>,
    /// 受控 MCP Streamable HTTP endpoint URL。
    pub mcp_url: String,
    /// 本轮短期 Bearer 令牌，只允许发往 MCP endpoint。
    pub bearer_token: SecretString,
    /// 已授权工具范围。
    pub scope: Vec<String>,
    /// 可选过期时间戳（epoch ms）。
    pub expires_at: Option<u64>,
}

impl IssuedToolGrant {
    /// 转换为通用 [`EngineMcpConfig`]。
    pub fn to_engine_mcp_config(&self, name: impl Into<String>) -> EngineMcpConfig {
        EngineMcpConfig {
            name: name.into(),
            url: self.mcp_url.clone(),
            bearer_token: Some(self.bearer_token.clone()),
        }
    }
}

impl fmt::Debug for IssuedToolGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToolGrant")
            .field("grant_id", &self.grant_id)
            .field("mcp_url", &self.mcp_url)
            .field("bearer_token", &self.bearer_token)
            .field("scope", &self.scope)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// `sdk-agent` 专用的 Host Bridge 强类型封装。
///
/// 内部持有 HMAC `hl1` 回合租约 `lease_id` 与底层 [`HostBridgeInvoker`]；
/// [`fmt::Debug`] 严格脱敏 `lease_id`，避免在日志中泄漏签名租约。
#[derive(Clone)]
pub struct SdkAgentBridge<I> {
    invoker: I,
    lease_id: SecretString,
}

impl<I> fmt::Debug for SdkAgentBridge<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdkAgentBridge")
            .field("lease_id", &self.lease_id)
            .field("invoker", &"<HostBridgeInvoker>")
            .finish()
    }
}

impl<I> SdkAgentBridge<I> {
    /// 构造绑定到指定回合 `lease_id` 的桥接客户端。
    pub fn new(invoker: I, lease_id: impl Into<String>) -> Self {
        Self {
            invoker,
            lease_id: SecretString::new(lease_id),
        }
    }

    /// 获取底层 invoker 引用。
    pub fn invoker(&self) -> &I {
        &self.invoker
    }

    /// 显式取出当前回合 `lease_id`（仅用于桥接传输，不得写入日志）。
    pub fn lease_id(&self) -> &str {
        self.lease_id.expose()
    }
}

impl<I: HostBridgeInvoker> SdkAgentBridge<I> {
    /// 通过 `extension.call` 二次分派调用扩展回调方法。
    pub async fn extension_call(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, BridgeInvokeError> {
        let envelope = json!({
            "leaseId": self.lease_id.expose(),
            "method": method,
            "params": params,
        });
        self.invoker.call("extension.call", envelope).await
    }

    /// 经 `extension.call` 调用 `connection.credential` 获取连接凭据与协议元数据。
    pub async fn connection_credential(
        &self,
        connection_id: &str,
        credential_epoch: Option<u64>,
    ) -> Result<ResolvedConnectionCredential, BridgeInvokeError> {
        let mut params = Map::new();
        params.insert(
            "connectionId".to_owned(),
            Value::String(connection_id.to_owned()),
        );
        if let Some(epoch) = credential_epoch {
            params.insert("credentialEpoch".to_owned(), Value::from(epoch));
        }

        let raw = self
            .extension_call("connection.credential", Value::Object(params))
            .await?;
        parse_resolved_credential(raw)
    }

    /// 经 `extension.call` 调用 `connection.native.get` 读取原生连接非敏感状态。
    pub async fn connection_native_get(
        &self,
        connection_id: &str,
        key: &str,
    ) -> Result<Option<Value>, BridgeInvokeError> {
        let raw = self
            .extension_call(
                "connection.native.get",
                json!({
                    "connectionId": connection_id,
                    "key": key,
                }),
            )
            .await?;
        if raw.is_null() {
            Ok(None)
        } else {
            Ok(Some(raw))
        }
    }

    /// 经 `extension.call` 调用 `connection.native.set` 写入原生连接非敏感状态。
    pub async fn connection_native_set(
        &self,
        connection_id: &str,
        key: &str,
        value: Value,
    ) -> Result<(), BridgeInvokeError> {
        let _ = self
            .extension_call(
                "connection.native.set",
                json!({
                    "connectionId": connection_id,
                    "key": key,
                    "value": value,
                }),
            )
            .await?;
        Ok(())
    }

    /// 经 `extension.call` 调用 `connection.probe` 探测连接可用性。
    pub async fn connection_probe(
        &self,
        connection_id: &str,
    ) -> Result<ConnectionProbeResult, BridgeInvokeError> {
        let raw = self
            .extension_call(
                "connection.probe",
                json!({
                    "connectionId": connection_id,
                }),
            )
            .await?;
        Ok(parse_probe_result(raw))
    }

    /// 经 `extension.call` 调用 `connection.status` 查询连接状态。
    pub async fn connection_status(
        &self,
        connection_id: &str,
    ) -> Result<ConnectionStatusResult, BridgeInvokeError> {
        let raw = self
            .extension_call(
                "connection.status",
                json!({
                    "connectionId": connection_id,
                }),
            )
            .await?;
        Ok(parse_status_result(raw))
    }

    /// 调用宿主 `tools.issue` 签发受控 MCP 工具授权，返回 MCP URL 与 `SecretString` bearer token。
    pub async fn tools_issue(
        &self,
        scope: &[String],
    ) -> Result<IssuedToolGrant, BridgeInvokeError> {
        let raw = self
            .invoker
            .call(
                "tools.issue",
                json!({
                    "leaseId": self.lease_id.expose(),
                    "scope": scope,
                }),
            )
            .await?;
        parse_issued_tool_grant(raw, scope)
    }

    /// 调用宿主 `tools.revoke` 幂等撤销工具授权。
    pub async fn tools_revoke(&self, grant_id: &str) -> Result<bool, BridgeInvokeError> {
        let raw = self
            .invoker
            .call(
                "tools.revoke",
                json!({
                    "leaseId": self.lease_id.expose(),
                    "grantId": grant_id,
                    "workId": grant_id,
                }),
            )
            .await?;
        Ok(raw
            .get("revoked")
            .and_then(Value::as_bool)
            .unwrap_or(true))
    }

    /// 经 `extension.call` 调用 `authoring.read` 读取只读创作上下文。
    pub async fn authoring_read(&self, params: Value) -> Result<Value, BridgeInvokeError> {
        let payload = match params {
            Value::Object(_) => params,
            Value::Null => json!({}),
            other => json!({ "value": other }),
        };
        self.extension_call("authoring.read", payload).await
    }
}

fn first_str<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(value) = obj.get(*key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn parse_wire_api(raw: &str) -> Option<WireApi> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "responses" | "openai-responses" | "openai_responses" => Some(WireApi::Responses),
        "chat" | "chat-completions" | "chat_completions" | "openai-chat" | "openai_chat" => {
            Some(WireApi::Chat)
        }
        _ => None,
    }
}

fn parse_extra_headers(obj: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    let candidate = obj
        .get("extraHeaders")
        .or_else(|| obj.get("extra_headers"))
        .or_else(|| obj.get("headers"));
    if let Some(Value::Object(map)) = candidate {
        for (k, v) in map {
            let key = k.trim();
            if key.is_empty() {
                continue;
            }
            if let Some(val) = v.as_str() {
                headers.insert(key.to_owned(), val.to_owned());
            }
        }
    }
    headers
}

fn parse_resolved_credential(
    raw: Value,
) -> Result<ResolvedConnectionCredential, BridgeInvokeError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| BridgeInvokeError::invalid_response("connection.credential 必须返回对象"))?;

    let api_key = first_str(obj, &["apiKey", "api_key", "secret", "token"]).ok_or_else(|| {
        BridgeInvokeError::with_code("credential-missing", "connection.credential 缺少 API Key")
    })?;

    let base_url = first_str(obj, &["baseUrl", "base_url", "endpoint"])
        .unwrap_or_default()
        .to_owned();
    let model = first_str(obj, &["model", "modelId", "model_id"])
        .unwrap_or_default()
        .to_owned();
    let wire_api = first_str(obj, &["wireApi", "wire_api"]).and_then(parse_wire_api);
    let protocol = first_str(obj, &["protocol", "apiType", "api_type"])
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| match wire_api {
            Some(WireApi::Responses) | Some(WireApi::Chat) => "openai".to_owned(),
            None => String::new(),
        });
    let extra_headers = parse_extra_headers(obj);
    let credential_epoch = obj
        .get("credentialEpoch")
        .or_else(|| obj.get("credential_epoch"))
        .and_then(Value::as_u64);

    Ok(ResolvedConnectionCredential {
        base_url,
        api_key: SecretString::new(api_key),
        model,
        wire_api,
        protocol,
        extra_headers,
        credential_epoch,
    })
}

fn parse_probe_result(raw: Value) -> ConnectionProbeResult {
    let ok = raw.get("ok").and_then(Value::as_bool).unwrap_or(false);
    let latency_ms = raw
        .get("latencyMs")
        .or_else(|| raw.get("latency_ms"))
        .and_then(Value::as_u64);
    let error = raw
        .get("error")
        .or_else(|| raw.get("reason"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    ConnectionProbeResult {
        ok,
        latency_ms,
        error,
        raw,
    }
}

fn parse_status_result(raw: Value) -> ConnectionStatusResult {
    let status = raw
        .get("status")
        .or_else(|| raw.get("state"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let updated_at = raw
        .get("updatedAt")
        .or_else(|| raw.get("updated_at"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    ConnectionStatusResult {
        status,
        updated_at,
        raw,
    }
}

fn parse_issued_tool_grant(
    raw: Value,
    requested_scope: &[String],
) -> Result<IssuedToolGrant, BridgeInvokeError> {
    let obj = raw
        .as_object()
        .ok_or_else(|| BridgeInvokeError::invalid_response("tools.issue 必须返回对象"))?;

    let nested_mcp = obj.get("mcp").and_then(Value::as_object);

    let mcp_url = first_str(obj, &["mcpUrl", "mcp_url", "url", "endpoint"])
        .or_else(|| nested_mcp.and_then(|m| first_str(m, &["url", "mcpUrl", "mcp_url"])))
        .ok_or_else(|| BridgeInvokeError::invalid_response("tools.issue 响应缺少 MCP URL"))?
        .to_owned();

    let bearer_token = first_str(
        obj,
        &[
            "bearerToken",
            "bearer_token",
            "token",
            "grantToken",
            "grant_token",
        ],
    )
    .or_else(|| {
        nested_mcp.and_then(|m| first_str(m, &["bearerToken", "bearer_token", "token"]))
    })
    .ok_or_else(|| BridgeInvokeError::invalid_response("tools.issue 响应缺少 bearer token"))?;

    let grant_id = first_str(obj, &["grantId", "grant_id", "workId", "work_id", "id"])
        .map(ToOwned::to_owned);

    let scope = obj
        .get("scope")
        .or_else(|| obj.get("tools"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_else(|| requested_scope.to_vec());

    let expires_at = obj
        .get("expiresAt")
        .or_else(|| obj.get("expires_at"))
        .and_then(Value::as_u64);

    Ok(IssuedToolGrant {
        grant_id,
        mcp_url,
        bearer_token: SecretString::new(bearer_token),
        scope,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use super::*;

    type RecordedCall = (String, Value);

    #[derive(Default)]
    struct MockBridgeInvoker {
        calls: Mutex<Vec<RecordedCall>>,
        responses: Mutex<VecDeque<Result<Value, BridgeInvokeError>>>,
    }

    impl MockBridgeInvoker {
        fn with_responses(items: Vec<Result<Value, BridgeInvokeError>>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responses: Mutex::new(VecDeque::from(items)),
            }
        }

        fn recorded_calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl HostBridgeInvoker for MockBridgeInvoker {
        async fn call(&self, method: &str, params: Value) -> Result<Value, BridgeInvokeError> {
            self.calls
                .lock()
                .unwrap()
                .push((method.to_owned(), params));
            self.responses
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(BridgeInvokeError::channel("unexpected mock call")))
        }
    }

    #[tokio::test]
    async fn all_seven_sdk_bridge_method_families_work_with_expected_wire_shapes() {
        let lease = "hl1.test-payload.secret-hmac-signature";
        let invoker = Arc::new(MockBridgeInvoker::with_responses(vec![
            // 1. connection.credential
            Ok(json!({
                "baseUrl": "https://generativelanguage.googleapis.com/v1beta",
                "apiKey": "AIza-secret-gemini-key-9999",
                "model": "gemini-2.5-pro",
                "wireApi": "responses",
                "protocol": "gemini",
                "credentialEpoch": 7,
                "extraHeaders": {
                    "x-custom-auth": "top-secret-header-value",
                    "x-trace-id": "trace-42"
                }
            })),
            // 2a. connection.native.get
            Ok(json!({ "nativeId": "thread-abc", "version": 1 })),
            // 2b. connection.native.get -> null
            Ok(Value::Null),
            // 2c. connection.native.set
            Ok(json!({ "ok": true })),
            // 3. connection.probe
            Ok(json!({ "ok": true, "latencyMs": 142 })),
            // 4. connection.status
            Ok(json!({ "status": "ready", "updatedAt": "2026-11-21T02:00:00Z" })),
            // 5. tools.issue
            Ok(json!({
                "grantId": "grant-001",
                "mcpUrl": "http://127.0.0.1:43123/mcp/model-canvas",
                "bearerToken": "mcp-secret-bearer-token-7777",
                "scope": ["canvas.read", "model.write"],
                "expiresAt": 1795140000000u64
            })),
            // 6. tools.revoke
            Ok(json!({ "revoked": true })),
            // 7. authoring.read
            Ok(json!({
                "canvasId": "cv_1",
                "nodeId": "node_9",
                "snapshotHash": "sha256:abcdef"
            })),
        ]));

        let bridge = SdkAgentBridge::new(Arc::clone(&invoker), lease);

        // 1. connection_credential
        let cred = bridge
            .connection_credential("conn-gemini-1", Some(7))
            .await
            .expect("credential call must succeed");
        assert_eq!(
            cred.base_url,
            "https://generativelanguage.googleapis.com/v1beta"
        );
        assert_eq!(cred.api_key.expose(), "AIza-secret-gemini-key-9999");
        assert_eq!(cred.model, "gemini-2.5-pro");
        assert_eq!(cred.wire_api, Some(WireApi::Responses));
        assert_eq!(cred.protocol, "gemini");
        assert_eq!(cred.credential_epoch, Some(7));
        assert_eq!(
            cred.extra_headers.get("x-trace-id").map(String::as_str),
            Some("trace-42")
        );

        // 2. connection_native_get / connection_native_set
        let native = bridge
            .connection_native_get("conn-gemini-1", "thread")
            .await
            .unwrap()
            .expect("expected native binding");
        assert_eq!(native["nativeId"], "thread-abc");

        let missing = bridge
            .connection_native_get("conn-gemini-1", "missing")
            .await
            .unwrap();
        assert!(missing.is_none());

        bridge
            .connection_native_set(
                "conn-gemini-1",
                "thread",
                json!({ "nativeId": "thread-def" }),
            )
            .await
            .unwrap();

        // 3. connection_probe
        let probe = bridge.connection_probe("conn-gemini-1").await.unwrap();
        assert!(probe.ok);
        assert_eq!(probe.latency_ms, Some(142));
        assert!(probe.error.is_none());

        // 4. connection_status
        let status = bridge.connection_status("conn-gemini-1").await.unwrap();
        assert_eq!(status.status, "ready");
        assert_eq!(status.updated_at.as_deref(), Some("2026-11-21T02:00:00Z"));

        // 5. tools_issue
        let scope = vec!["canvas.read".to_owned(), "model.write".to_owned()];
        let grant = bridge.tools_issue(&scope).await.unwrap();
        assert_eq!(grant.grant_id.as_deref(), Some("grant-001"));
        assert_eq!(grant.mcp_url, "http://127.0.0.1:43123/mcp/model-canvas");
        assert_eq!(grant.bearer_token.expose(), "mcp-secret-bearer-token-7777");
        assert_eq!(grant.scope, scope);
        assert_eq!(grant.expires_at, Some(1795140000000));
        let mcp_cfg = grant.to_engine_mcp_config("woohaa");
        assert_eq!(mcp_cfg.url, grant.mcp_url);
        assert_eq!(
            mcp_cfg.bearer_token.as_ref().map(SecretString::expose),
            Some("mcp-secret-bearer-token-7777")
        );

        // 6. tools_revoke
        assert!(bridge.tools_revoke("grant-001").await.unwrap());

        // 7. authoring_read
        let authoring = bridge
            .authoring_read(json!({ "canvasId": "cv_1", "kind": "node", "nodeId": "node_9" }))
            .await
            .unwrap();
        assert_eq!(authoring["snapshotHash"], "sha256:abcdef");

        // Verify wire shapes recorded by invoker
        let calls = invoker.recorded_calls();
        assert_eq!(calls.len(), 9);

        assert_eq!(calls[0].0, "extension.call");
        assert_eq!(calls[0].1["leaseId"], lease);
        assert_eq!(calls[0].1["method"], "connection.credential");
        assert_eq!(calls[0].1["params"]["connectionId"], "conn-gemini-1");
        assert_eq!(calls[0].1["params"]["credentialEpoch"], 7);

        assert_eq!(calls[1].0, "extension.call");
        assert_eq!(calls[1].1["method"], "connection.native.get");
        assert_eq!(calls[1].1["params"]["key"], "thread");

        assert_eq!(calls[3].0, "extension.call");
        assert_eq!(calls[3].1["method"], "connection.native.set");
        assert_eq!(calls[3].1["params"]["value"]["nativeId"], "thread-def");

        assert_eq!(calls[4].0, "extension.call");
        assert_eq!(calls[4].1["method"], "connection.probe");

        assert_eq!(calls[5].0, "extension.call");
        assert_eq!(calls[5].1["method"], "connection.status");

        assert_eq!(calls[6].0, "tools.issue");
        assert_eq!(calls[6].1["leaseId"], lease);
        assert_eq!(calls[6].1["scope"], json!(["canvas.read", "model.write"]));

        assert_eq!(calls[7].0, "tools.revoke");
        assert_eq!(calls[7].1["leaseId"], lease);
        assert_eq!(calls[7].1["grantId"], "grant-001");
        assert_eq!(calls[7].1["workId"], "grant-001");

        assert_eq!(calls[8].0, "extension.call");
        assert_eq!(calls[8].1["method"], "authoring.read");
        assert_eq!(calls[8].1["params"]["canvasId"], "cv_1");
    }

    #[test]
    fn debug_strictly_redacts_lease_api_key_headers_and_bearer_token() {
        let lease_secret = "hl1.payload.super-secret-lease-sig";
        let api_key_secret = "sk-super-secret-openai-key-123456";
        let header_secret = "Bearer secret-proxy-token-8888";
        let bearer_secret = "mcp-grant-secret-token-5555";

        let invoker = MockBridgeInvoker::default();
        let bridge = SdkAgentBridge::new(invoker, lease_secret);
        let bridge_debug = format!("{bridge:?}");
        assert!(!bridge_debug.contains(lease_secret), "{bridge_debug}");
        assert!(bridge_debug.contains("[REDACTED]"), "{bridge_debug}");

        let mut extra_headers = BTreeMap::new();
        extra_headers.insert("x-proxy-auth".to_owned(), header_secret.to_owned());
        let cred = ResolvedConnectionCredential {
            base_url: "https://api.openai.com/v1".to_owned(),
            api_key: SecretString::new(api_key_secret),
            model: "gpt-5".to_owned(),
            wire_api: Some(WireApi::Responses),
            protocol: "openai".to_owned(),
            extra_headers,
            credential_epoch: Some(3),
        };
        let cred_debug = format!("{cred:?}");
        assert!(!cred_debug.contains(api_key_secret), "{cred_debug}");
        assert!(!cred_debug.contains(header_secret), "{cred_debug}");
        assert!(cred_debug.contains("x-proxy-auth"), "{cred_debug}");
        assert!(cred_debug.contains("[REDACTED]"), "{cred_debug}");

        let grant = IssuedToolGrant {
            grant_id: Some("grant-9".to_owned()),
            mcp_url: "http://127.0.0.1:9000/mcp".to_owned(),
            bearer_token: SecretString::new(bearer_secret),
            scope: vec!["canvas.read".to_owned()],
            expires_at: None,
        };
        let grant_debug = format!("{grant:?}");
        assert!(!grant_debug.contains(bearer_secret), "{grant_debug}");
        assert!(grant_debug.contains("[REDACTED]"), "{grant_debug}");
    }

    #[tokio::test]
    async fn bridge_error_preserves_domain_code_and_retryability() {
        let invoker = MockBridgeInvoker::with_responses(vec![
            Err(BridgeInvokeError::with_code(
                "host-lease-unavailable",
                "host warming up",
            )),
            Err(BridgeInvokeError::with_code(
                "host-method-not-allowed",
                "method denied",
            )),
            Ok(json!({ "baseUrl": "https://api.example.test/v1" })),
        ]);
        let bridge = SdkAgentBridge::new(invoker, "hl1.a.b");

        let retryable = bridge.connection_status("c1").await.unwrap_err();
        assert_eq!(retryable.code(), Some("host-lease-unavailable"));
        assert!(retryable.is_retryable());

        let denied = bridge.connection_probe("c1").await.unwrap_err();
        assert_eq!(denied.code(), Some("host-method-not-allowed"));
        assert!(!denied.is_retryable());

        let missing_key = bridge.connection_credential("c1", None).await.unwrap_err();
        assert_eq!(missing_key.code(), Some("credential-missing"));
        assert!(!missing_key.is_retryable());
    }
}
