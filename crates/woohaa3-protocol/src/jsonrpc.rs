//! JSON-RPC 2.0 wire types 与 JSONL（newline-delimited JSON）编解码。
//!
//! 本模块是 CLI ⇄ 主仓、CLI ⇄ provider 插件之间行协议的唯一定义处：每条消息都是
//! 一个单行 JSON 对象，写入流时以 `\n` 结尾。
//!
//! 类型遵循 [JSON-RPC 2.0 规范][spec]：
//!
//! * [`JsonRpcRequest`] —— 一次方法调用，带关联 id（[`RequestId`]）。
//! * [`JsonRpcResponse`] —— 恰好包含 `result` 或 `error` 之一。
//! * [`JsonRpcError`] —— 错误对象，携带 [`RpcErrorCode`]。
//!
//! [spec]: https://www.jsonrpc.org/specification

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ProtocolError;

/// 本 crate 唯一理解的 JSON-RPC 协议版本。
pub const JSONRPC_VERSION: &str = "2.0";

/// JSON-RPC 请求 / 响应的关联 id。
///
/// 规范允许 id 为字符串或数字（也允许 `null`，但本实现要求每次调用都有 id，
/// 因此不使用无 id 的通知形式）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RequestId {
    /// 数值 id。
    Number(i64),
    /// 字符串 id。
    Text(String),
}

impl RequestId {
    /// 以字符串形式借用 id 内容（数字 id 也返回其十进制文本）。
    pub fn as_display(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Text(s) => write!(f, "{s}"),
        }
    }
}

impl From<i64> for RequestId {
    fn from(value: i64) -> Self {
        Self::Number(value)
    }
}

impl From<i32> for RequestId {
    fn from(value: i32) -> Self {
        Self::Number(i64::from(value))
    }
}

impl From<u32> for RequestId {
    fn from(value: u32) -> Self {
        Self::Number(i64::from(value))
    }
}

impl From<String> for RequestId {
    fn from(value: String) -> Self {
        Self::Text(value)
    }
}

impl From<&str> for RequestId {
    fn from(value: &str) -> Self {
        Self::Text(value.to_owned())
    }
}

/// JSON-RPC 2.0 请求（方法调用）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// 协议版本标签；始终为 [`JSONRPC_VERSION`]。
    pub jsonrpc: String,
    /// 关联 id，由调用方生成并在响应中原样回传。
    pub id: RequestId,
    /// 要调用的方法名，例如 `provider.submit`。
    pub method: String,
    /// 可选的结构化参数。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    /// 可选的传输层认证令牌（daemon socket 模式下必填）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// 可选的工作区逻辑键（daemon socket 模式下必填）。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "workspaceKey",
        alias = "workspace_key"
    )]
    pub workspace_key: Option<String>,
}

impl JsonRpcRequest {
    /// 构造一个 `jsonrpc = "2.0"`、无参数的新请求。
    pub fn new(id: impl Into<RequestId>, method: impl Into<String>) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.into(),
            method: method.into(),
            params: None,
            token: None,
            workspace_key: None,
        }
    }

    /// 附加参数（builder 风格）。
    #[must_use]
    pub fn with_params(mut self, params: Value) -> Self {
        self.params = Some(params);
        self
    }

    /// 附加 daemon 认证令牌与 `workspaceKey`（builder 风格）。
    #[must_use]
    pub fn with_auth(
        mut self,
        token: impl Into<String>,
        workspace_key: impl Into<String>,
    ) -> Self {
        self.token = Some(token.into());
        self.workspace_key = Some(workspace_key.into());
        self
    }

    /// 校验版本与必要字段。
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(ProtocolError::InvalidJsonRpcVersion(self.jsonrpc.clone()));
        }
        if self.method.trim().is_empty() {
            return Err(ProtocolError::EmptyMethod);
        }
        Ok(())
    }

    /// 编码为一行 JSONL（不含行尾换行符）。
    pub fn to_jsonl(&self) -> Result<String, ProtocolError> {
        encode_jsonl_line(self)
    }

    /// 从一行 JSONL 解码。
    pub fn from_jsonl(line: &str) -> Result<Self, ProtocolError> {
        decode_jsonl_line(line)
    }
}

/// JSON-RPC 2.0 响应。
///
/// 成功响应携带 `result`，失败响应携带 `error`；两者互斥（见 [`Self::validate`]）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// 协议版本标签；始终为 [`JSONRPC_VERSION`]。
    pub jsonrpc: String,
    /// 被响应请求的 id。
    pub id: RequestId,
    /// 成功结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// 失败信息。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// 构造成功响应。
    pub fn success(id: impl Into<RequestId>, result: Value) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.into(),
            result: Some(result),
            error: None,
        }
    }

    /// 构造失败响应。
    pub fn failure(id: impl Into<RequestId>, error: JsonRpcError) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: id.into(),
            result: None,
            error: Some(error),
        }
    }

    /// 是否成功。
    pub fn is_success(&self) -> bool {
        self.error.is_none() && self.result.is_some()
    }

    /// 是否失败。
    pub fn is_error(&self) -> bool {
        self.error.is_some()
    }

    /// 校验版本以及 `result` / `error` 恰好存在一个。
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.jsonrpc != JSONRPC_VERSION {
            return Err(ProtocolError::InvalidJsonRpcVersion(self.jsonrpc.clone()));
        }
        if self.result.is_some() == self.error.is_some() {
            return Err(ProtocolError::AmbiguousResponse);
        }
        Ok(())
    }

    /// 成功返回 `result`，失败返回错误对象；报文非法时返回 [`ProtocolError`]。
    pub fn into_result(self) -> Result<Result<Value, JsonRpcError>, ProtocolError> {
        self.validate()?;
        match (self.result, self.error) {
            (Some(result), None) => Ok(Ok(result)),
            (None, Some(error)) => Ok(Err(error)),
            _ => Err(ProtocolError::AmbiguousResponse),
        }
    }

    /// 编码为一行 JSONL（不含行尾换行符）。
    pub fn to_jsonl(&self) -> Result<String, ProtocolError> {
        encode_jsonl_line(self)
    }

    /// 从一行 JSONL 解码。
    pub fn from_jsonl(line: &str) -> Result<Self, ProtocolError> {
        decode_jsonl_line(line)
    }
}

/// JSON-RPC 2.0 错误对象。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// 错误码。
    pub code: RpcErrorCode,
    /// 面向人的简短描述。
    pub message: String,
    /// 可选的附加结构化数据。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    /// 构造错误对象。
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    /// 附加结构化数据（builder 风格）。
    #[must_use]
    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    /// 使用错误码的标准描述构造错误对象。
    pub fn from_code(code: RpcErrorCode) -> Self {
        let message = code
            .standard_message()
            .unwrap_or("unknown error")
            .to_owned();
        Self::new(code, message)
    }

    /// `-32700` Parse error。
    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::PARSE_ERROR, message)
    }

    /// `-32600` Invalid Request。
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::INVALID_REQUEST, message)
    }

    /// `-32601` Method not found。
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            RpcErrorCode::METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }

    /// `-32602` Invalid params。
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::INVALID_PARAMS, message)
    }

    /// `-32603` Internal error。
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::INTERNAL_ERROR, message)
    }

    /// `-32001` Unauthorized（token 缺失或不匹配）。
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::UNAUTHORIZED, message)
    }

    /// `-32002` Workspace mismatch（workspaceKey 不匹配）。
    pub fn workspace_mismatch(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::WORKSPACE_MISMATCH, message)
    }

    /// `-32003` Workspace unavailable（非桌面宿主或未配置 workspace 根目录）。
    pub fn workspace_unavailable(message: impl Into<String>) -> Self {
        Self::new(RpcErrorCode::WORKSPACE_UNAVAILABLE, message)
    }
}

/// JSON-RPC 错误码。
///
/// 采用透明 newtype 包装，未知/自定义错误码也能无损往返（前向兼容），
/// 同时通过关联常量提供规范的标准错误码与运行时认证/工作区错误码。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RpcErrorCode(pub i32);

impl RpcErrorCode {
    /// `-32700`：JSON 解析失败。
    pub const PARSE_ERROR: Self = Self(-32700);
    /// `-32600`：请求对象非法。
    pub const INVALID_REQUEST: Self = Self(-32600);
    /// `-32601`：方法不存在。
    pub const METHOD_NOT_FOUND: Self = Self(-32601);
    /// `-32602`：参数非法。
    pub const INVALID_PARAMS: Self = Self(-32602);
    /// `-32603`：内部错误。
    pub const INTERNAL_ERROR: Self = Self(-32603);
    /// `-32001`：认证失败（token 缺失或校验未通过）。
    pub const UNAUTHORIZED: Self = Self(-32001);
    /// `-32002`：工作区不匹配（workspaceKey 与当前 daemon 实例不一致）。
    pub const WORKSPACE_MISMATCH: Self = Self(-32002);
    /// `-32003`：工作区能力不可用（例如非桌面宿主未启用 canvas workspace）。
    pub const WORKSPACE_UNAVAILABLE: Self = Self(-32003);
    /// 服务器自定义错误码区间下界（含）。
    pub const SERVER_ERROR_MIN: i32 = -32099;
    /// 服务器自定义错误码区间上界（含）。
    pub const SERVER_ERROR_MAX: i32 = -32000;

    /// 原始数值。
    pub const fn get(self) -> i32 {
        self.0
    }

    /// 是否为 JSON-RPC 规范预留给实现方的服务器错误码（`-32099..=-32000`）。
    pub const fn is_server_error(self) -> bool {
        self.0 >= Self::SERVER_ERROR_MIN && self.0 <= Self::SERVER_ERROR_MAX
    }

    /// 是否为规范定义的标准错误码。
    pub const fn is_standard(self) -> bool {
        matches!(self.0, -32700 | -32600 | -32601 | -32602 | -32603) || self.is_server_error()
    }

    /// 标准错误码及内置运行时错误码的规范描述；未知自定义错误码返回 `None`。
    pub const fn standard_message(self) -> Option<&'static str> {
        match self.0 {
            -32700 => Some("Parse error"),
            -32600 => Some("Invalid Request"),
            -32601 => Some("Method not found"),
            -32602 => Some("Invalid params"),
            -32603 => Some("Internal error"),
            -32001 => Some("Unauthorized"),
            -32002 => Some("Workspace mismatch"),
            -32003 => Some("Workspace unavailable"),
            _ => None,
        }
    }
}

impl fmt::Display for RpcErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<i32> for RpcErrorCode {
    fn from(value: i32) -> Self {
        Self(value)
    }
}

impl From<RpcErrorCode> for i32 {
    fn from(value: RpcErrorCode) -> Self {
        value.0
    }
}

/// 一行 JSONL 所承载的 JSON-RPC 消息（请求或响应）。
#[derive(Debug, Clone, PartialEq)]
pub enum JsonRpcMessage {
    /// 请求。
    Request(JsonRpcRequest),
    /// 响应。
    Response(JsonRpcResponse),
}

impl JsonRpcMessage {
    /// 该消息的关联 id。
    pub fn id(&self) -> &RequestId {
        match self {
            Self::Request(request) => &request.id,
            Self::Response(response) => &response.id,
        }
    }

    /// 是否为请求。
    pub fn is_request(&self) -> bool {
        matches!(self, Self::Request(_))
    }

    /// 是否为响应。
    pub fn is_response(&self) -> bool {
        matches!(self, Self::Response(_))
    }
}

/// 将任意可序列化值编码为一行紧凑 JSON。
///
/// `serde_json` 会转义字符串中的换行符，因此结果中不会出现裸 `\n`；
/// 写入流时由调用方负责追加行结束符。
pub fn encode_jsonl_line<T>(value: &T) -> Result<String, ProtocolError>
where
    T: Serialize + ?Sized,
{
    Ok(serde_json::to_string(value)?)
}

/// 解码一行由 [`encode_jsonl_line`] 产出的 JSON。
///
/// 容忍来自带缓冲读取器的行尾 `\n` / `\r\n`。
pub fn decode_jsonl_line<'a, T>(line: &'a str) -> Result<T, ProtocolError>
where
    T: Deserialize<'a>,
{
    Ok(serde_json::from_str(line.trim_end_matches(['\n', '\r']))?)
}

/// 解码一行 JSONL，并根据是否存在 `method` 字段分派为请求或响应。
pub fn decode_message(line: &str) -> Result<JsonRpcMessage, ProtocolError> {
    let value: Value = decode_jsonl_line(line)?;
    if value.get("method").is_some() {
        Ok(JsonRpcMessage::Request(serde_json::from_value(value)?))
    } else {
        Ok(JsonRpcMessage::Response(serde_json::from_value(value)?))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn request_round_trips_through_jsonl() {
        let request = JsonRpcRequest::new(7, "provider.submit").with_params(json!({"model": "m"}));
        request.validate().expect("valid request");

        let line = request.to_jsonl().expect("encode");
        assert!(!line.contains('\n'));
        let decoded = JsonRpcRequest::from_jsonl(&format!("{line}\n")).expect("decode");
        assert_eq!(decoded, request);
        assert_eq!(decoded.id, RequestId::Number(7));
    }

    #[test]
    fn request_id_supports_text_ids() {
        let request = JsonRpcRequest::new("req-1", "ping");
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["id"], json!("req-1"));
        assert_eq!(request.id.to_string(), "req-1");
    }

    #[test]
    fn failure_response_omits_result_field() {
        let response = JsonRpcResponse::failure(1, JsonRpcError::method_not_found("nope"));
        let value = serde_json::to_value(&response).unwrap();
        assert!(value.get("result").is_none());
        assert_eq!(value["error"]["code"], json!(-32601));
        response.validate().expect("valid error response");
        assert!(response.is_error());
    }

    #[test]
    fn response_requires_exactly_one_of_result_or_error() {
        let both = JsonRpcResponse {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RequestId::Number(1),
            result: Some(json!(1)),
            error: Some(JsonRpcError::internal("boom")),
        };
        assert!(matches!(
            both.validate(),
            Err(ProtocolError::AmbiguousResponse)
        ));

        let neither = JsonRpcResponse {
            jsonrpc: JSONRPC_VERSION.to_owned(),
            id: RequestId::Number(1),
            result: None,
            error: None,
        };
        assert!(matches!(
            neither.validate(),
            Err(ProtocolError::AmbiguousResponse)
        ));
    }

    #[test]
    fn into_result_distinguishes_success_and_failure() {
        let ok = JsonRpcResponse::success(1, json!({"ok": true}));
        assert_eq!(ok.into_result().unwrap().unwrap(), json!({"ok": true}));

        let err = JsonRpcResponse::failure(1, JsonRpcError::internal("boom"));
        let error = err.into_result().unwrap().unwrap_err();
        assert_eq!(error.code, RpcErrorCode::INTERNAL_ERROR);
    }

    #[test]
    fn rejects_bad_version_and_empty_method() {
        let mut request = JsonRpcRequest::new(1, "ping");
        request.jsonrpc = "1.0".to_owned();
        assert!(matches!(
            request.validate(),
            Err(ProtocolError::InvalidJsonRpcVersion(_))
        ));

        let mut empty = JsonRpcRequest::new(1, "   ");
        empty.jsonrpc = JSONRPC_VERSION.to_owned();
        assert!(matches!(empty.validate(), Err(ProtocolError::EmptyMethod)));
    }

    #[test]
    fn error_codes_are_transparent_and_classified() {
        assert_eq!(
            serde_json::to_value(RpcErrorCode::INVALID_PARAMS).unwrap(),
            json!(-32602)
        );
        assert_eq!(
            serde_json::from_value::<RpcErrorCode>(json!(-32050)).unwrap(),
            RpcErrorCode(-32050)
        );
        assert!(RpcErrorCode(-32000).is_server_error());
        assert!(!RpcErrorCode(-32100).is_server_error());
        assert!(RpcErrorCode::PARSE_ERROR.is_standard());
        assert_eq!(
            RpcErrorCode::PARSE_ERROR.standard_message(),
            Some("Parse error")
        );
        assert_eq!(RpcErrorCode(1234).standard_message(), None);
    }

    #[test]
    fn decode_message_dispatches_requests_and_responses() {
        let request_line = JsonRpcRequest::new(1, "ping").to_jsonl().unwrap();
        let decoded = decode_message(&request_line).unwrap();
        assert!(decoded.is_request());
        assert_eq!(decoded.id(), &RequestId::Number(1));

        let response_line = JsonRpcResponse::success(1, json!(null)).to_jsonl().unwrap();
        let decoded = decode_message(&response_line).unwrap();
        assert!(decoded.is_response());
    }

    #[test]
    fn params_and_data_round_trip() {
        let request =
            JsonRpcRequest::new(2, "provider.status").with_params(json!({"turn_id": "t-1"}));
        let decoded: JsonRpcRequest =
            serde_json::from_str(&serde_json::to_string(&request).unwrap()).unwrap();
        assert_eq!(decoded.params, Some(json!({"turn_id": "t-1"})));

        let error = JsonRpcError::internal("x").with_data(json!({"hint": "retry"}));
        let decoded: JsonRpcError =
            serde_json::from_str(&serde_json::to_string(&error).unwrap()).unwrap();
        assert_eq!(decoded.data, Some(json!({"hint": "retry"})));
    }

    #[test]
    fn auth_and_workspace_error_codes_round_trip() {
        for (code, expected_msg) in [
            (RpcErrorCode::UNAUTHORIZED, "Unauthorized"),
            (RpcErrorCode::WORKSPACE_MISMATCH, "Workspace mismatch"),
            (RpcErrorCode::WORKSPACE_UNAVAILABLE, "Workspace unavailable"),
        ] {
            assert!(code.is_server_error());
            assert!(code.is_standard());
            assert_eq!(code.standard_message(), Some(expected_msg));
            let err = JsonRpcError::from_code(code);
            assert_eq!(err.code, code);
            assert_eq!(err.message, expected_msg);
            let encoded = serde_json::to_value(code).unwrap();
            assert_eq!(serde_json::from_value::<RpcErrorCode>(encoded).unwrap(), code);
        }

        assert_eq!(
            JsonRpcError::unauthorized("bad token").code,
            RpcErrorCode::UNAUTHORIZED
        );
        assert_eq!(
            JsonRpcError::workspace_mismatch("wrong ws").code,
            RpcErrorCode::WORKSPACE_MISMATCH
        );
        assert_eq!(
            JsonRpcError::workspace_unavailable("desktop only").code,
            RpcErrorCode::WORKSPACE_UNAVAILABLE
        );
    }
}
