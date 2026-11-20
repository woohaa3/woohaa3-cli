//! Host Bridge 线协议 v1 客户端（daemon -> 宿主回调）与配置。
//!
//! 规范参考：`docs/protocols/host-bridge-v1.md`

#![allow(dead_code)]

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Host Bridge 客户端配置。
#[derive(Clone, PartialEq, Eq)]
pub struct HostBridgeConfig {
    /// Unix socket 路径或 Windows Named Pipe (`\\.\pipe\woohaa-host-bridge-<workspaceKey>`)。
    pub endpoint: String,
    /// 通道认证 token。
    pub token: String,
    /// 当前工作区键名。
    pub workspace_key: String,
    /// 当前回合授权签名 leaseId（格式如 `hl1.<payload>.<sig>`）。
    pub lease_id: Option<String>,
}

impl fmt::Debug for HostBridgeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBridgeConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &"[REDACTED]")
            .field("workspace_key", &self.workspace_key)
            .field("lease_id", &self.lease_id)
            .finish()
    }
}

impl HostBridgeConfig {
    /// 创建新配置。
    pub fn new(
        endpoint: impl Into<String>,
        token: impl Into<String>,
        workspace_key: impl Into<String>,
        lease_id: Option<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            token: token.into(),
            workspace_key: workspace_key.into(),
            lease_id,
        }
    }

    /// 从 `host-bridge.json` 文件解析身份与端点。
    pub fn from_identity_file(
        path: &Path,
        workspace_key: &str,
        lease_id: Option<String>,
    ) -> Result<Self, HostBridgeError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            HostBridgeError::channel(format!(
                "failed to read host-bridge identity file at {}: {e}",
                path.display()
            ))
        })?;
        let v: Value = serde_json::from_str(&content).map_err(|e| {
            HostBridgeError::channel(format!(
                "invalid JSON in host-bridge identity file at {}: {e}",
                path.display()
            ))
        })?;

        let schema_version = v.get("schemaVersion").and_then(|sv| sv.as_i64()).unwrap_or(0);
        if schema_version != 1 {
            return Err(HostBridgeError::with_code(
                "bridge-unauthorized",
                format!("unsupported host bridge schemaVersion: {schema_version}"),
            ));
        }

        let token = v
            .get("token")
            .and_then(|t| t.as_str())
            .ok_or_else(|| HostBridgeError::channel("missing token in host-bridge.json"))?
            .to_string();

        let endpoint = v
            .get("socketPath")
            .or_else(|| v.get("endpoint"))
            .and_then(|s| s.as_str())
            .ok_or_else(|| HostBridgeError::channel("missing socketPath in host-bridge.json"))?
            .to_string();

        Ok(Self {
            endpoint,
            token,
            workspace_key: workspace_key.to_string(),
            lease_id,
        })
    }

    /// 从环境变量解析配置（`WOOHAA3_HOST_BRIDGE_SOCKET` / `WOOHAA3_HOST_BRIDGE_TOKEN` / `WOOHAA3_WORKSPACE_KEY`）。
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("WOOHAA3_HOST_BRIDGE_SOCKET")
            .or_else(|_| std::env::var("WOOHAA3_HOST_BRIDGE_ENDPOINT"))
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let token = std::env::var("WOOHAA3_HOST_BRIDGE_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let workspace_key = std::env::var("WOOHAA3_WORKSPACE_KEY")
            .unwrap_or_else(|_| "default".to_string());
        let lease_id = std::env::var("WOOHAA3_HOST_LEASE_ID")
            .or_else(|_| std::env::var("WOOHAA3_LEASE_ID"))
            .ok()
            .filter(|s| !s.trim().is_empty());

        Some(Self {
            endpoint,
            token,
            workspace_key,
            lease_id,
        })
    }
}

/// Host Bridge 结构化错误。
///
/// 严格保留宿主透传的顶层稳定字符串 `code`（如 `host-method-not-allowed`、`host-lease-expired-lease`、
/// `host-turn-authority-revoked`、`host-lease-unavailable` 等）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBridgeError {
    /// 宿主领域错误码（缺失表示纯通道/未知错误）。
    pub code: Option<String>,
    /// 面向调用的错误描述。
    pub message: String,
    /// 该错误是否可重试（仅 `host-lease-unavailable` 为 true）。
    pub retryable: bool,
}

impl fmt::Display for HostBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(ref code) = self.code {
            write!(f, "[{code}] {}", self.message)
        } else {
            write!(f, "{}", self.message)
        }
    }
}

impl std::error::Error for HostBridgeError {}

impl HostBridgeError {
    /// 构造带可选 code 的错误。
    pub fn new(code: Option<String>, message: impl Into<String>) -> Self {
        let message = message.into();
        let retryable = code.as_deref() == Some("host-lease-unavailable");
        Self {
            code,
            message,
            retryable,
        }
    }

    /// 构造指定 code 的错误。
    pub fn with_code(code: impl Into<String>, message: impl Into<String>) -> Self {
        let code = code.into();
        let retryable = code == "host-lease-unavailable";
        Self {
            code: Some(code),
            message: message.into(),
            retryable,
        }
    }

    /// 构造纯通道错误（无领域 code，不可重试）。
    pub fn channel(message: impl Into<String>) -> Self {
        Self {
            code: None,
            message: message.into(),
            retryable: false,
        }
    }
}

/// Host Bridge 回调客户端。
pub struct HostBridgeClient {
    config: HostBridgeConfig,
    next_id: AtomicU64,
}

impl fmt::Debug for HostBridgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostBridgeClient")
            .field("config", &self.config)
            .field("next_id", &self.next_id.load(Ordering::Relaxed))
            .finish()
    }
}

impl HostBridgeClient {
    /// 创建客户端。
    pub fn new(config: HostBridgeConfig) -> Self {
        Self {
            config,
            next_id: AtomicU64::new(1),
        }
    }

    /// 获取配置引用。
    pub fn config(&self) -> &HostBridgeConfig {
        &self.config
    }

    /// 核心调用方法：发送精简 JSONL 请求并读取单行响应（30s 超时）。
    pub async fn call(&self, method: &str, params: Value) -> Result<Value, HostBridgeError> {
        let endpoint = crate::ipc::endpoint_from_str(&self.config.endpoint);
        let stream = crate::ipc::IpcStream::connect(&endpoint).await.map_err(|e| {
            HostBridgeError::channel(format!(
                "failed to connect to host bridge at {}: {e}",
                self.config.endpoint
            ))
        })?;

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut call_params = match params {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        };

        if !call_params.contains_key("leaseId") {
            if let Some(ref lease) = self.config.lease_id {
                call_params.insert("leaseId".to_string(), Value::String(lease.clone()));
            }
        }

        let req = json!({
            "id": id,
            "token": self.config.token,
            "workspaceKey": self.config.workspace_key,
            "method": method,
            "params": Value::Object(call_params),
        });

        let mut payload = serde_json::to_string(&req).map_err(|e| {
            HostBridgeError::channel(format!("failed to serialize host bridge request: {e}"))
        })?;
        payload.push('\n');

        let (reader, mut writer) = tokio::io::split(stream);
        writer.write_all(payload.as_bytes()).await.map_err(|e| {
            HostBridgeError::channel(format!("failed to send host bridge request: {e}"))
        })?;
        writer.flush().await.map_err(|e| {
            HostBridgeError::channel(format!("failed to flush host bridge request: {e}"))
        })?;

        let mut buf_reader = BufReader::new(reader);
        let mut line = String::new();

        let read_result = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                line.clear();
                let bytes_read = buf_reader.read_line(&mut line).await?;
                if bytes_read == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "host bridge closed connection without responding",
                    ));
                }
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    return Ok(trimmed.to_string());
                }
            }
        })
        .await;

        let response_line = match read_result {
            Ok(Ok(line_str)) => line_str,
            Ok(Err(e)) => {
                return Err(HostBridgeError::channel(format!(
                    "failed to read response from host bridge: {e}"
                )));
            }
            Err(_) => {
                return Err(HostBridgeError::channel(
                    "host bridge call timed out after 30s",
                ));
            }
        };

        let resp: Value = serde_json::from_str(&response_line).map_err(|e| {
            HostBridgeError::channel(format!("failed to parse host bridge JSON response: {e}"))
        })?;

        let is_ok = resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
        if is_ok {
            Ok(resp.get("result").cloned().unwrap_or(Value::Null))
        } else {
            let code = resp
                .get("code")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            let message = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown host bridge error")
                .to_string();
            let retryable = code.as_deref() == Some("host-lease-unavailable");
            Err(HostBridgeError {
                code,
                message,
                retryable,
            })
        }
    }

    /// 扩展方法多路分派回调 (`extension.call`)。
    pub async fn extension_call(
        &self,
        lease_id: &str,
        method: &str,
        params: Value,
    ) -> Result<Value, HostBridgeError> {
        let call_params = json!({
            "leaseId": lease_id,
            "method": method,
            "params": params,
        });
        self.call("extension.call", call_params).await
    }

    /// 签发工具授权 (`tools.issue`)。
    pub async fn tools_issue(
        &self,
        lease_id: &str,
        mut params: Value,
    ) -> Result<Value, HostBridgeError> {
        if let Value::Object(ref mut map) = params {
            map.insert("leaseId".to_string(), Value::String(lease_id.to_string()));
        } else {
            params = json!({ "leaseId": lease_id });
        }
        self.call("tools.issue", params).await
    }

    /// 撤销工具授权 (`tools.revoke`)。
    pub async fn tools_revoke(
        &self,
        lease_id: &str,
        mut params: Value,
    ) -> Result<Value, HostBridgeError> {
        if let Value::Object(ref mut map) = params {
            map.insert("leaseId".to_string(), Value::String(lease_id.to_string()));
        } else {
            params = json!({ "leaseId": lease_id });
        }
        self.call("tools.revoke", params).await
    }

    /// 读取画布权威快照 (`canvas.read`)。
    pub async fn canvas_read(
        &self,
        lease_id: &str,
        mut params: Value,
    ) -> Result<Value, HostBridgeError> {
        if let Value::Object(ref mut map) = params {
            map.insert("leaseId".to_string(), Value::String(lease_id.to_string()));
        } else {
            params = json!({ "leaseId": lease_id });
        }
        self.call("canvas.read", params).await
    }

    /// 读取媒体字节 (`media.read`)。
    pub async fn media_read(
        &self,
        lease_id: &str,
        mut params: Value,
    ) -> Result<Value, HostBridgeError> {
        if let Value::Object(ref mut map) = params {
            map.insert("leaseId".to_string(), Value::String(lease_id.to_string()));
        } else {
            params = json!({ "leaseId": lease_id });
        }
        self.call("media.read", params).await
    }
}

impl woohaa3_engines::sdk_bridge::HostBridgeInvoker for HostBridgeClient {
    async fn call(
        &self,
        method: &str,
        params: Value,
    ) -> Result<Value, woohaa3_engines::sdk_bridge::BridgeInvokeError> {
        HostBridgeClient::call(self, method, params).await.map_err(|err| {
            woohaa3_engines::sdk_bridge::BridgeInvokeError::new(err.code, err.message)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn host_bridge_call_loopback_and_auth_fields() {
        let temp = TempDir::new().unwrap();
        let sock_path = temp.path().join("host-bridge.sock");
        let endpoint = crate::ipc::IpcEndpoint::UnixSocket(sock_path.clone());
        let listener = crate::ipc::IpcListener::bind(&endpoint).unwrap();

        let token_val = "secret-token-12345";
        let ws_val = "ws-test";
        let lease_val = "hl1.payload.signature";

        // Spawn mock Host Bridge server
        let server_task = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (reader, mut writer) = tokio::io::split(stream);
            let mut reader = BufReader::new(reader);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();

            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["token"], token_val);
            assert_eq!(req["workspaceKey"], ws_val);
            assert_eq!(req["method"], "canvas.read");
            assert_eq!(req["params"]["leaseId"], lease_val);
            assert_eq!(req["params"]["canvasId"], "cv_100");

            let id = req["id"].as_u64().unwrap();
            let resp = json!({
                "id": id,
                "ok": true,
                "result": {
                    "canvasId": "cv_100",
                    "version": 1
                }
            });
            writer
                .write_all(format!("{}\n", resp).as_bytes())
                .await
                .unwrap();
            writer.flush().await.unwrap();
        });

        let config = HostBridgeConfig::new(
            sock_path.to_string_lossy(),
            token_val,
            ws_val,
            Some(lease_val.to_string()),
        );
        let client = HostBridgeClient::new(config);

        let res = client
            .canvas_read(lease_val, json!({ "canvasId": "cv_100" }))
            .await
            .expect("call must succeed");
        assert_eq!(res["canvasId"], "cv_100");
        assert_eq!(res["version"], 1);

        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn host_bridge_error_code_passthrough_and_retryable_classification() {
        let temp = TempDir::new().unwrap();
        let sock_path = temp.path().join("host-bridge-err.sock");
        let endpoint = crate::ipc::IpcEndpoint::UnixSocket(sock_path.clone());
        let listener = crate::ipc::IpcListener::bind(&endpoint).unwrap();

        let server_task = tokio::spawn(async move {
            // First call: method not allowed (non-retryable)
            let stream1 = listener.accept().await.unwrap();
            let (r1, mut w1) = tokio::io::split(stream1);
            let mut r1 = BufReader::new(r1);
            let mut l1 = String::new();
            r1.read_line(&mut l1).await.unwrap();
            let q1: Value = serde_json::from_str(l1.trim()).unwrap();
            let resp1 = json!({
                "id": q1["id"],
                "ok": false,
                "code": "host-method-not-allowed",
                "error": "method not allowed on authority"
            });
            w1.write_all(format!("{}\n", resp1).as_bytes())
                .await
                .unwrap();
            w1.flush().await.unwrap();

            // Second call: host-lease-unavailable (retryable)
            let stream2 = listener.accept().await.unwrap();
            let (r2, mut w2) = tokio::io::split(stream2);
            let mut r2 = BufReader::new(r2);
            let mut l2 = String::new();
            r2.read_line(&mut l2).await.unwrap();
            let q2: Value = serde_json::from_str(l2.trim()).unwrap();
            let resp2 = json!({
                "id": q2["id"],
                "ok": false,
                "code": "host-lease-unavailable",
                "error": "host is warming up authority"
            });
            w2.write_all(format!("{}\n", resp2).as_bytes())
                .await
                .unwrap();
            w2.flush().await.unwrap();
        });

        let config = HostBridgeConfig::new(
            sock_path.to_string_lossy(),
            "token",
            "default",
            Some("hl1.dummy.sig".to_string()),
        );
        let client = HostBridgeClient::new(config);

        // Call 1
        let err1 = client
            .tools_issue("hl1.dummy.sig", json!({ "tool": "bash" }))
            .await
            .unwrap_err();
        assert_eq!(err1.code.as_deref(), Some("host-method-not-allowed"));
        assert!(!err1.retryable);
        assert!(err1.message.contains("method not allowed"));

        // Call 2
        let err2 = client
            .extension_call("hl1.dummy.sig", "oauth.access-token", json!({}))
            .await
            .unwrap_err();
        assert_eq!(err2.code.as_deref(), Some("host-lease-unavailable"));
        assert!(err2.retryable, "host-lease-unavailable must be retryable");

        server_task.await.unwrap();
    }

    #[test]
    fn debug_does_not_leak_token() {
        let sensitive = "very-confidential-token-998877";
        let config = HostBridgeConfig::new("/tmp/sock", sensitive, "ws-alpha", None);
        let debug_config = format!("{config:?}");
        assert!(!debug_config.contains(sensitive));
        assert!(debug_config.contains("[REDACTED]"));

        let client = HostBridgeClient::new(config);
        let debug_client = format!("{client:?}");
        assert!(!debug_client.contains(sensitive));
        assert!(debug_client.contains("[REDACTED]"));
    }

    #[test]
    fn from_identity_file_parses_json() {
        let temp = TempDir::new().unwrap();
        let file = temp.path().join("host-bridge.json");
        std::fs::write(
            &file,
            json!({
                "schemaVersion": 1,
                "token": "tok-abc",
                "key": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "socketPath": "/var/run/host-bridge.sock"
            })
            .to_string(),
        )
        .unwrap();

        let cfg = HostBridgeConfig::from_identity_file(&file, "ws-key", Some("hl1.1.2".into()))
            .unwrap();
        assert_eq!(cfg.endpoint, "/var/run/host-bridge.sock");
        assert_eq!(cfg.token, "tok-abc");
        assert_eq!(cfg.workspace_key, "ws-key");
        assert_eq!(cfg.lease_id.as_deref(), Some("hl1.1.2"));
    }
}
