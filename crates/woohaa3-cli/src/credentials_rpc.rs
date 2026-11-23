//! `credentials.*` JSON-RPC 2.0 处理器（遵循 `docs/protocols/credentials-v1.md`）。
//!
//! Write-only 约束：任何 RPC 响应与错误消息绝不回传明文 `apiKey`。

use serde::Deserialize;
use serde_json::{Value, json};
use std::time::Duration;
use woohaa3_secrets::{
    CredentialVault, ImportLegacyInput, ListCredentialsFilter, SaveCredentialInput, SecretError,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GetCredentialParams {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    provider_id: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeleteCredentialParams {
    id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestCredentialParams {
    id: String,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
}

pub fn is_credentials_rpc_method(method: &str) -> bool {
    matches!(
        method,
        "credentials.list"
            | "credentials.get"
            | "credentials.save"
            | "credentials.delete"
            | "credentials.test"
            | "credentials.importLegacy"
    )
}

fn map_secret_err(err: SecretError) -> (i32, String) {
    match err {
        SecretError::InvalidInput(msg) => (-32602, msg),
        other => (-32603, other.to_string()),
    }
}

pub async fn dispatch_credentials_rpc(
    vault: &CredentialVault,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String)> {
    match method {
        "credentials.list" => {
            let filter: ListCredentialsFilter = if params.is_null() {
                ListCredentialsFilter::default()
            } else {
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?
            };
            let credentials = vault.list(&filter).map_err(map_secret_err)?;
            Ok(json!({ "credentials": credentials }))
        }
        "credentials.get" => {
            let req: GetCredentialParams =
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
            let credential = if let Some(id) = req.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                vault.get(id).map_err(map_secret_err)?
            } else if let Some(pid) = req
                .provider_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                vault
                    .get_by_provider_id(pid, req.scope.as_deref())
                    .map_err(map_secret_err)?
            } else {
                return Err((-32602, "id or providerId is required".to_string()));
            };
            Ok(json!({ "credential": credential }))
        }
        "credentials.save" => {
            let req: SaveCredentialInput =
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
            let credential = vault.save(req).map_err(map_secret_err)?;
            Ok(json!({ "credential": credential }))
        }
        "credentials.delete" => {
            let req: DeleteCredentialParams =
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
            let deleted = vault.delete(&req.id).map_err(map_secret_err)?;
            Ok(json!({ "deleted": deleted }))
        }
        "credentials.importLegacy" => {
            let req: ImportLegacyInput =
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
            let result = vault.import_legacy(req).map_err(map_secret_err)?;
            serde_json::to_value(result).map_err(|e| (-32603, e.to_string()))
        }
        "credentials.test" => {
            let req: TestCredentialParams =
                serde_json::from_value(params.clone()).map_err(|e| (-32602, e.to_string()))?;
            test_credential(vault, &req).await
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

async fn test_credential(
    vault: &CredentialVault,
    req: &TestCredentialParams,
) -> Result<Value, (i32, String)> {
    let preferred: Vec<&str> = match req.protocol.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(proto) => vec![proto, "chat-completions", "responses", "messages"],
        None => vec!["chat-completions", "responses", "messages"],
    };
    let Some((resolved, matched_proto, matched_url)) = vault
        .resolve_endpoint_and_secret(&req.id, &preferred)
        .map_err(map_secret_err)?
    else {
        return Ok(json!({
            "ok": false,
            "message": "凭据不存在或尚未配置 API Key"
        }));
    };

    let base_url = req
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(matched_url)
        .unwrap_or_default();
    if base_url.is_empty() {
        return Ok(json!({
            "ok": false,
            "message": "未配置可测试的服务地址（baseUrl）"
        }));
    }

    let protocol = req
        .protocol
        .as_deref()
        .or(matched_proto.as_deref())
        .unwrap_or("chat-completions");
    let url = format!("{}/models", base_url.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .map_err(|e| (-32603, e.to_string()))?;
    let mut builder = client.get(&url);
    if protocol.eq_ignore_ascii_case("messages") || protocol.eq_ignore_ascii_case("anthropic-messages") {
        builder = builder
            .header("x-api-key", resolved.api_key())
            .header("anthropic-version", "2023-06-01");
    } else {
        builder = builder.bearer_auth(resolved.api_key());
    }

    match builder.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let ok = resp.status().is_success();
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            let model_count = body
                .get("data")
                .and_then(Value::as_array)
                .map(|arr| arr.len());
            Ok(json!({
                "ok": ok,
                "status": status,
                "modelCount": model_count,
                "message": if ok {
                    match model_count {
                        Some(n) => format!("连接正常（HTTP {status}，发现 {n} 个模型）"),
                        None => format!("连接正常（HTTP {status}）"),
                    }
                } else {
                    format!("上游返回 HTTP {status}")
                }
            }))
        }
        Err(err) => {
            // Scrub secret if it ever appeared in error string
            let msg = err.to_string().replace(resolved.api_key(), "[REDACTED]");
            Ok(json!({
                "ok": false,
                "message": format!("请求失败: {msg}")
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn credentials_rpc_round_trip_never_returns_plaintext() {
        let dir = tempdir().unwrap();
        let vault = CredentialVault::open_with_master_key(dir.path(), [0x11u8; 32]).unwrap();
        let secret = "sk-rpc-write-only-secret-55667788";

        let saved = dispatch_credentials_rpc(
            &vault,
            "credentials.save",
            &json!({
                "id": "provider:tokenhub",
                "scope": "site",
                "providerId": "tokenhub",
                "name": "TokenHub",
                "endpoints": [{ "protocol": "chat-completions", "baseUrl": "https://tokenhub.tencentmaas.com/v1" }],
                "apiKey": secret
            }),
        )
        .await
        .unwrap();
        assert!(!saved.to_string().contains(secret));
        assert_eq!(saved["credential"]["credentialConfigured"], json!(true));
        assert_eq!(saved["credential"]["maskedKey"], json!("sk-****7788"));

        let listed = dispatch_credentials_rpc(&vault, "credentials.list", &json!({}))
            .await
            .unwrap();
        assert!(!listed.to_string().contains(secret));
        assert_eq!(listed["credentials"].as_array().unwrap().len(), 1);

        let got = dispatch_credentials_rpc(
            &vault,
            "credentials.get",
            &json!({ "providerId": "tokenhub" }),
        )
        .await
        .unwrap();
        assert!(!got.to_string().contains(secret));
        assert_eq!(got["credential"]["id"], json!("provider:tokenhub"));

        let deleted = dispatch_credentials_rpc(
            &vault,
            "credentials.delete",
            &json!({ "id": "provider:tokenhub" }),
        )
        .await
        .unwrap();
        assert_eq!(deleted["deleted"], json!(true));
    }
}
