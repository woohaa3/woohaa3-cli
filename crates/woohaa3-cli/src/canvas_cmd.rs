//! `woohaa3-cli canvas` 桥接与 per-turn RPC 路由。
//!
//! 规范参考：`docs/protocols/host-bridge-v1.md` Section 7。

use std::path::PathBuf;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::host_bridge::HostBridgeClient;

/// Daemon 接收 per-turn `WOOHAA3_TURN_SOCKET` 的 canvas 请求并路由到 Host Bridge。
///
/// 支持方法：
/// - `canvas.context`: 路由到 `bridge.canvas_read`（返回权威快照与 manifest 元数据）
/// - `canvas.resource`: 路由到 `bridge.media_read`（媒体）或 `bridge.canvas_read`（画布只读投影）
/// - `canvas.operation`: 路由到 `bridge.extension_call("canvas.operation", ...)`
///
/// 核心安全约束：权威状态绝不写入 workspace 盘上；仅作为本次 RPC 返回值返回给调用方。
pub async fn handle_turn_canvas_rpc(
    bridge: Option<&HostBridgeClient>,
    lease_id: Option<&str>,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String)> {
    // 校验 tool_scope（发现 != 授权）
    validate_tool_scope(method, params)?;

    let bridge = bridge.ok_or_else(|| {
        (
            -32000,
            "host-lease-unavailable: host bridge client is unavailable".to_string(),
        )
    })?;
    let lease = lease_id.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
        (
            -32000,
            "host-lease-unavailable: missing lease_id for turn".to_string(),
        )
    })?;

    match method {
        "canvas.context" => {
            let res = bridge
                .canvas_read(lease, params.clone())
                .await
                .map_err(|e| {
                    let code = e.code.unwrap_or_else(|| "canvas_error".to_string());
                    (-32000, format!("{code}: {}", e.message))
                })?;
            Ok(json!({
                "ok": true,
                "context": res,
                "manifest": params.get("manifest").cloned().unwrap_or(Value::Null)
            }))
        }
        "canvas.resource" => {
            let is_media = params.get("storageKey").is_some()
                || params
                    .get("path")
                    .and_then(|p| p.as_str())
                    .map(|p| p.starts_with("media/"))
                    .unwrap_or(false);
            let res = if is_media {
                bridge.media_read(lease, params.clone()).await
            } else {
                bridge.canvas_read(lease, params.clone()).await
            }
            .map_err(|e| {
                let code = e.code.unwrap_or_else(|| "canvas_error".to_string());
                (-32000, format!("{code}: {}", e.message))
            })?;
            Ok(json!({
                "ok": true,
                "resource": res,
            }))
        }
        "canvas.operation" => {
            let res = bridge
                .extension_call(lease, "canvas.operation", params.clone())
                .await
                .map_err(|e| {
                    let code = e.code.unwrap_or_else(|| "canvas_error".to_string());
                    (-32000, format!("{code}: {}", e.message))
                })?;
            Ok(json!({
                "ok": true,
                "result": res,
            }))
        }
        other => Err((-32601, format!("host-unknown-method: method {other} not found"))),
    }
}

/// 校验 tool_scope 是否具备当前方法权限。
fn validate_tool_scope(method: &str, params: &Value) -> Result<(), (i32, String)> {
    let raw_scope = params.get("toolScope").or_else(|| params.get("tool_scope"));
    let Some(raw_scope) = raw_scope else {
        return Ok(());
    };

    let mut scopes = Vec::new();
    if let Some(arr) = raw_scope.as_array() {
        for s in arr.iter().filter_map(|v| v.as_str()) {
            scopes.push(s);
        }
    } else if let Some(s) = raw_scope.as_str() {
        for part in s.split(':') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                scopes.push(trimmed);
            }
        }
    }

    if scopes.is_empty() {
        return Ok(());
    }

    let required = match method {
        "canvas.context" => vec!["canvas.read", "canvas.context", "canvas"],
        "canvas.resource" => vec!["canvas.read", "media.read", "canvas"],
        "canvas.operation" => vec!["canvas.operation", "canvas.write", "canvas"],
        _ => vec!["canvas"],
    };

    let allowed = scopes.iter().any(|s| {
        *s == "canvas" || required.iter().any(|r| *s == *r || r.starts_with(&format!("{s}.")))
    });
    if !allowed {
        return Err((
            -32000,
            format!("host-method-not-allowed: tool scope does not permit {method}"),
        ));
    }
    Ok(())
}

/// 执行 `woohaa3-cli canvas` 命令（供 `direct_canvas` 调用）。
///
/// 1. 优先检查 `WOOHAA3_TURN_SOCKET`：非空时通过 `ipc::IpcStream` 向 turn socket 发送 JSON-RPC 请求，
///    返回 daemon / Host Bridge 的权威响应；
/// 2. 当 `WOOHAA3_TURN_SOCKET` 为空（离线模式）时：读取 `WOOHAA3_MANIFEST` / `WOOHAA3_CANVAS_MANIFEST`，
///    缺失时返回 `canvas_offline`，损坏时返回 `invalid_manifest`，完全兼容已有测试。
pub async fn execute_canvas_command(
    action_kind: &str,
    arg1: Option<&str>,
    arg2: Option<&str>,
) -> Value {
    if let Ok(turn_socket) = std::env::var("WOOHAA3_TURN_SOCKET")
        && !turn_socket.trim().is_empty()
    {
        return forward_to_turn_socket(&turn_socket, action_kind, arg1, arg2).await;
    }
    execute_canvas_offline(action_kind, arg1, arg2)
}

async fn forward_to_turn_socket(
    turn_socket: &str,
    action_kind: &str,
    arg1: Option<&str>,
    arg2: Option<&str>,
) -> Value {
    let endpoint = crate::ipc::endpoint_from_str(turn_socket.trim());
    let stream = match crate::ipc::IpcStream::connect(&endpoint).await {
        Ok(s) => s,
        Err(e) => {
            return json!({
                "ok": false,
                "error": {
                    "code": "host-lease-unavailable",
                    "message": format!("failed to connect to turn socket: {e}")
                }
            });
        }
    };

    let method = match action_kind {
        "context" => "canvas.context",
        "resource" => "canvas.resource",
        "operation" => "canvas.operation",
        other => other,
    };

    let mut params = serde_json::Map::new();
    if let Some(m) = read_manifest_value() {
        params.insert("manifest".to_string(), m);
    }
    if let Ok(scope) = std::env::var("WOOHAA3_TOOL_SCOPE") {
        params.insert("toolScope".to_string(), Value::String(scope));
    }
    if let Ok(owner) = std::env::var("WOOHAA3_OWNER") {
        params.insert("owner".to_string(), Value::String(owner));
    }
    if let Ok(cid) = std::env::var("WOOHAA3_CANVAS_ID") {
        params.insert("canvasId".to_string(), Value::String(cid));
    }
    if let Ok(rk) = std::env::var("WOOHAA3_RUN_KEY") {
        params.insert("runKey".to_string(), Value::String(rk));
    }

    match action_kind {
        "resource" => {
            if let Some(path) = arg1 {
                params.insert("path".to_string(), Value::String(path.to_string()));
            }
        }
        "operation" => {
            if let Some(name) = arg1 {
                params.insert("name".to_string(), Value::String(name.to_string()));
            }
            let parsed_params = arg2
                .and_then(|p| serde_json::from_str::<Value>(p).ok())
                .unwrap_or(json!({}));
            params.insert("params".to_string(), parsed_params);
        }
        _ => {}
    }

    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": Value::Object(params),
    });

    let mut payload = match serde_json::to_string(&req) {
        Ok(p) => p,
        Err(e) => {
            return json!({
                "ok": false,
                "error": {
                    "code": "canvas_error",
                    "message": format!("failed to serialize RPC request: {e}")
                }
            });
        }
    };
    payload.push('\n');

    let (reader, mut writer) = tokio::io::split(stream);
    if let Err(e) = writer.write_all(payload.as_bytes()).await {
        return json!({
            "ok": false,
            "error": {
                "code": "host-lease-unavailable",
                "message": format!("failed to write to turn socket: {e}")
            }
        });
    }
    let _ = writer.flush().await;

    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let read_res = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            line.clear();
            let n = buf_reader.read_line(&mut line).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "turn socket closed prematurely",
                ));
            }
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    })
    .await;

    let response_str = match read_res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return json!({
                "ok": false,
                "error": {
                    "code": "host-lease-unavailable",
                    "message": format!("failed to read from turn socket: {e}")
                }
            });
        }
        Err(_) => {
            return json!({
                "ok": false,
                "error": {
                    "code": "host-lease-unavailable",
                    "message": "turn socket request timed out after 30s"
                }
            });
        }
    };

    let resp: Value = match serde_json::from_str(&response_str) {
        Ok(v) => v,
        Err(e) => {
            return json!({
                "ok": false,
                "error": {
                    "code": "canvas_error",
                    "message": format!("invalid JSON-RPC response from turn socket: {e}")
                }
            });
        }
    };

    if let Some(err) = resp.get("error") {
        let msg = err
            .get("message")
            .and_then(|m| m.as_str())
            .unwrap_or("RPC error");
        let code = err.get("code").and_then(|c| c.as_i64());
        let domain_code = if let Some((c, _)) = msg.split_once(':') {
            if c.starts_with("host-") || c.starts_with("bridge-") {
                Some(c.to_string())
            } else {
                None
            }
        } else {
            None
        };
        return json!({
            "ok": false,
            "error": {
                "code": domain_code.unwrap_or_else(|| {
                    code.map(|c| c.to_string()).unwrap_or_else(|| "canvas_error".to_string())
                }),
                "message": msg,
            }
        });
    }

    if let Some(result) = resp.get("result") {
        if result.is_object() && result.get("ok").is_some() {
            return result.clone();
        }
        return json!({
            "ok": true,
            "result": result
        });
    }

    json!({
        "ok": false,
        "error": {
            "code": "canvas_error",
            "message": "unexpected JSON-RPC response without result or error"
        }
    })
}

fn execute_canvas_offline(action_kind: &str, arg1: Option<&str>, arg2: Option<&str>) -> Value {
    let manifest_path = std::env::var_os("WOOHAA3_MANIFEST")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("WOOHAA3_CANVAS_MANIFEST"))
        .map(PathBuf::from);
    let manifest = manifest_path.as_ref().map(|path| {
        std::fs::read(path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).map_err(|e| e.to_string()))
    });
    let offline = || {
        json!({
            "ok": false,
            "error": {"code": "canvas_offline", "message": "canvas host manifest is unavailable"}
        })
    };
    match action_kind {
        "context" => match manifest {
            Some(Ok(value)) => json!({"ok": true, "manifest": value}),
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
        "resource" => match manifest {
            Some(Ok(value)) => json!({"ok": true, "path": arg1, "manifest": value}),
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
        "operation" => match manifest {
            Some(Ok(value)) => {
                let parsed = arg2
                    .and_then(|p| serde_json::from_str::<Value>(p).ok())
                    .unwrap_or(json!({}));
                json!({
                    "ok": true,
                    "operation": arg1.unwrap_or(""),
                    "params": parsed,
                    "manifest": value
                })
            }
            Some(Err(error)) => {
                json!({"ok": false, "error": {"code": "invalid_manifest", "message": error}})
            }
            None => offline(),
        },
        _ => offline(),
    }
}

fn read_manifest_value() -> Option<Value> {
    let manifest_path = std::env::var_os("WOOHAA3_MANIFEST")
        .filter(|value| !value.is_empty())
        .or_else(|| std::env::var_os("WOOHAA3_CANVAS_MANIFEST"))
        .map(PathBuf::from)?;
    let bytes = std::fs::read(&manifest_path).ok()?;
    serde_json::from_slice::<Value>(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_bridge::{HostBridgeClient, HostBridgeConfig};
    use tempfile::TempDir;

    static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[tokio::test]
    async fn canvas_offline_returns_expected_manifest_or_offline_error() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        let temp = TempDir::new().unwrap();
        let manifest_path = temp.path().join("manifest.json");

        // Absent manifest
        unsafe {
            std::env::remove_var("WOOHAA3_TURN_SOCKET");
            std::env::remove_var("WOOHAA3_MANIFEST");
            std::env::remove_var("WOOHAA3_CANVAS_MANIFEST");
        }
        let res = execute_canvas_command("context", None, None).await;
        assert_eq!(res["ok"], json!(false));
        assert_eq!(res["error"]["code"], json!("canvas_offline"));

        // Corrupt manifest
        std::fs::write(&manifest_path, b"corrupt").unwrap();
        unsafe {
            std::env::set_var("WOOHAA3_CANVAS_MANIFEST", &manifest_path);
        }
        let res = execute_canvas_command("context", None, None).await;
        assert_eq!(res["ok"], json!(false));
        assert_eq!(res["error"]["code"], json!("invalid_manifest"));

        // Valid manifest
        std::fs::write(&manifest_path, br#"{"canvas_id": "cv_test"}"#).unwrap();
        let res = execute_canvas_command("context", None, None).await;
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["manifest"]["canvas_id"], "cv_test");

        // Clean up env
        unsafe {
            std::env::remove_var("WOOHAA3_CANVAS_MANIFEST");
        }
    }

    #[tokio::test]
    async fn handle_turn_canvas_rpc_routes_to_mock_host_bridge_without_disk_write() {
        let temp = TempDir::new().unwrap();
        let bridge_sock = temp.path().join("host-bridge.sock");
        let bridge_ep = crate::ipc::IpcEndpoint::UnixSocket(bridge_sock.clone());
        let bridge_listener = crate::ipc::IpcListener::bind(&bridge_ep).unwrap();

        let bridge_task = tokio::spawn(async move {
            // Serve 3 requests: canvas.context -> canvas.read, canvas.resource -> media.read, canvas.operation -> extension.call
            for expected_method in ["canvas.read", "media.read", "extension.call"] {
                let stream = bridge_listener.accept().await.unwrap();
                let (r, mut w) = tokio::io::split(stream);
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                let q: Value = serde_json::from_str(line.trim()).unwrap();
                assert_eq!(q["method"], expected_method);

                let id = q["id"].as_u64().unwrap();
                let result_payload = match expected_method {
                    "canvas.read" => json!({ "doc": "authoritative-ydoc-snapshot" }),
                    "media.read" => {
                        json!({ "bytes": "aGVsbG8=", "contentType": "image/png" })
                    }
                    "extension.call" => json!({ "updated": true, "operation": "apply" }),
                    _ => json!({}),
                };
                let resp = json!({
                    "id": id,
                    "ok": true,
                    "result": result_payload
                });
                w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
                w.flush().await.unwrap();
            }
        });

        let config = HostBridgeConfig::new(
            bridge_sock.to_string_lossy(),
            "secret-token",
            "ws-1",
            Some("hl1.dummy.sig".to_string()),
        );
        let bridge_client = HostBridgeClient::new(config);

        // 1. canvas.context
        let ctx = handle_turn_canvas_rpc(
            Some(&bridge_client),
            Some("hl1.dummy.sig"),
            "canvas.context",
            &json!({ "toolScope": "canvas.read", "canvasId": "cv_1" }),
        )
        .await
        .unwrap();
        assert_eq!(ctx["ok"], json!(true));
        assert_eq!(ctx["context"]["doc"], "authoritative-ydoc-snapshot");

        // 2. canvas.resource (media)
        let res = handle_turn_canvas_rpc(
            Some(&bridge_client),
            Some("hl1.dummy.sig"),
            "canvas.resource",
            &json!({ "toolScope": "media.read", "storageKey": "media/ab/1.png" }),
        )
        .await
        .unwrap();
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["resource"]["contentType"], "image/png");

        // 3. canvas.operation
        let op = handle_turn_canvas_rpc(
            Some(&bridge_client),
            Some("hl1.dummy.sig"),
            "canvas.operation",
            &json!({ "toolScope": "canvas.operation", "name": "apply", "params": {} }),
        )
        .await
        .unwrap();
        assert_eq!(op["ok"], json!(true));
        assert_eq!(op["result"]["updated"], true);

        // Verify no files written to temp directory
        let files: Vec<_> = std::fs::read_dir(temp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            files,
            vec!["host-bridge.sock"],
            "no authoritative state should be written to disk"
        );

        bridge_task.await.unwrap();
    }

    #[tokio::test]
    async fn handle_turn_canvas_rpc_rejects_unauthorized_tool_scope() {
        let err = handle_turn_canvas_rpc(
            None,
            Some("hl1.dummy.sig"),
            "canvas.operation",
            &json!({ "toolScope": "canvas.read" }),
        )
        .await
        .unwrap_err();

        assert_eq!(err.0, -32000);
        assert!(err.1.contains("host-method-not-allowed"));
    }

    #[tokio::test]
    async fn forward_to_turn_socket_end_to_end() {
        let _lock = TEST_ENV_LOCK.lock().unwrap();
        let temp = TempDir::new().unwrap();
        let turn_sock = temp.path().join("turn.sock");
        let turn_ep = crate::ipc::IpcEndpoint::UnixSocket(turn_sock.clone());
        let turn_listener = crate::ipc::IpcListener::bind(&turn_ep).unwrap();

        // Spawn mock turn socket listener that answers JSON-RPC canvas.context
        let turn_server = tokio::spawn(async move {
            let stream = turn_listener.accept().await.unwrap();
            let (r, mut w) = tokio::io::split(stream);
            let mut reader = BufReader::new(r);
            let mut line = String::new();
            reader.read_line(&mut line).await.unwrap();

            let req: Value = serde_json::from_str(line.trim()).unwrap();
            assert_eq!(req["method"], "canvas.context");

            let id = req["id"].as_i64().unwrap();
            let resp = json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "ok": true,
                    "authoritative": true,
                    "canvas": "y-doc-data"
                }
            });
            w.write_all(format!("{}\n", resp).as_bytes()).await.unwrap();
            w.flush().await.unwrap();
        });

        unsafe {
            std::env::set_var("WOOHAA3_TURN_SOCKET", turn_sock.to_string_lossy().as_ref());
        }

        let res = execute_canvas_command("context", None, None).await;
        assert_eq!(res["ok"], json!(true));
        assert_eq!(res["authoritative"], json!(true));
        assert_eq!(res["canvas"], json!("y-doc-data"));

        unsafe {
            std::env::remove_var("WOOHAA3_TURN_SOCKET");
        }

        turn_server.await.unwrap();
    }
}
