//! `workspace.*` 19 个 JSON-RPC 方法的严格分发层。
//!
//! 1:1 对齐旧 TypeScript `workspace-rpc.ts` 与 `docs/protocols/workspace-v1.md`：
//! - 非桌面/未配置 `canvasWorkspaceRoot`（`service` 为 `None`）时，全部 19 个 `workspace.*`
//!   RPC 统一返回 `-32002` / `workspace-unavailable`；
//! - 所有参数对象严格白名单校验，任何多余字段或非法句柄立即以 `-32003` /
//!   `workspace-forbidden` 拒绝（防止参数走私到达路径解析层）。

use std::sync::Arc;

use serde_json::{Map, Value, json};
use woohaa3_workspace::service::{
    CanvasIdentity, CanvasWorkspaceHandle, CanvasWorkspacesService, ExpectedHash, LeaseIdentity,
    LeaseStatus, MAX_SAFE_INTEGER, ReleaseOutcome, SettleInput, WorkspaceExecuteInput,
    WorkspaceMigrateInput, WorkspaceQueryInput, WorkspaceServiceError, WorkspaceServiceErrorCode,
    WorkspaceWriteInput, decode_canvas_workspace_handle, is_hex64, validate_allowed_fields,
};

/// 全部 19 个 `workspace.*` RPC 方法名（9 个目录/租约类 + 10 个句柄类）。
pub const WORKSPACE_RPC_METHODS: &[&str] = &[
    // 9 个目录/租约类
    "workspace.acquire",
    "workspace.lookup",
    "workspace.settle",
    "workspace.leases",
    "workspace.settings",
    "workspace.location",
    "workspace.clean",
    "workspace.migrate",
    "workspace.cancelMigration",
    // 10 个句柄类
    "workspace.release",
    "workspace.cancel",
    "workspace.list",
    "workspace.assetBytes",
    "workspace.read",
    "workspace.mkdir",
    "workspace.write",
    "workspace.execute",
    "workspace.query",
    "workspace.stop",
];

/// 判断方法名是否属于 19 个 `workspace.*` 服务 RPC。
pub fn is_workspace_rpc_method(method: &str) -> bool {
    WORKSPACE_RPC_METHODS.contains(&method)
}

/// 分发全部 19 个 `workspace.*` JSON-RPC 请求。
///
/// 当 `service` 为 `None`（非桌面或未配置 `canvasWorkspaceRoot`）时，所有 19 个
/// `workspace.*` 方法统一返回 `workspace-unavailable`（`-32002`）。
pub async fn dispatch_workspace_rpc(
    service: Option<&Arc<CanvasWorkspacesService>>,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String, Option<Value>)> {
    let Some(svc) = service else {
        if is_workspace_rpc_method(method) || method.starts_with("workspace.") {
            return Err(
                WorkspaceServiceError::unavailable("当前宿主没有桌面工作目录能力").to_rpc_error(),
            );
        }
        return Err((
            -32601,
            format!("method not found: {method}"),
            Some(json!({ "code": "method-not-found" })),
        ));
    };

    dispatch_inner(svc, method, params)
        .await
        .map_err(|err| err.to_rpc_error())
}

async fn dispatch_inner(
    service: &CanvasWorkspacesService,
    method: &str,
    value: &Value,
) -> Result<Value, WorkspaceServiceError> {
    match method {
        "workspace.settings" => {
            let empty_obj = json!({});
            let target = if value.is_null() { &empty_obj } else { value };
            validate_allowed_fields(target, &[])?;
            to_json(service.settings())
        }
        "workspace.leases" => {
            let empty_obj = json!({});
            let target = if value.is_null() { &empty_obj } else { value };
            validate_allowed_fields(target, &[])?;
            to_json(service.leases())
        }
        "workspace.location" => {
            let p = validate_allowed_fields(value, &["owner", "canvasId"])?;
            let canvas = CanvasIdentity {
                owner: required_text(p, "owner", 512)?,
                canvas_id: required_text(p, "canvasId", 512)?,
            };
            let loc = service.location(&canvas)?;
            Ok(Value::String(loc))
        }
        "workspace.clean" => {
            let p = validate_allowed_fields(value, &["owner", "canvasId"])?;
            let canvas = CanvasIdentity {
                owner: required_text(p, "owner", 512)?,
                canvas_id: required_text(p, "canvasId", 512)?,
            };
            to_json(service.clean(&canvas).await?)
        }
        "workspace.acquire" => {
            let p = validate_allowed_fields(value, &["owner", "canvasId", "requestId"])?;
            let identity = LeaseIdentity {
                owner: required_text(p, "owner", 512)?,
                canvas_id: required_text(p, "canvasId", 512)?,
                request_id: required_text(p, "requestId", 512)?,
            };
            to_json(service.acquire(identity).await?)
        }
        "workspace.lookup" => {
            let p = validate_allowed_fields(value, &["owner", "canvasId", "requestId"])?;
            let identity = LeaseIdentity {
                owner: required_text(p, "owner", 512)?,
                canvas_id: required_text(p, "canvasId", 512)?,
                request_id: required_text(p, "requestId", 512)?,
            };
            to_json(service.lookup(&identity)?)
        }
        "workspace.settle" => {
            let p =
                validate_allowed_fields(value, &["owner", "canvasId", "requestId", "outcome"])?;
            let outcome = match p.get("outcome").and_then(Value::as_str) {
                Some("active") => LeaseStatus::Active,
                Some("terminal") => LeaseStatus::Terminal,
                Some("unknown") => LeaseStatus::Unknown,
                Some("cancelled") => LeaseStatus::Cancelled,
                _ => return Err(invalid_request()),
            };
            service
                .settle(SettleInput {
                    owner: required_text(p, "owner", 512)?,
                    canvas_id: required_text(p, "canvasId", 512)?,
                    request_id: required_text(p, "requestId", 512)?,
                    outcome,
                })
                .await?;
            Ok(Value::Null)
        }
        "workspace.migrate" => {
            let p = validate_allowed_fields(
                value,
                &["operationId", "targetPath", "expectedRootRevision"],
            )?;
            let input = WorkspaceMigrateInput {
                operation_id: required_text(p, "operationId", 256)?,
                target_path: required_text(p, "targetPath", 32_768)?,
                expected_root_revision: required_integer(p, "expectedRootRevision", 1)?,
            };
            to_json(service.migrate(input).await?)
        }
        "workspace.cancelMigration" => {
            let p = validate_allowed_fields(value, &["operationId"])?;
            let op_id = required_text(p, "operationId", 256)?;
            to_json(service.cancel_migration(&op_id).await?)
        }
        // --- 10 个句柄类方法 ---
        "workspace.release" => {
            let p = validate_allowed_fields(value, &["handle", "outcome"])?;
            let handle = required_handle(p)?;
            let outcome = match p.get("outcome").and_then(Value::as_str) {
                Some("terminal") => ReleaseOutcome::Terminal,
                Some("unknown") => ReleaseOutcome::Unknown,
                _ => return Err(invalid_request()),
            };
            service.release(&handle, outcome).await?;
            Ok(Value::Null)
        }
        "workspace.cancel" => {
            let p = validate_allowed_fields(value, &["handle"])?;
            let handle = required_handle(p)?;
            service.cancel(&handle).await?;
            Ok(Value::Null)
        }
        "workspace.list" => {
            let p = validate_allowed_fields(value, &["handle", "path"])?;
            let handle = required_handle(p)?;
            let path = match p.get("path") {
                None => None,
                Some(v) => Some(parse_text(v, 32_768)?),
            };
            to_json(service.list(&handle, path.as_deref()).await?)
        }
        "workspace.assetBytes" => {
            let p = validate_allowed_fields(value, &["handle", "path"])?;
            let handle = required_handle(p)?;
            let path = required_text(p, "path", 32_768)?;
            to_json(service.asset_bytes(&handle, &path).await?)
        }
        "workspace.read" => {
            let p = validate_allowed_fields(value, &["handle", "path"])?;
            let handle = required_handle(p)?;
            let path = required_text(p, "path", 32_768)?;
            to_json(service.read(&handle, &path).await?)
        }
        "workspace.mkdir" => {
            let p = validate_allowed_fields(value, &["handle", "path"])?;
            let handle = required_handle(p)?;
            let path = required_text(p, "path", 32_768)?;
            service.mkdir(&handle, &path).await?;
            Ok(Value::Null)
        }
        "workspace.write" => {
            let p = validate_allowed_fields(value, &["handle", "input"])?;
            let handle = required_handle(p)?;
            let input_val = p.get("input").ok_or_else(invalid_request)?;
            let input_obj = validate_allowed_fields(input_val, &["path", "content", "expectedHash"])?;
            let path = required_text(input_obj, "path", 32_768)?;
            let content = input_obj
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(invalid_request)?
                .to_owned();
            let expected_hash = match input_obj.get("expectedHash") {
                None => ExpectedHash::Any,
                Some(Value::Null) => ExpectedHash::MustNotExist,
                Some(Value::String(s)) if is_hex64(s) => ExpectedHash::MustMatch(s.clone()),
                Some(_) => return Err(invalid_request()),
            };
            to_json(
                service
                    .write(
                        &handle,
                        WorkspaceWriteInput {
                            path,
                            content,
                            expected_hash,
                        },
                    )
                    .await?,
            )
        }
        "workspace.execute" => {
            let p = validate_allowed_fields(value, &["handle", "input"])?;
            let handle = required_handle(p)?;
            let input_val = p.get("input").ok_or_else(invalid_request)?;
            let input_obj = validate_allowed_fields(
                input_val,
                &["operationId", "command", "args", "cwd", "shell"],
            )?;
            let operation_id = required_text(input_obj, "operationId", 256)?;
            let command = required_text(input_obj, "command", 32_768)?;
            let args = match input_obj.get("args") {
                None => None,
                Some(Value::Array(items)) => {
                    let mut parsed = Vec::with_capacity(items.len());
                    for item in items {
                        let s = item.as_str().ok_or_else(invalid_request)?;
                        if s.contains('\0') {
                            return Err(invalid_request());
                        }
                        parsed.push(s.to_owned());
                    }
                    Some(parsed)
                }
                Some(_) => return Err(invalid_request()),
            };
            let cwd = match input_obj.get("cwd") {
                None => None,
                Some(v) => Some(parse_text(v, 32_768)?),
            };
            let shell = match input_obj.get("shell") {
                None => None,
                Some(Value::Bool(b)) => Some(*b),
                Some(_) => return Err(invalid_request()),
            };
            to_json(
                service
                    .execute(
                        &handle,
                        WorkspaceExecuteInput {
                            operation_id,
                            command,
                            args,
                            cwd,
                            shell,
                        },
                    )
                    .await?,
            )
        }
        "workspace.query" => {
            let p = validate_allowed_fields(value, &["handle", "input"])?;
            let handle = required_handle(p)?;
            let input_val = p.get("input").ok_or_else(invalid_request)?;
            let input_obj = validate_allowed_fields(input_val, &["executionId", "after"])?;
            let execution_id = required_text(input_obj, "executionId", 64)?;
            let after = match input_obj.get("after") {
                None => None,
                Some(v) => Some(parse_integer(v, 0)?),
            };
            to_json(
                service
                    .query(
                        &handle,
                        WorkspaceQueryInput {
                            execution_id,
                            after,
                        },
                    )
                    .await?,
            )
        }
        "workspace.stop" => {
            let p = validate_allowed_fields(value, &["handle", "executionId"])?;
            let handle = required_handle(p)?;
            let execution_id = required_text(p, "executionId", 64)?;
            to_json(service.stop(&handle, &execution_id).await?)
        }
        _ => Err(invalid_request()),
    }
}

fn invalid_request() -> WorkspaceServiceError {
    WorkspaceServiceError::new(
        WorkspaceServiceErrorCode::Forbidden,
        "工作目录请求格式无效",
    )
}

fn required_handle(p: &Map<String, Value>) -> Result<CanvasWorkspaceHandle, WorkspaceServiceError> {
    let val = p.get("handle").ok_or_else(invalid_request)?;
    decode_canvas_workspace_handle(val).ok_or_else(invalid_request)
}

fn required_text(
    p: &Map<String, Value>,
    field: &str,
    limit: usize,
) -> Result<String, WorkspaceServiceError> {
    let val = p.get(field).ok_or_else(invalid_request)?;
    parse_text(val, limit)
}

fn parse_text(value: &Value, limit: usize) -> Result<String, WorkspaceServiceError> {
    let s = value.as_str().ok_or_else(invalid_request)?;
    if s.is_empty() || s.contains('\0') || s.encode_utf16().count() > limit {
        return Err(invalid_request());
    }
    Ok(s.to_owned())
}

fn required_integer(
    p: &Map<String, Value>,
    field: &str,
    minimum: u64,
) -> Result<u64, WorkspaceServiceError> {
    let val = p.get(field).ok_or_else(invalid_request)?;
    parse_integer(val, minimum)
}

fn parse_integer(value: &Value, minimum: u64) -> Result<u64, WorkspaceServiceError> {
    let n = value.as_u64().ok_or_else(invalid_request)?;
    if n < minimum || n > MAX_SAFE_INTEGER {
        return Err(invalid_request());
    }
    Ok(n)
}

fn to_json<T: serde::Serialize>(val: T) -> Result<Value, WorkspaceServiceError> {
    serde_json::to_value(val).map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))
}
