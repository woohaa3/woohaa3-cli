#[path = "../../woohaa3-cli/src/workspace_rpc.rs"]
mod workspace_rpc;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use woohaa3_workspace::{
    CanvasIdentity, CanvasWorkspaceHandle, CanvasWorkspacesOptions, CanvasWorkspacesService,
    ExecutionStatus, ExpectedHash, LeaseIdentity, LeaseStatus, MigrationPhase, ReleaseOutcome,
    SettleInput, WorkspaceExecuteInput, WorkspaceMigrateInput, WorkspaceQueryInput,
    WorkspaceServiceErrorCode, WorkspaceWriteInput,
};
use workspace_rpc::{WORKSPACE_RPC_METHODS, dispatch_workspace_rpc, is_workspace_rpc_method};

struct Fixture {
    _dir: TempDir,
    root: PathBuf,
    options: CanvasWorkspacesOptions,
    service: Arc<CanvasWorkspacesService>,
}

impl Fixture {
    fn new() -> Self {
        Self::with_protected(Vec::new())
    }

    fn with_protected(extra_protected: Vec<PathBuf>) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path().to_path_buf();
        let options = CanvasWorkspacesOptions {
            state_dir: root.join("state"),
            default_root: root.join("files"),
            profile_key: "test-profile".to_owned(),
            protected_paths: extra_protected,
        };
        let service =
            Arc::new(CanvasWorkspacesService::open(options.clone()).expect("open service"));
        Self {
            _dir: dir,
            root,
            options,
            service,
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn assert_rpc_err_code(
    res: Result<Value, (i32, String, Option<Value>)>,
    expected_rpc_code: i32,
    expected_str_code: &str,
) {
    let err = res.expect_err("expected rpc error");
    assert_eq!(err.0, expected_rpc_code, "unexpected numeric code: {err:?}");
    let code = err
        .2
        .as_ref()
        .and_then(|d| d.get("code"))
        .and_then(Value::as_str);
    assert_eq!(
        code,
        Some(expected_str_code),
        "unexpected string code: {err:?}"
    );
}

async fn wait_until<T, F, Fut>(mut read: F, accept: impl Fn(&T) -> bool) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    for _ in 0..400 {
        let value = read().await;
        if accept(&value) {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("condition did not converge within timeout");
}

// ---------------------------------------------------------------------------
// 1. 非桌面门禁：service = None 时全部 19 个 RPC 统一返回 workspace-unavailable
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_desktop_gate_returns_workspace_unavailable_for_all_19_methods() {
    assert_eq!(WORKSPACE_RPC_METHODS.len(), 19);
    for &method in WORKSPACE_RPC_METHODS {
        assert!(is_workspace_rpc_method(method));
        let res = dispatch_workspace_rpc(None, method, &json!({})).await;
        assert_rpc_err_code(res, -32002, "workspace-unavailable");
    }
    // 非 workspace 方法仍返回 -32601
    let other = dispatch_workspace_rpc(None, "daemon.ping", &json!({})).await;
    assert_rpc_err_code(other, -32601, "method-not-found");
}

// ---------------------------------------------------------------------------
// 2. 全部 19 个 RPC 端到端闭环测试 + 严格参数/句柄校验
// ---------------------------------------------------------------------------

#[tokio::test]
async fn all_19_workspace_rpcs_end_to_end_and_strict_validation() {
    let f = Fixture::new();
    let svc = Some(&f.service);

    // 1. workspace.settings
    let settings = dispatch_workspace_rpc(svc, "workspace.settings", &json!({}))
        .await
        .expect("settings");
    assert_eq!(settings["available"], json!(true));
    assert_eq!(settings["rootRevision"], json!(1));
    assert_eq!(settings["generation"], json!(1));
    assert!(settings.get("migration").is_none());

    // 拒绝多余参数（参数走私）
    assert_rpc_err_code(
        dispatch_workspace_rpc(svc, "workspace.settings", &json!({"extra": 1})).await,
        -32003,
        "workspace-forbidden",
    );

    // 2. workspace.acquire（幂等 + 确定性 SHA-256 directoryKey / runKey）
    let h_val = dispatch_workspace_rpc(
        svc,
        "workspace.acquire",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-1" }),
    )
    .await
    .expect("acquire");
    let h_again = dispatch_workspace_rpc(
        svc,
        "workspace.acquire",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-1" }),
    )
    .await
    .expect("acquire idempotent");
    assert_eq!(h_val, h_again);

    let inst = sha256_hex(b"test-profile");
    let expected_dir_key = sha256_hex(
        serde_json::to_string(&[&inst, "alice", "cv-1"])
            .unwrap()
            .as_bytes(),
    );
    let expected_run_key = sha256_hex(
        serde_json::to_string(&["alice", "req-1"])
            .unwrap()
            .as_bytes(),
    );
    assert_eq!(h_val["schemaVersion"], json!(1));
    assert_eq!(h_val["directoryKey"], json!(expected_dir_key));
    assert_eq!(h_val["runKey"], json!(expected_run_key));
    assert_eq!(h_val["generation"], json!(1));

    // 3. workspace.lookup
    let looked = dispatch_workspace_rpc(
        svc,
        "workspace.lookup",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-1" }),
    )
    .await
    .expect("lookup");
    assert_eq!(looked, h_val);
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.lookup",
            &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "missing" }),
        )
        .await,
        -32003,
        "workspace-forbidden",
    );

    // 4. workspace.leases（不泄漏 key / 路径）
    let leases = dispatch_workspace_rpc(svc, "workspace.leases", &json!({}))
        .await
        .expect("leases");
    let arr = leases.as_array().expect("leases array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["owner"], json!("alice"));
    assert_eq!(arr[0]["status"], json!("active"));
    assert!(arr[0].get("directoryKey").is_none());

    // 5. workspace.location
    let loc = dispatch_workspace_rpc(
        svc,
        "workspace.location",
        &json!({ "owner": "alice", "canvasId": "cv-1" }),
    )
    .await
    .expect("location");
    assert!(loc.as_str().unwrap().ends_with(&expected_dir_key));
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.location",
            &json!({ "owner": "alice", "canvasId": "unknown-canvas" }),
        )
        .await,
        -32002,
        "workspace-unavailable",
    );

    // 6. workspace.mkdir
    let mk = dispatch_workspace_rpc(
        svc,
        "workspace.mkdir",
        &json!({ "handle": h_val, "path": "shared/sub/dir" }),
    )
    .await
    .expect("mkdir");
    assert_eq!(mk, Value::Null);

    // 7. workspace.write（expectedHash: null 首次创建 + 冲突校验 + hash CAS）
    let w1 = dispatch_workspace_rpc(
        svc,
        "workspace.write",
        &json!({
            "handle": h_val,
            "input": { "path": "shared/sub/note.txt", "content": "hello 世界", "expectedHash": null }
        }),
    )
    .await
    .expect("write create");
    let h1 = w1["hash"].as_str().unwrap().to_owned();
    assert_eq!(h1, sha256_hex("hello 世界".as_bytes()));

    // 再次 expectedHash: null 必须冲突
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.write",
            &json!({
                "handle": h_val,
                "input": { "path": "shared/sub/note.txt", "content": "boom", "expectedHash": null }
            }),
        )
        .await,
        -32003,
        "workspace-conflict",
    );
    // 错误的 64 hex expectedHash 必须冲突
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.write",
            &json!({
                "handle": h_val,
                "input": { "path": "shared/sub/note.txt", "content": "boom", "expectedHash": "0".repeat(64) }
            }),
        )
        .await,
        -32003,
        "workspace-conflict",
    );
    // 非法格式 expectedHash 必须 workspace-forbidden
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.write",
            &json!({
                "handle": h_val,
                "input": { "path": "shared/sub/note.txt", "content": "boom", "expectedHash": "not-a-hash" }
            }),
        )
        .await,
        -32003,
        "workspace-forbidden",
    );
    // 匹配 expectedHash 写入成功
    let w2 = dispatch_workspace_rpc(
        svc,
        "workspace.write",
        &json!({
            "handle": h_val,
            "input": { "path": "shared/sub/note.txt", "content": "updated!", "expectedHash": h1 }
        }),
    )
    .await
    .expect("write cas");
    let h2 = w2["hash"].as_str().unwrap().to_owned();
    assert_eq!(h2, sha256_hex(b"updated!"));

    // 8. workspace.read
    let rd = dispatch_workspace_rpc(
        svc,
        "workspace.read",
        &json!({ "handle": h_val, "path": "shared/sub/note.txt" }),
    )
    .await
    .expect("read");
    assert_eq!(rd["content"], json!("updated!"));
    assert_eq!(rd["hash"], json!(h2));

    // 9. workspace.assetBytes（对齐旧 canvas-workspaces.ts 返回 { bytesBase64, fileName }）
    let raw_bin = [0x89u8, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00];
    fs::write(
        Path::new(loc.as_str().unwrap()).join("shared/sample.png"),
        raw_bin,
    )
    .unwrap();
    let asset = dispatch_workspace_rpc(
        svc,
        "workspace.assetBytes",
        &json!({ "handle": h_val, "path": "shared/sample.png" }),
    )
    .await
    .expect("assetBytes");
    assert_eq!(asset["fileName"], json!("sample.png"));
    assert_eq!(
        asset["bytesBase64"],
        json!(base64::engine::general_purpose::STANDARD.encode(raw_bin))
    );

    // 10. workspace.list（跳过 .woohaa* 前缀与符号链接）
    let listed = dispatch_workspace_rpc(svc, "workspace.list", &json!({ "handle": h_val }))
        .await
        .expect("list root");
    let names: Vec<&str> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"shared"));
    assert!(names.contains(&"runs"));
    assert!(!names.iter().any(|n| n.starts_with(".woohaa")));

    // 严格句柄校验：多一个字段立即 workspace-forbidden
    let mut forged = h_val.clone();
    forged
        .as_object_mut()
        .unwrap()
        .insert("extra".to_owned(), json!(true));
    assert_rpc_err_code(
        dispatch_workspace_rpc(svc, "workspace.list", &json!({ "handle": forged })).await,
        -32003,
        "workspace-forbidden",
    );

    // 11. workspace.execute + 12. workspace.query
    let exec_res = dispatch_workspace_rpc(
        svc,
        "workspace.execute",
        &json!({
            "handle": h_val,
            "input": {
                "operationId": "op-echo",
                "command": "printf 'out-1\\n'; printf 'err-1\\n' >&2",
                "shell": true
            }
        }),
    )
    .await
    .expect("execute");
    let exec_id = exec_res["executionId"].as_str().unwrap().to_owned();

    // 幂等重放返回同一 executionId
    let exec_replay = dispatch_workspace_rpc(
        svc,
        "workspace.execute",
        &json!({
            "handle": h_val,
            "input": {
                "operationId": "op-echo",
                "command": "printf 'out-1\\n'; printf 'err-1\\n' >&2",
                "shell": true
            }
        }),
    )
    .await
    .expect("execute replay");
    assert_eq!(exec_replay["executionId"], json!(exec_id));

    // 同 operationId 不同命令 → workspace-conflict
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.execute",
            &json!({
                "handle": h_val,
                "input": { "operationId": "op-echo", "command": "echo different", "shell": true }
            }),
        )
        .await,
        -32003,
        "workspace-conflict",
    );

    let done_query = wait_until(
        || async {
            dispatch_workspace_rpc(
                svc,
                "workspace.query",
                &json!({ "handle": h_val, "input": { "executionId": exec_id } }),
            )
            .await
            .expect("query")
        },
        |q| matches!(q["execution"]["status"].as_str(), Some("exited" | "failed")),
    )
    .await;
    assert_eq!(done_query["execution"]["status"], json!("exited"));
    assert_eq!(done_query["execution"]["exitCode"], json!(0));
    let events = done_query["events"].as_array().unwrap();
    let combined_out: String = events
        .iter()
        .filter(|e| e["stream"] == "stdout")
        .map(|e| e["text"].as_str().unwrap())
        .collect();
    let combined_err: String = events
        .iter()
        .filter(|e| e["stream"] == "stderr")
        .map(|e| e["text"].as_str().unwrap())
        .collect();
    assert!(combined_out.contains("out-1"));
    assert!(combined_err.contains("err-1"));

    let last_cursor = events.last().unwrap()["cursor"].as_u64().unwrap();
    let after_query = dispatch_workspace_rpc(
        svc,
        "workspace.query",
        &json!({ "handle": h_val, "input": { "executionId": exec_id, "after": last_cursor } }),
    )
    .await
    .expect("query after");
    assert!(after_query["events"].as_array().unwrap().is_empty());

    // 13. workspace.stop（终止长时间子进程）
    let long_exec = dispatch_workspace_rpc(
        svc,
        "workspace.execute",
        &json!({
            "handle": h_val,
            "input": { "operationId": "op-sleep", "command": "sleep", "args": ["30"] }
        }),
    )
    .await
    .expect("execute sleep");
    let long_id = long_exec["executionId"].as_str().unwrap().to_owned();
    let stopped = dispatch_workspace_rpc(
        svc,
        "workspace.stop",
        &json!({ "handle": h_val, "executionId": long_id }),
    )
    .await
    .expect("stop");
    assert_eq!(stopped["status"], json!("failed"));

    // 14. workspace.cancel（另开一租约测试取消并终止其活跃进程）
    let h2_val = dispatch_workspace_rpc(
        svc,
        "workspace.acquire",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-2" }),
    )
    .await
    .expect("acquire req-2");
    let c_exec = dispatch_workspace_rpc(
        svc,
        "workspace.execute",
        &json!({
            "handle": h2_val,
            "input": { "operationId": "op-cancel", "command": "sleep", "args": ["30"] }
        }),
    )
    .await
    .expect("execute for cancel");
    let c_exec_id = c_exec["executionId"].as_str().unwrap().to_owned();
    dispatch_workspace_rpc(svc, "workspace.cancel", &json!({ "handle": h2_val }))
        .await
        .expect("cancel");
    let c_queried = dispatch_workspace_rpc(
        svc,
        "workspace.query",
        &json!({ "handle": h2_val, "input": { "executionId": c_exec_id } }),
    )
    .await
    .expect("query after cancel");
    assert_eq!(c_queried["execution"]["status"], json!("failed"));
    // 取消后句柄不再允许写入
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.write",
            &json!({ "handle": h2_val, "input": { "path": "shared/x", "content": "nope" } }),
        )
        .await,
        -32003,
        "workspace-forbidden",
    );

    // 15. workspace.release
    dispatch_workspace_rpc(
        svc,
        "workspace.release",
        &json!({ "handle": h_val, "outcome": "terminal" }),
    )
    .await
    .expect("release");

    // 16. workspace.clean（清理 terminal/cancelled 的 run 目录，保留 shared/）
    let cleaned = dispatch_workspace_rpc(
        svc,
        "workspace.clean",
        &json!({ "owner": "alice", "canvasId": "cv-1" }),
    )
    .await
    .expect("clean");
    let removed: Vec<&str> = cleaned["removed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(removed.contains(&expected_run_key.as_str()));
    assert!(cleaned["retained"].as_array().unwrap().is_empty());
    assert!(
        Path::new(loc.as_str().unwrap())
            .join("shared/sub/note.txt")
            .exists(),
        "shared/ must survive clean"
    );

    // 17. workspace.settle（终态不可重新激活；对 active/unknown 可结算）
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.settle",
            &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-1", "outcome": "active" }),
        )
        .await,
        -32003,
        "workspace-forbidden",
    );

    // 18. workspace.migrate + 19. workspace.cancelMigration
    let h3_val = dispatch_workspace_rpc(
        svc,
        "workspace.acquire",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-3" }),
    )
    .await
    .expect("acquire req-3");
    let cancel_target = f.root.join("cancelled-target");
    let mig_cancel = dispatch_workspace_rpc(
        svc,
        "workspace.migrate",
        &json!({
            "operationId": "mig-cancel",
            "targetPath": cancel_target.to_string_lossy(),
            "expectedRootRevision": 1
        }),
    )
    .await
    .expect("migrate wait");
    assert_eq!(mig_cancel["phase"], json!("waiting-for-idle"));

    // 迁移中拒绝新 acquire 与 clean
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.acquire",
            &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-4" }),
        )
        .await,
        -32008,
        "workspace-migrating",
    );
    assert_rpc_err_code(
        dispatch_workspace_rpc(
            svc,
            "workspace.clean",
            &json!({ "owner": "alice", "canvasId": "cv-1" }),
        )
        .await,
        -32008,
        "workspace-migrating",
    );

    let cancelled = dispatch_workspace_rpc(
        svc,
        "workspace.cancelMigration",
        &json!({ "operationId": "mig-cancel" }),
    )
    .await
    .expect("cancelMigration");
    assert_eq!(cancelled["phase"], json!("cancelled"));

    // 真正执行一次 staging + sha256 原子切根
    let new_root = f.root.join("migrated-root");
    fs::create_dir_all(&new_root).unwrap();
    fs::write(new_root.join("unrelated.txt"), "keep-me").unwrap();

    let mig = dispatch_workspace_rpc(
        svc,
        "workspace.migrate",
        &json!({
            "operationId": "mig-real",
            "targetPath": new_root.to_string_lossy(),
            "expectedRootRevision": 1
        }),
    )
    .await
    .expect("migrate real");
    assert_eq!(mig["phase"], json!("waiting-for-idle"));

    // 结算 req-3 触发迁移推进
    dispatch_workspace_rpc(
        svc,
        "workspace.settle",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-3", "outcome": "terminal" }),
    )
    .await
    .expect("settle req-3");

    let final_settings = wait_until(
        || async { f.service.settings() },
        |s| {
            s.migration
                .as_ref()
                .is_some_and(|m| m.phase == MigrationPhase::Completed && m.cleanup_pending == Some(false))
        },
    )
    .await;
    assert_eq!(final_settings.root_revision, 2);
    assert_eq!(final_settings.generation, 2);
    assert_eq!(
        fs::read_to_string(new_root.join("unrelated.txt")).unwrap(),
        "keep-me"
    );

    // 旧 generation 句柄全部 workspace-stale
    assert_rpc_err_code(
        dispatch_workspace_rpc(svc, "workspace.list", &json!({ "handle": h3_val })).await,
        -32007,
        "workspace-stale",
    );

    // 新 acquire 拿到 generation = 2 且原 shared/ 数据完整无损
    let h_new = dispatch_workspace_rpc(
        svc,
        "workspace.acquire",
        &json!({ "owner": "alice", "canvasId": "cv-1", "requestId": "req-after-mig" }),
    )
    .await
    .expect("acquire after migrate");
    assert_eq!(h_new["generation"], json!(2));
    let rd_after = dispatch_workspace_rpc(
        svc,
        "workspace.read",
        &json!({ "handle": h_new, "path": "shared/sub/note.txt" }),
    )
    .await
    .expect("read after migrate");
    assert_eq!(rd_after["content"], json!("updated!"));

    // 旧源目录已被校验并清理
    assert!(!f.options.default_root.join(&expected_dir_key).exists());

    f.service.close().await;
}

// ---------------------------------------------------------------------------
// 3. 路径越界 / 保留前缀 / 符号链接逃逸 + 非 UTF-8 原始字节哈希
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rejects_traversal_reserved_prefixes_symlinks_and_hashes_raw_bytes() {
    let f = Fixture::new();
    let id = LeaseIdentity {
        owner: "alice".to_owned(),
        canvas_id: "cv-sec".to_owned(),
        request_id: "req-sec".to_owned(),
    };
    let h = f.service.acquire(id.clone()).await.expect("acquire");

    for bad in [
        "../escape",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "shared/../../escape",
        r"shared\escape",
        "shared:stream",
        "shared/bad\0name",
        ".woohaa-workspace.json",
        ".woohaa3/manifest.json",
        "shared/.woohaa-secret",
    ] {
        let err = f
            .service
            .write(
                &h,
                WorkspaceWriteInput {
                    path: bad.to_owned(),
                    content: "x".to_owned(),
                    expected_hash: ExpectedHash::Any,
                },
            )
            .await
            .expect_err(&format!("expected rejection for {bad:?}"));
        assert_eq!(
            err.code,
            WorkspaceServiceErrorCode::PathInvalid,
            "bad path {bad:?} got {err:?}"
        );

        let mk_err = f.service.mkdir(&h, bad).await.expect_err("mkdir reject");
        assert_eq!(mk_err.code, WorkspaceServiceErrorCode::PathInvalid);
    }

    // 符号链接逃逸检查
    #[cfg(unix)]
    {
        let loc = f
            .service
            .location(&CanvasIdentity {
                owner: "alice".to_owned(),
                canvas_id: "cv-sec".to_owned(),
            })
            .unwrap();
        let link = Path::new(&loc).join("shared/escape-link");
        std::os::unix::fs::symlink(&f.root, &link).unwrap();

        let err = f
            .service
            .read(&h, "shared/escape-link/state/canvas-workspaces.json")
            .await
            .expect_err("symlink escape");
        assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

        // list 自动跳过符号链接
        let entries = f.service.list(&h, Some("shared")).await.unwrap();
        assert!(!entries.iter().any(|e| e.path.contains("escape-link")));
    }

    // 非 UTF-8 文件使用原始字节 SHA-256 做 CAS 替换
    let loc = f
        .service
        .location(&CanvasIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-sec".to_owned(),
        })
        .unwrap();
    fs::write(Path::new(&loc).join("shared/raw.bin"), [0xff, 0x00, 0x61]).unwrap();
    let before = f.service.read(&h, "shared/raw.bin").await.unwrap();
    assert_eq!(before.hash, sha256_hex(&[0xff, 0x00, 0x61]));
    f.service
        .write(
            &h,
            WorkspaceWriteInput {
                path: "shared/raw.bin".to_owned(),
                content: "clean-utf8".to_owned(),
                expected_hash: ExpectedHash::MustMatch(before.hash),
            },
        )
        .await
        .expect("replace raw bytes via original hash");
    assert_eq!(
        f.service.read(&h, "shared/raw.bin").await.unwrap().content,
        "clean-utf8"
    );

    f.service.close().await;
}

// ---------------------------------------------------------------------------
// 4. attach_harness 占位保护：release 保持 active/unknown，归零后唤醒迁移
// ---------------------------------------------------------------------------

#[tokio::test]
async fn attach_harness_pins_lease_across_release_and_wakes_migration_on_drain() {
    let f = Fixture::new();
    let h = f
        .service
        .acquire(LeaseIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-harness".to_owned(),
            request_id: "req-h".to_owned(),
        })
        .await
        .unwrap();

    let g1 = f.service.attach_harness(&h).expect("attach 1");
    let g2 = f.service.attach_harness(&h).expect("attach 2");
    fs::write(g1.cwd().join("shared/harness.txt"), "from-harness").unwrap();

    // 宿主调用 release(terminal)，但 harness 仍在运行 → 必须保持 active！
    f.service
        .release(&h, ReleaseOutcome::Terminal)
        .await
        .expect("release while harness running");
    assert_eq!(f.service.leases()[0].status, LeaseStatus::Active);

    // clean 必须保留该 run
    let clean_res = f
        .service
        .clean(&CanvasIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-harness".to_owned(),
        })
        .await
        .unwrap();
    assert!(clean_res.retained.contains(&h.run_key));

    // 发起迁移 → 必须停在 waiting-for-idle
    let target = f.root.join("harness-migrated");
    let mig = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "mig-harness".to_owned(),
            target_path: target.to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap();
    assert_eq!(mig.phase, MigrationPhase::WaitingForIdle);

    // 释放第一个引用（计数 2 -> 1），仍然阻塞
    g1.release();
    g1.release(); // 幂等
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        f.service.settings().migration.unwrap().phase,
        MigrationPhase::WaitingForIdle
    );
    assert_eq!(f.service.leases()[0].status, LeaseStatus::Active);

    // 释放最后一个引用（计数 1 -> 0）：清除 harnessRunning、落盘 terminal 并自动唤醒迁移！
    g2.release();
    let settings = wait_until(
        || async { f.service.settings() },
        |s| {
            s.migration
                .as_ref()
                .is_some_and(|m| m.phase == MigrationPhase::Completed && m.cleanup_pending == Some(false))
        },
    )
    .await;
    assert_eq!(settings.root_revision, 2);
    assert_eq!(f.service.leases()[0].status, LeaseStatus::Terminal);
    assert_eq!(
        fs::read_to_string(target.join(&h.directory_key).join("shared/harness.txt")).unwrap(),
        "from-harness"
    );

    f.service.close().await;
}

// ---------------------------------------------------------------------------
// 5. 重启降级为 unknown 阻断 migrate / clean，并保留重启遗留 harnessRunning 保护
// ---------------------------------------------------------------------------

#[tokio::test]
async fn restart_downgrades_active_and_harness_to_unknown_blocking_migrate_and_clean() {
    let f = Fixture::new();
    let id_active = LeaseIdentity {
        owner: "alice".to_owned(),
        canvas_id: "cv-restart".to_owned(),
        request_id: "req-active".to_owned(),
    };
    let id_harness = LeaseIdentity {
        owner: "alice".to_owned(),
        canvas_id: "cv-restart".to_owned(),
        request_id: "req-harness".to_owned(),
    };
    let h_active = f.service.acquire(id_active.clone()).await.unwrap();
    let h_harness = f.service.acquire(id_harness.clone()).await.unwrap();
    let guard = f.service.attach_harness(&h_harness).unwrap();
    // 故意遗忘 guard 模拟进程崩溃前 harnessRunning=true 留在磁盘
    std::mem::forget(guard);

    // 模拟崩溃前账本中有一条处于 running 的执行记录
    let state_file = f.options.state_dir.join("canvas-workspaces.json");
    let mut disk: Value = serde_json::from_str(&fs::read_to_string(&state_file).unwrap()).unwrap();
    let fake_exec_id = "c".repeat(64);
    disk["executions"][&fake_exec_id] = json!({
        "executionId": fake_exec_id,
        "requestId": h_active.request_id,
        "handle": h_active,
        "digest": "d".repeat(64),
        "status": "running",
        "createdAt": "2026-11-21T00:00:00.000Z",
        "updatedAt": "2026-11-21T00:00:00.000Z",
        "cursor": 0,
        "pid": 99999999
    });
    fs::write(&state_file, serde_json::to_vec(&disk).unwrap()).unwrap();

    // 重启打开服务
    let restored = CanvasWorkspacesService::open(f.options.clone()).expect("reopen");
    let leases = restored.leases();
    assert!(leases.iter().all(|l| l.status == LeaseStatus::Unknown));

    // running execution 降级为 unknown 且 stop 不发信号直接返回 unknown
    let q = restored
        .query(
            &h_active,
            WorkspaceQueryInput {
                execution_id: fake_exec_id.clone(),
                after: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(q.execution.status, ExecutionStatus::Unknown);
    let stopped = restored.stop(&h_active, &fake_exec_id).await.unwrap();
    assert_eq!(stopped.status, ExecutionStatus::Unknown);

    // 重启遗留的 harnessRunning 租约：即使调用 settle(terminal) 也必须保持 unknown！
    restored
        .settle(SettleInput {
            owner: id_harness.owner.clone(),
            canvas_id: id_harness.canvas_id.clone(),
            request_id: id_harness.request_id.clone(),
            outcome: LeaseStatus::Terminal,
        })
        .await
        .unwrap();
    let harness_lease = restored
        .leases()
        .into_iter()
        .find(|l| l.request_id == "req-harness")
        .unwrap();
    assert_eq!(harness_lease.status, LeaseStatus::Unknown);

    // clean 必须保留所有 unknown 租约的 run
    let clean = restored
        .clean(&CanvasIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-restart".to_owned(),
        })
        .await
        .unwrap();
    assert!(clean.retained.contains(&h_active.run_key));
    assert!(clean.retained.contains(&h_harness.run_key));
    assert!(clean.removed.is_empty());

    // migrate 必须停在 waiting-for-idle 且 settings() 附带阻断提示 error
    restored
        .migrate(WorkspaceMigrateInput {
            operation_id: "mig-blocked".to_owned(),
            target_path: f.root.join("blocked-target").to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let s = restored.settings();
    let m = s.migration.expect("migration present");
    assert_eq!(m.phase, MigrationPhase::WaitingForIdle);
    assert!(
        m.error.as_deref().unwrap_or_default().contains("状态未知"),
        "expected actionable unknown error, got: {:?}",
        m.error
    );

    restored.close().await;
}

// ---------------------------------------------------------------------------
// 6. protectedPaths 双向包含防护 + 根目录嵌套拒绝 + 冲突目标保护
// ---------------------------------------------------------------------------

#[tokio::test]
async fn protected_paths_and_nested_root_and_conflicting_targets_are_rejected() {
    let dir = TempDir::new().unwrap();
    let app_data = dir.path().join("app-data");
    fs::create_dir_all(&app_data).unwrap();
    let f = Fixture::with_protected(vec![app_data.clone()]);
    let h = f
        .service
        .acquire(LeaseIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-p".to_owned(),
            request_id: "req-p".to_owned(),
        })
        .await
        .unwrap();
    f.service.release(&h, ReleaseOutcome::Terminal).await.unwrap();

    let source = PathBuf::from(f.service.settings().root_path);

    // 1. 新根是旧根子目录 → 拒绝
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "nested-child".to_owned(),
            target_path: source.join("sub").to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

    // 2. 新根包含旧根（父目录）→ 拒绝
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "nested-parent".to_owned(),
            target_path: source.parent().unwrap().to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

    // 3. 新根落在 protectedPaths 内 → 拒绝
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "prot-sub".to_owned(),
            target_path: app_data.join("ws").to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

    // 4. 新根反向包含 protectedPaths → 拒绝
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "prot-parent".to_owned(),
            target_path: dir.path().to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

    // 5. 新根与 stateDir 重叠 → 拒绝
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "state-overlap".to_owned(),
            target_path: f.options.state_dir.join("ws").to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::PathInvalid);

    // 6. expectedRootRevision 不匹配 → workspace-conflict
    let err = f
        .service
        .migrate(WorkspaceMigrateInput {
            operation_id: "bad-rev".to_owned(),
            target_path: f.root.join("ok-target").to_string_lossy().into_owned(),
            expected_root_revision: 99,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::Conflict);

    // 7. 目标已有冲突画布目录 → 迁移失败但保留源目录与冲突目标
    let conflict_target = f.root.join("conflict-target");
    fs::create_dir_all(conflict_target.join(&h.directory_key)).unwrap();
    f.service
        .migrate(WorkspaceMigrateInput {
            operation_id: "mig-conflict".to_owned(),
            target_path: conflict_target.to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap();
    let s = wait_until(
        || async { f.service.settings() },
        |s| {
            s.migration
                .as_ref()
                .is_some_and(|m| m.phase == MigrationPhase::Failed)
        },
    )
    .await;
    assert_eq!(PathBuf::from(&s.root_path), source);
    assert!(conflict_target.join(&h.directory_key).exists());

    f.service.close().await;
}

// ---------------------------------------------------------------------------
// 7. 命令环境隔离、runtime-missing、后台孙进程排空与损坏账本 fail-closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn execute_isolates_env_drains_grandchildren_and_fails_closed_on_corrupt_ledger() {
    let f = Fixture::new();
    let h = f
        .service
        .acquire(LeaseIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-exec".to_owned(),
            request_id: "req-exec".to_owned(),
        })
        .await
        .unwrap();

    // 1. 环境变量隔离（不继承非白名单环境变量）
    let secret_key = "WOOHAA3_TEST_ISOLATION_SECRET";
    // SAFETY: 单测隔离键名，仅本测试使用。
    unsafe { std::env::set_var(secret_key, "never-leak-this") };
    let env_exec = f
        .service
        .execute(
            &h,
            WorkspaceExecuteInput {
                operation_id: "env-check".to_owned(),
                command: format!("printf '%s' \"${{{secret_key}:-CLEAN}}\""),
                args: None,
                cwd: None,
                shell: Some(true),
            },
        )
        .await
        .unwrap();
    let env_res = wait_until(
        || async {
            f.service
                .query(
                    &h,
                    WorkspaceQueryInput {
                        execution_id: env_exec.execution_id.clone(),
                        after: None,
                    },
                )
                .await
                .unwrap()
        },
        |q| matches!(q.execution.status, ExecutionStatus::Exited | ExecutionStatus::Failed),
    )
    .await;
    unsafe { std::env::remove_var(secret_key) };
    assert_eq!(env_res.execution.status, ExecutionStatus::Exited);
    let out: String = env_res.events.iter().map(|e| e.text.as_str()).collect();
    assert_eq!(out, "CLEAN");

    // 2. 缺失命令报告 runtime-missing
    let missing_exec = f
        .service
        .execute(
            &h,
            WorkspaceExecuteInput {
                operation_id: "missing-bin".to_owned(),
                command: "woohaa-nonexistent-binary-999999".to_owned(),
                args: None,
                cwd: None,
                shell: Some(false),
            },
        )
        .await
        .unwrap();
    assert_eq!(missing_exec.status, ExecutionStatus::Failed);
    assert_eq!(missing_exec.error.as_deref(), Some("runtime-missing"));

    // 3. 后台孙进程继承管道并在父进程退出后持续写文件 → 必须被进程组回收排空！
    let bg_exec = f
        .service
        .execute(
            &h,
            WorkspaceExecuteInput {
                operation_id: "bg-grandchild".to_owned(),
                command: "(while true; do printf x >> heartbeat; sleep 0.01; done) & while [ ! -s heartbeat ]; do sleep 0.01; done; exit 0".to_owned(),
                args: None,
                cwd: None,
                shell: Some(true),
            },
        )
        .await
        .unwrap();
    let bg_res = wait_until(
        || async {
            f.service
                .query(
                    &h,
                    WorkspaceQueryInput {
                        execution_id: bg_exec.execution_id.clone(),
                        after: None,
                    },
                )
                .await
                .unwrap()
        },
        |q| matches!(q.execution.status, ExecutionStatus::Exited | ExecutionStatus::Failed),
    )
    .await;
    assert_eq!(bg_res.execution.status, ExecutionStatus::Exited);
    let hb_path = format!("runs/{}/heartbeat", h.run_key);
    let hb_before = f.service.read(&h, &hb_path).await.unwrap().content;
    assert!(!hb_before.is_empty());
    tokio::time::sleep(Duration::from_millis(80)).await;
    let hb_after = f.service.read(&h, &hb_path).await.unwrap().content;
    assert_eq!(hb_before, hb_after, "grandchild must be drained before exit");

    // 4. 损坏账本 fail-closed，保留原账本与文件
    f.service
        .write(
            &h,
            WorkspaceWriteInput {
                path: "shared/keep.txt".to_owned(),
                content: "preserved".to_owned(),
                expected_hash: ExpectedHash::Any,
            },
        )
        .await
        .unwrap();
    f.service.close().await;

    let ledger = f.options.state_dir.join("canvas-workspaces.json");
    let mut corrupted: Value = serde_json::from_str(&fs::read_to_string(&ledger).unwrap()).unwrap();
    for lease in corrupted["leases"].as_object_mut().unwrap().values_mut() {
        lease["handle"]["directoryKey"] = json!("../../elsewhere");
    }
    let corrupted_bytes = serde_json::to_vec(&corrupted).unwrap();
    fs::write(&ledger, &corrupted_bytes).unwrap();

    let err = CanvasWorkspacesService::open(f.options.clone()).unwrap_err();
    assert_eq!(err.code, WorkspaceServiceErrorCode::Unavailable);
    assert_eq!(fs::read(&ledger).unwrap(), corrupted_bytes);
    assert_eq!(
        fs::read_to_string(
            f.options
                .default_root
                .join(&h.directory_key)
                .join("shared/keep.txt")
        )
        .unwrap(),
        "preserved"
    );
}

// ---------------------------------------------------------------------------
// 8. 句柄校验辅助：验证 CanvasWorkspaceHandle 序列化/反序列化精确性
// ---------------------------------------------------------------------------

#[tokio::test]
async fn migration_interrupted_recovery_rolls_back_or_detects_tampering() {
    let f = Fixture::new();
    let h = f
        .service
        .acquire(LeaseIdentity {
            owner: "alice".to_owned(),
            canvas_id: "cv-rec".to_owned(),
            request_id: "req-rec".to_owned(),
        })
        .await
        .unwrap();
    f.service
        .write(
            &h,
            WorkspaceWriteInput {
                path: "shared/data.txt".to_owned(),
                content: "original".to_owned(),
                expected_hash: ExpectedHash::Any,
            },
        )
        .await
        .unwrap();
    f.service.release(&h, ReleaseOutcome::Terminal).await.unwrap();

    let target = f.root.join("rec-target");
    f.service
        .migrate(WorkspaceMigrateInput {
            operation_id: "mig-rec".to_owned(),
            target_path: target.to_string_lossy().into_owned(),
            expected_root_revision: 1,
        })
        .await
        .unwrap();
    wait_until(
        || async { f.service.settings() },
        |s| {
            s.migration
                .as_ref()
                .is_some_and(|m| m.phase == MigrationPhase::Completed && m.cleanup_pending == Some(false))
        },
    )
    .await;
    f.service.close().await;

    // 构造“切根提交前崩溃”镜像：源与目标都存在副本，状态文件仍是旧 rootPath 且 phase=switching，
    // plan.published 含该 directoryKey 且 identities 记录真实 (dev, ino)。
    let ledger = f.options.state_dir.join("canvas-workspaces.json");
    let mut disk: Value = serde_json::from_str(&fs::read_to_string(&ledger).unwrap()).unwrap();
    let old_root = disk["migrations"]["mig-rec"]["source"]
        .as_str()
        .unwrap()
        .to_owned();
    // 还原一份源副本
    copy_dir_recursive(
        &target.join(&h.directory_key),
        &Path::new(&old_root).join(&h.directory_key),
    );
    // 重写账本为 switching 未提交态，同时在目标处篡改文件内容
    disk["rootPath"] = json!(old_root);
    disk["rootRevision"] = json!(1);
    disk["generation"] = json!(1);
    disk["migrations"]["mig-rec"]["phase"] = json!("switching");
    disk["migrations"]["mig-rec"]
        .as_object_mut()
        .unwrap()
        .remove("cleanupPending");
    disk["plans"]["mig-rec"]["published"] = json!([h.directory_key]);
    fs::write(&ledger, serde_json::to_vec(&disk).unwrap()).unwrap();

    // 篡改未提交的目标副本 → 重启恢复必须拒绝删除并标记 failed，保留源目录与被篡改的目标
    fs::write(
        target.join(&h.directory_key).join("shared/data.txt"),
        "externally-modified",
    )
    .unwrap();
    let restored = CanvasWorkspacesService::open(f.options.clone()).expect("open recovery");
    let s = restored.settings();
    assert_eq!(s.root_revision, 1);
    assert_eq!(s.migration.as_ref().unwrap().phase, MigrationPhase::Failed);
    assert_eq!(
        fs::read_to_string(
            Path::new(&old_root)
                .join(&h.directory_key)
                .join("shared/data.txt")
        )
        .unwrap(),
        "original"
    );
    assert_eq!(
        fs::read_to_string(target.join(&h.directory_key).join("shared/data.txt")).unwrap(),
        "externally-modified"
    );
    restored.close().await;
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst.join(entry.file_name()));
        } else {
            fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
}

#[test]
fn handle_roundtrip_and_strict_decode() {
    let h = CanvasWorkspaceHandle {
        schema_version: 1,
        owner: "u1".to_owned(),
        canvas_id: "c1".to_owned(),
        request_id: "r1".to_owned(),
        directory_key: "a".repeat(64),
        run_key: "b".repeat(64),
        generation: 1,
    };
    let v = serde_json::to_value(&h).unwrap();
    assert_eq!(woohaa3_workspace::decode_canvas_workspace_handle(&v), Some(h));
    assert!(woohaa3_workspace::decode_canvas_workspace_handle(&json!({
        "schemaVersion": 2,
        "owner": "u1",
        "canvasId": "c1",
        "requestId": "r1",
        "directoryKey": "a".repeat(64),
        "runKey": "b".repeat(64),
        "generation": 1
    }))
    .is_none());
}
