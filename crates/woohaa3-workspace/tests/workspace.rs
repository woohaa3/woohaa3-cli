//! `woohaa3-workspace` 的端到端集成测试。
//!
//! 覆盖三类必需行为：
//! 1. 完整布局创建 + `.woohaa3/bin/woohaa3-canvas` 可执行位；
//! 2. 路径穿越与 `..` 拒绝（含 NUL、绝对路径、软链逃逸）；
//! 3. 租约 acquire / release 与 stale generation 检查。

use std::fs;
use std::path::Path;

use woohaa3_workspace::{
    CanvasWorkspaceManager, LeaseRequest, LeaseState, PrepareWorkspaceSpec, WorkspaceError,
    WorkspaceLayout, now_unix_ms, safe_resolve_inside,
};

fn spec() -> PrepareWorkspaceSpec {
    PrepareWorkspaceSpec::new("acct_1", "cv_1", "run-1", "req-1", 7, "sha256:deadbeef")
        .with_tool_scope(["canvas.read", "canvas.write:drafts"])
        .with_role("worker")
        .with_turn_socket("/tmp/woohaa3/turn-1.sock")
}

#[test]
fn prepare_creates_full_layout_with_executable_wrapper() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager.prepare_run_workspace(spec()).unwrap();

    let canvas_root = dir.path().join("acct_1").join("cv_1");
    assert_eq!(prepared.canvas_root(), canvas_root.as_path());

    // ---- 目录 ----
    for dir_path in [
        canvas_root.clone(),
        canvas_root.join("shared"),
        canvas_root.join(".woohaa3"),
        canvas_root.join(".woohaa3/bin"),
        canvas_root.join("runs/run-1"),
        canvas_root.join("runs/run-1/drafts"),
        canvas_root.join("runs/run-1/media-staging"),
    ] {
        assert!(dir_path.is_dir(), "{dir_path:?} should exist");
    }
    assert_eq!(prepared.run_dir, canvas_root.join("runs/run-1"));
    assert_eq!(prepared.drafts_dir, canvas_root.join("runs/run-1/drafts"));
    assert_eq!(
        prepared.media_staging_dir,
        canvas_root.join("runs/run-1/media-staging")
    );

    // ---- AGENTS.md：来自角色模板，且明确写出“发现 != 授权” ----
    let agents = fs::read_to_string(&prepared.agents_md_path).unwrap();
    assert!(agents.contains("发现 ≠ 授权"));
    assert!(agents.contains("Discovery is not authorization"));
    assert!(agents.contains("acct_1"));
    assert!(agents.contains("sha256:deadbeef"));
    assert!(agents.contains("canvas.read"));
    assert!(agents.contains("tool_scope"));

    // ---- .woohaa3/manifest.json：冻结字段 ----
    let manifest_raw = fs::read_to_string(&prepared.manifest_path).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).unwrap();
    assert_eq!(manifest["owner"], "acct_1");
    assert_eq!(manifest["canvas_id"], "cv_1");
    assert_eq!(manifest["request_id"], "req-1");
    assert_eq!(manifest["prepared_hash"], "sha256:deadbeef");
    assert_eq!(manifest["generation"], 7);
    assert_eq!(
        manifest["tool_scope"],
        serde_json::json!(["canvas.read", "canvas.write:drafts"])
    );

    // ---- .woohaa3/canvas.md ----
    let canvas_md = fs::read_to_string(&prepared.canvas_md_path).unwrap();
    assert!(canvas_md.contains("woohaa3-canvas"));
    assert!(canvas_md.contains("context"));
    assert!(canvas_md.contains("resource"));
    assert!(canvas_md.contains("operation"));

    // ---- .woohaa3/bin/woohaa3-canvas：可执行 + 内容 ----
    let wrapper = fs::read_to_string(&prepared.canvas_bin_path).unwrap();
    assert!(wrapper.starts_with("#!/bin/sh\n"));
    assert!(wrapper.contains("exec woohaa3-cli canvas \"$@\""));
    assert!(wrapper.contains("WOOHAA3_TURN_SOCKET='/tmp/woohaa3/turn-1.sock'"));
    assert!(wrapper.contains(&format!(
        "WOOHAA3_MANIFEST='{}'",
        prepared.manifest_path.display()
    )));
    assert!(wrapper.contains("WOOHAA3_OWNER='acct_1'"));
    assert!(wrapper.contains("WOOHAA3_GENERATION='7'"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&prepared.canvas_bin_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "wrapper must be 0755, got {mode:o}");
    }

    // ---- .woohaa3/bin/woohaa3-canvas.cmd：Windows batch wrapper 同步落盘 ----
    assert_eq!(
        prepared.canvas_cmd_wrapper_path,
        canvas_root.join(".woohaa3/bin/woohaa3-canvas.cmd")
    );
    assert_eq!(
        prepared.layout.canvas_cmd_wrapper_path(),
        prepared.canvas_cmd_wrapper_path
    );
    let cmd_wrapper = fs::read_to_string(&prepared.canvas_cmd_wrapper_path).unwrap();
    assert!(cmd_wrapper.starts_with("@echo off\r\n"), "{cmd_wrapper}");
    assert!(cmd_wrapper.contains("setlocal\r\n"), "{cmd_wrapper}");
    assert!(
        cmd_wrapper.contains(&format!(
            "set \"WOOHAA3_WORKSPACE_ROOT={}\"\r\n",
            canvas_root.display()
        )),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains(&format!(
            "set \"WOOHAA3_MANIFEST={}\"\r\n",
            prepared.manifest_path.display()
        )),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_TURN_SOCKET=/tmp/woohaa3/turn-1.sock\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_OWNER=acct_1\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_CANVAS_ID=cv_1\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_RUN_KEY=run-1\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_REQUEST_ID=req-1\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_GENERATION=7\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_PREPARED_HASH=sha256:deadbeef\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains("set \"WOOHAA3_TOOL_SCOPE=canvas.read:canvas.write:drafts\"\r\n"),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.ends_with("\"woohaa3-cli\" canvas %*\r\n"),
        "{cmd_wrapper}"
    );
}

#[test]
fn prepare_writes_windows_cmd_wrapper_with_pinned_cli_bin_and_escaping() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager
        .prepare_run_workspace(
            spec()
                .with_turn_socket(r"\\.\pipe\woohaa3-%TEMP%-turn")
                .with_cli_bin(r"C:\Program Files\Woohaa3\woohaa3-cli.exe"),
        )
        .unwrap();

    let cmd_wrapper = fs::read_to_string(&prepared.canvas_cmd_wrapper_path).unwrap();
    assert!(cmd_wrapper.starts_with("@echo off\r\n"));
    assert!(cmd_wrapper.contains("setlocal\r\n"));
    assert!(
        cmd_wrapper.contains(r#"set "WOOHAA3_TURN_SOCKET=\\.\pipe\woohaa3-%%TEMP%%-turn""#),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains(&format!(
            "set \"WOOHAA3_WORKSPACE_ROOT={}\"\r\n",
            prepared.canvas_root().display()
        )),
        "{cmd_wrapper}"
    );
    assert!(
        cmd_wrapper.contains(&format!(
            "set \"WOOHAA3_MANIFEST={}\"\r\n",
            prepared.manifest_path.display()
        )),
        "{cmd_wrapper}"
    );
    assert!(cmd_wrapper.contains("set \"WOOHAA3_OWNER=acct_1\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_CANVAS_ID=cv_1\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_RUN_KEY=run-1\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_REQUEST_ID=req-1\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_GENERATION=7\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_PREPARED_HASH=sha256:deadbeef\"\r\n"));
    assert!(cmd_wrapper.contains("set \"WOOHAA3_TOOL_SCOPE=canvas.read:canvas.write:drafts\"\r\n"));
    assert!(
        cmd_wrapper.ends_with("\"C:\\Program Files\\Woohaa3\\woohaa3-cli.exe\" canvas %*\r\n"),
        "{cmd_wrapper}"
    );
    assert!(!cmd_wrapper.contains("\"woohaa3-cli\" canvas %*"));

    // Unix wrapper 仍保持 0755 可执行。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&prepared.canvas_bin_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }
}

#[test]
fn prepare_pins_cli_bin_into_wrapper_with_quoting() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager
        .prepare_run_workspace(spec().with_cli_bin("/tmp/my dir/woohaa3-cli"))
        .unwrap();

    let wrapper = fs::read_to_string(&prepared.canvas_bin_path).unwrap();
    assert!(wrapper.starts_with("#!/bin/sh\n"));
    assert!(
        wrapper.contains("exec '/tmp/my dir/woohaa3-cli' canvas \"$@\"\n"),
        "{wrapper}"
    );
    assert!(!wrapper.contains("exec woohaa3-cli canvas"));
    // 环境变量导出仍然完整。
    assert!(wrapper.contains(&format!(
        "WOOHAA3_MANIFEST='{}'",
        prepared.manifest_path.display()
    )));
    assert!(wrapper.contains("WOOHAA3_WORKSPACE_ROOT="));
    assert!(wrapper.contains("WOOHAA3_TURN_SOCKET='/tmp/woohaa3/turn-1.sock'"));
    assert!(wrapper.contains("WOOHAA3_TOOL_SCOPE='canvas.read:canvas.write:drafts'"));
}

#[test]
fn prepare_without_cli_bin_remains_backward_compatible() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager.prepare_run_workspace(spec()).unwrap();

    let wrapper = fs::read_to_string(&prepared.canvas_bin_path).unwrap();
    assert!(
        wrapper.contains("exec woohaa3-cli canvas \"$@\"\n"),
        "{wrapper}"
    );
}

#[test]
fn spec_cli_bin_is_rejected_when_blank_or_nul() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());

    for bad in ["", "   ", "/tmp/woohaa3\0cli"] {
        let mut evil = spec();
        evil.cli_bin = Some(bad.to_owned());
        assert!(
            manager.prepare_run_workspace(evil).is_err(),
            "cli_bin={bad:?} must be rejected"
        );
    }
    // 未创建任何 canvas 目录。
    assert!(!dir.path().join("acct_1").exists());
}

#[test]
fn spec_cli_bin_round_trips_through_serde() {
    let pinned = spec().with_cli_bin("/opt/woohaa3/bin/woohaa3-cli");
    let json = serde_json::to_string(&pinned).unwrap();
    assert!(json.contains("\"cli_bin\":\"/opt/woohaa3/bin/woohaa3-cli\""));
    let back: PrepareWorkspaceSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(
        back.cli_bin.as_deref(),
        Some("/opt/woohaa3/bin/woohaa3-cli")
    );

    // 未设置时字段被跳过，且反序列化回 None。
    let json = serde_json::to_string(&spec()).unwrap();
    assert!(!json.contains("cli_bin"));
    let back: PrepareWorkspaceSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(back.cli_bin, None);
}

#[test]
fn repeated_prepare_is_idempotent_and_frozen_fields_are_enforced() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());

    let first = manager.prepare_run_workspace(spec()).unwrap();
    assert!(!first.reused_manifest);
    let manifest_bytes = fs::read(&first.manifest_path).unwrap();

    let second = manager.prepare_run_workspace(spec()).unwrap();
    assert!(second.reused_manifest);
    assert_eq!(second.manifest, first.manifest);
    assert_eq!(
        fs::read(&second.manifest_path).unwrap(),
        manifest_bytes,
        "frozen manifest must not be rewritten"
    );

    let mut stale = spec();
    stale.generation = 6;
    let err = manager.prepare_run_workspace(stale).unwrap_err();
    assert!(
        matches!(err, WorkspaceError::FrozenManifestMismatch { .. }),
        "{err:?}"
    );

    let mut different_scope = spec();
    different_scope.tool_scope = vec!["canvas.read".into()];
    let err = manager.prepare_run_workspace(different_scope).unwrap_err();
    assert!(matches!(err, WorkspaceError::FrozenManifestMismatch { .. }));
}

#[test]
fn path_traversal_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager.prepare_run_workspace(spec()).unwrap();
    let root = prepared.canvas_root();

    // 直接调用 safe_resolve_inside。
    for bad in ["../escape", "a/../../b", "..", "shared/../../etc/passwd"] {
        let err = safe_resolve_inside(root, bad).unwrap_err();
        assert!(
            matches!(err, WorkspaceError::ParentTraversal { .. }),
            "{bad} -> {err:?}"
        );
    }
    let err = safe_resolve_inside(root, "/etc/passwd").unwrap_err();
    assert!(matches!(err, WorkspaceError::AbsolutePath { .. }));
    let err = safe_resolve_inside(root, "a\0b").unwrap_err();
    assert!(matches!(err, WorkspaceError::NulByte { .. }));

    // 合法相对路径。
    assert_eq!(
        prepared.layout.safe_resolve_inside("shared/a.txt").unwrap(),
        root.join("shared/a.txt")
    );

    // prepare 层面：恶意标识符被拒绝，且不会在 root 之外创建目录。
    let outside_probe = dir.path().join("escape");
    let mut evil = spec();
    evil.canvas_id = "../escape".into();
    assert!(manager.prepare_run_workspace(evil).is_err());
    assert!(!outside_probe.exists());

    let mut evil_run = spec();
    evil_run.run_key = "../../escape".into();
    assert!(manager.prepare_run_workspace(evil_run).is_err());

    let mut bad_socket = spec();
    bad_socket.turn_socket = Some(String::new());
    assert!(manager.prepare_run_workspace(bad_socket).is_err());
}

#[cfg(unix)]
#[test]
fn wrapper_is_valid_shell_and_forwards_to_cli() {
    use std::os::unix::fs::PermissionsExt;

    if !Path::new("/bin/sh").exists() {
        return; // 环境没有 POSIX shell，跳过执行型断言。
    }

    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path().join("ws"));
    let prepared = manager.prepare_run_workspace(spec()).unwrap();

    // `sh -n` 语法检查。
    let syntax = std::process::Command::new("/bin/sh")
        .arg("-n")
        .arg(&prepared.canvas_bin_path)
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "wrapper is not valid sh: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // 放一个 stub `woohaa3-cli` 在 PATH 最前面，验证转发与 env 注入。
    let bin_dir = dir.path().join("stub-bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let stub = bin_dir.join("woohaa3-cli");
    fs::write(
        &stub,
        "#!/bin/sh\n\
         printf 'argv:%s\\n' \"$*\"\n\
         printf 'socket:%s\\n' \"$WOOHAA3_TURN_SOCKET\"\n\
         printf 'manifest:%s\\n' \"$WOOHAA3_MANIFEST\"\n\
         printf 'scope:%s\\n' \"$WOOHAA3_TOOL_SCOPE\"\n\
         printf 'owner:%s\\n' \"$WOOHAA3_OWNER\"\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let path = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = std::process::Command::new(&prepared.canvas_bin_path)
        .args(["context", "show"])
        .env("PATH", path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrapper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("argv:canvas context show"), "{stdout}");
    assert!(
        stdout.contains("socket:/tmp/woohaa3/turn-1.sock"),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("manifest:{}", prepared.manifest_path.display())),
        "{stdout}"
    );
    assert!(
        stdout.contains("scope:canvas.read:canvas.write:drafts"),
        "{stdout}"
    );
    assert!(stdout.contains("owner:acct_1"), "{stdout}");
}

#[cfg(unix)]
#[test]
fn wrapper_with_pinned_cli_bin_executes_path_with_spaces() {
    use std::os::unix::fs::PermissionsExt;

    if !Path::new("/bin/sh").exists() {
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path().join("ws"));

    // stub 二进制放在带空格的目录里，确保 wrapper 的引号转义真的可用。
    let bin_dir = dir.path().join("my dir");
    fs::create_dir_all(&bin_dir).unwrap();
    let stub = bin_dir.join("woohaa3-cli");
    fs::write(
        &stub,
        "#!/bin/sh\n\
         printf 'argv:%s\\n' \"$*\"\n\
         printf 'manifest:%s\\n' \"$WOOHAA3_MANIFEST\"\n",
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let prepared = manager
        .prepare_run_workspace(spec().with_cli_bin(stub.to_string_lossy().to_string()))
        .unwrap();

    // 语法检查。
    let syntax = std::process::Command::new("/bin/sh")
        .arg("-n")
        .arg(&prepared.canvas_bin_path)
        .output()
        .unwrap();
    assert!(
        syntax.status.success(),
        "wrapper is not valid sh: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // 完全清空 PATH：只有 wrapper 里的绝对路径能生效。
    let output = std::process::Command::new(&prepared.canvas_bin_path)
        .args(["context", "show"])
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "wrapper failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("argv:canvas context show"), "{stdout}");
    assert!(
        stdout.contains(&format!("manifest:{}", prepared.manifest_path.display())),
        "{stdout}"
    );
}

#[cfg(unix)]
#[test]
fn symlink_escape_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let prepared = manager.prepare_run_workspace(spec()).unwrap();
    let root = prepared.canvas_root().to_path_buf();

    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"x").unwrap();

    std::os::unix::fs::symlink(&outside, root.join("shared/escape")).unwrap();
    let err = safe_resolve_inside(&root, "shared/escape/secret").unwrap_err();
    assert!(
        matches!(err, WorkspaceError::SymlinkEscape { .. }),
        "{err:?}"
    );
}

#[test]
fn lease_acquire_release_and_stale_generation() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());
    let leases_path = manager.leases_path();
    assert_eq!(leases_path, dir.path().join(".leases.json"));

    // 初始为空。
    assert!(manager.list_active_leases().unwrap().is_empty());
    assert_eq!(manager.current_generation("acct_1", "cv_1").unwrap(), None);

    // acquire。
    let lease = manager
        .acquire_lease(LeaseRequest::new("acct_1", "cv_1", "run-1", 7).with_holder("agent-a"))
        .unwrap();
    assert_eq!(lease.owner, "acct_1");
    assert_eq!(lease.canvas_id, "cv_1");
    assert_eq!(lease.generation, 7);
    assert_eq!(lease.state, LeaseState::Active);
    assert!(lease.is_active_at(now_unix_ms()));

    let active = manager.list_active_leases().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].lease_id, lease.lease_id);

    // 幂等 acquire。
    let duplicate = manager
        .acquire_lease(LeaseRequest::new("acct_1", "cv_1", "run-1", 7).with_holder("agent-a"))
        .unwrap();
    assert_eq!(duplicate.lease_id, lease.lease_id);
    assert_eq!(manager.list_active_leases().unwrap().len(), 1);

    // stale generation：请求 6 < 已知 7。
    let err = manager
        .acquire_lease(LeaseRequest::new("acct_1", "cv_1", "run-2", 6))
        .unwrap_err();
    match err {
        WorkspaceError::StaleGeneration {
            requested, current, ..
        } => {
            assert_eq!(requested, 6);
            assert_eq!(current, 7);
        }
        other => panic!("expected StaleGeneration, got {other:?}"),
    }

    // 更高 generation 可以获取，并成为新的最新值。
    let newer = manager
        .acquire_lease(LeaseRequest::new("acct_1", "cv_1", "run-2", 8))
        .unwrap();
    assert_eq!(
        manager.current_generation("acct_1", "cv_1").unwrap(),
        Some(8)
    );
    assert_eq!(manager.list_active_leases().unwrap().len(), 2);

    // release。
    let released = manager.release_lease(&lease.lease_id).unwrap();
    assert_eq!(released.state, LeaseState::Released);
    assert!(released.released_at_unix_ms.is_some());
    let active_ids: Vec<_> = manager
        .list_active_leases()
        .unwrap()
        .into_iter()
        .map(|l| l.lease_id)
        .collect();
    assert_eq!(active_ids, vec![newer.lease_id.clone()]);

    // release 幂等。
    let again = manager.release_lease(&lease.lease_id).unwrap();
    assert_eq!(again.state, LeaseState::Released);

    // 未知租约。
    assert!(matches!(
        manager.release_lease("missing").unwrap_err(),
        WorkspaceError::LeaseNotFound { .. }
    ));

    // 账本是 JSON，且没有原子写入的临时文件残留。
    let raw = fs::read_to_string(&leases_path).unwrap();
    assert!(raw.contains("\"version\""));
    assert!(raw.contains("\"leases\""));
    assert_no_temp_leftovers(dir.path());
}

#[test]
fn expired_lease_is_not_active() {
    let dir = tempfile::tempdir().unwrap();
    let manager = CanvasWorkspaceManager::new(dir.path());

    let lease = manager
        .acquire_lease(LeaseRequest::new("acct_1", "cv_1", "run-1", 1).with_ttl_ms(0))
        .unwrap();
    assert!(lease.is_expired_at(now_unix_ms()));
    assert!(manager.list_active_leases().unwrap().is_empty());
    // 历史仍保留。
    assert_eq!(manager.list_leases().unwrap().len(), 1);
}

fn assert_no_temp_leftovers(dir: &Path) {
    let leftovers: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().starts_with(".woohaa3-tmp-"))
        .collect();
    assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
}

#[test]
fn layout_new_keeps_single_root_semantics() {
    // 兼容最初的 `WorkspaceLayout::new` 形状。
    let layout = WorkspaceLayout::new("/tmp/ws");
    assert_eq!(layout.agents_md(), Path::new("/tmp/ws/AGENTS.md"));
    assert_eq!(layout.woohaa3_dir(), Path::new("/tmp/ws/.woohaa3"));
    assert_eq!(layout.shared_dir(), Path::new("/tmp/ws/shared"));
    assert_eq!(layout.run_dir("r"), Path::new("/tmp/ws/runs/r"));
}
