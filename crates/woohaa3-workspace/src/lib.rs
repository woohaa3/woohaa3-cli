//! 统一本机 Workspace 布局、租约管理与 `woohaa3-canvas` 桥接。
//!
//! 本 crate 负责把一个 canvas run 所需的全部本机状态物化到
//! `<root>/<owner>/<canvas_id>/`：
//!
//! * `AGENTS.md` —— 角色指导（**显式声明"发现 ≠ 授权"**）；
//! * `.woohaa3/manifest.json` —— 冻结 `owner` / `canvas_id` / `request_id` /
//!   `run_key` / `prepared_hash` / `tool_scope` / `generation`；
//! * `.woohaa3/canvas.md` —— `woohaa3-canvas` 命令参考；
//! * `.woohaa3/bin/woohaa3-canvas` —— `0755` shell wrapper，转发到
//!   `woohaa3-cli canvas "$@"` 并注入 turn socket / manifest 环境变量；
//! * `shared/`、`runs/<run_key>/drafts/`、`runs/<run_key>/media-staging/`。
//!
//! 所有用户可控的相对路径都必须经过 [`safe_resolve_inside`]（拒绝 `..`、NUL 字节与
//! 符号链接逃逸）；租约持久化在 `<root>/.leases.json`，使用原子 temp-file + rename
//! 写入，并以 `generation` 做 fencing。

pub mod error;
pub mod fsx;
pub mod layout;
pub mod lease;
pub mod lock;
pub mod manager;
pub mod manifest;
pub mod path;
pub mod service;
pub mod templates;

pub use error::{WorkspaceError, WorkspaceResult};
pub use layout::{WorkspaceLayout, validate_path_segment};
pub use lease::{Lease, LeaseRequest, LeaseState, LeaseStore, now_unix_ms};
pub use lock::FileLock;
pub use manager::{CanvasWorkspaceManager, PrepareWorkspaceSpec, PreparedWorkspace};
pub use manifest::{MANIFEST_SCHEMA_VERSION, WorkspaceManifest};
pub use path::{path_within, safe_resolve_inside};
pub use service::{
    CanvasIdentity, CanvasWorkspaceHandle, CanvasWorkspaceSettings, CanvasWorkspacesOptions,
    CanvasWorkspacesService, ExecutionStatus, ExpectedHash, HarnessGuard, LeaseIdentity,
    LeaseStatus, LeaseSummary, MigrationPhase, OutputStream, ReleaseOutcome, SettleInput,
    WorkspaceAssetBytesResult, WorkspaceCleanResult, WorkspaceExecuteInput, WorkspaceExecution,
    WorkspaceFile, WorkspaceFileKind, WorkspaceMigrateInput, WorkspaceMigration, WorkspaceOutput,
    WorkspaceQueryInput, WorkspaceQueryResult, WorkspaceReadResult, WorkspaceServiceError,
    WorkspaceServiceErrorCode, WorkspaceWriteInput, WorkspaceWriteResult,
    decode_canvas_workspace_handle,
};
pub use templates::{
    GENERIC_ROLE_GUIDANCE, RoleGuidance, render_agents_md, render_canvas_md, render_canvas_wrapper,
    render_canvas_wrapper_with_bin, role_guidance,
};

/// 文件系统辅助（原子写入 / 可执行位）在 crate 根部直接可达。
pub use fsx::{write_atomic, write_executable};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_surface_is_reachable_from_crate_root() {
        let _ = WorkspaceLayout::new("/tmp/x");
        let manager = CanvasWorkspaceManager::new("/tmp/x");
        assert_eq!(
            manager.leases_path(),
            std::path::Path::new("/tmp/x/.leases.json")
        );
        let _ = MANIFEST_SCHEMA_VERSION;
        let _ = safe_resolve_inside("/tmp/x", "a/b");
        assert!(
            WorkspaceError::io("/tmp/x", std::io::Error::other("boom"))
                .to_string()
                .contains("/tmp/x")
        );
    }
}
