//! `CanvasWorkspaceManager`：workspace 布局 + 租约 + run 准备的总入口。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{WorkspaceError, WorkspaceResult};
use crate::fsx;
use crate::layout::{WorkspaceLayout, validate_path_segment};
use crate::lease::{
    Lease, LeaseRequest, LeaseState, LeaseStore, now_unix_ms, read_store, write_store,
};
use crate::lock::FileLock;
use crate::manifest::{MANIFEST_SCHEMA_VERSION, WorkspaceManifest, read_manifest, write_manifest};
use crate::templates;

/// 管理 `<root>/<owner>/<canvas_id>/` 布局与 `<root>/.leases.json` 租约。
///
/// `root` 是**全局 workspace 根目录**（包含所有 owner 目录与租约账本）。
#[derive(Debug, Clone)]
pub struct CanvasWorkspaceManager {
    root: PathBuf,
}

impl CanvasWorkspaceManager {
    /// 以全局根目录构造。
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// 全局 workspace 根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `<root>/.leases.json`。
    pub fn leases_path(&self) -> PathBuf {
        self.root.join(".leases.json")
    }

    /// 构造某个 canvas 的布局。
    pub fn layout(
        &self,
        owner: impl Into<String>,
        canvas_id: impl Into<String>,
    ) -> WorkspaceResult<WorkspaceLayout> {
        WorkspaceLayout::for_canvas(&self.root, owner, canvas_id)
    }

    /// 创建完整目录树并落盘 manifest / AGENTS.md / canvas.md / wrapper。
    ///
    /// 幂等：若 `.woohaa3/manifest.json` 已存在且冻结字段一致，则复用已有记录（不重写
    /// manifest）；否则返回 [`WorkspaceError::FrozenManifestMismatch`]。
    pub fn prepare_run_workspace(
        &self,
        spec: PrepareWorkspaceSpec,
    ) -> WorkspaceResult<PreparedWorkspace> {
        spec.validate()?;

        let layout = self.layout(spec.owner.clone(), spec.canvas_id.clone())?;
        layout.ensure_base_dirs()?;
        layout.ensure_run_dirs(&spec.run_key)?;

        let requested = WorkspaceManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            owner: spec.owner.clone(),
            canvas_id: spec.canvas_id.clone(),
            request_id: spec.request_id.clone(),
            run_key: spec.run_key.clone(),
            prepared_hash: spec.prepared_hash.clone(),
            tool_scope: spec.tool_scope.clone(),
            generation: spec.generation,
            role: Some(spec.effective_role().to_owned()),
            turn_socket: spec.turn_socket.clone(),
            created_at_unix_ms: now_unix_ms(),
            cli_version: env!("CARGO_PKG_VERSION").to_owned(),
        };

        let manifest_path = layout.manifest_path();
        let (manifest, reused_manifest) = match read_manifest(&manifest_path)? {
            Some(existing) => {
                if let Some(detail) = existing.frozen_mismatch(&requested) {
                    return Err(WorkspaceError::FrozenManifestMismatch {
                        path: manifest_path,
                        detail,
                    });
                }
                (existing, true)
            }
            None => {
                write_manifest(&manifest_path, &requested)?;
                (requested, false)
            }
        };

        // AGENTS.md / wrapper 属于可再生成资产：每次 prepare 都按当前 manifest 重写。
        let mut render_manifest = manifest.clone();
        if render_manifest.role.is_none() {
            render_manifest.role = Some(spec.effective_role().to_owned());
        }

        fsx::write_atomic(
            &layout.agents_md(),
            templates::render_agents_md(&render_manifest, spec.role_guidance.as_deref()).as_bytes(),
        )?;
        fsx::write_atomic(
            &layout.canvas_md_path(),
            templates::render_canvas_md().as_bytes(),
        )?;
        fsx::write_executable(
            &layout.canvas_bin_path(),
            templates::render_canvas_wrapper_with_bin(
                &layout,
                &render_manifest,
                spec.cli_bin.as_deref(),
            )
            .as_bytes(),
        )?;
        fsx::write_atomic(
            &layout.canvas_cmd_wrapper_path(),
            templates::render_canvas_cmd_wrapper(
                &layout,
                &render_manifest,
                spec.cli_bin.as_deref(),
            )
            .as_bytes(),
        )?;

        Ok(PreparedWorkspace {
            manifest_path,
            agents_md_path: layout.agents_md(),
            canvas_md_path: layout.canvas_md_path(),
            canvas_bin_path: layout.canvas_bin_path(),
            canvas_cmd_wrapper_path: layout.canvas_cmd_wrapper_path(),
            run_dir: layout.run_dir(&spec.run_key),
            drafts_dir: layout.run_drafts_dir(&spec.run_key),
            media_staging_dir: layout.run_media_staging_dir(&spec.run_key),
            manifest,
            reused_manifest,
            layout,
        })
    }

    /// `<root>/.leases.lock` —— 租约账本的跨进程互斥锁。
    pub fn lease_lock_path(&self) -> PathBuf {
        self.root.join(".leases.lock")
    }

    /// 读取租约账本；文件不存在时返回空账本。
    ///
    /// 读不需要加锁：写入是原子 rename，读到的永远是某个完整快照。
    pub fn load_leases(&self) -> WorkspaceResult<LeaseStore> {
        read_store(&self.leases_path())
    }

    /// 原子写入租约账本（不自行加锁；调用方应持有 [`Self::lease_lock_path`] 的锁）。
    pub fn save_leases(&self, store: &LeaseStore) -> WorkspaceResult<()> {
        write_store(&self.leases_path(), store)
    }

    /// 在 `.leases.lock` 保护下执行一次"读 → 改 → 写"。
    fn update_leases<T>(
        &self,
        mutate: impl FnOnce(&mut LeaseStore) -> WorkspaceResult<T>,
    ) -> WorkspaceResult<T> {
        let _guard = FileLock::acquire(self.lease_lock_path())?;
        let mut store = self.load_leases()?;
        let outcome = mutate(&mut store)?;
        self.save_leases(&store)?;
        Ok(outcome)
    }

    /// 获取租约。
    ///
    /// * generation 落后于账本已知最新值 → [`WorkspaceError::StaleGeneration`]；
    /// * 同一 `(owner, canvas_id, run_key, generation)` 已有生效租约 → 幂等返回该租约。
    ///
    /// 整个过程持有 `.leases.lock`，因此并发 acquire 不会丢更新。
    pub fn acquire_lease(&self, request: LeaseRequest) -> WorkspaceResult<Lease> {
        validate_path_segment("owner", &request.owner)?;
        validate_path_segment("canvas_id", &request.canvas_id)?;
        validate_path_segment("run_key", &request.run_key)?;
        if request.holder.contains('\0') {
            return Err(WorkspaceError::InvalidSegment {
                field: "holder",
                value: request.holder.clone(),
                reason: "must not contain NUL",
            });
        }

        self.update_leases(|store| {
            let now = now_unix_ms();

            if let Some(current) = store.latest_generation(&request.owner, &request.canvas_id)
                && request.generation < current
            {
                return Err(WorkspaceError::StaleGeneration {
                    owner: request.owner.clone(),
                    canvas_id: request.canvas_id.clone(),
                    requested: request.generation,
                    current,
                });
            }

            if let Some(existing) = store.find_active_equivalent(&request, now) {
                return Ok(existing.clone());
            }

            let lease = Lease {
                lease_id: uuid::Uuid::new_v4().simple().to_string(),
                owner: request.owner.clone(),
                canvas_id: request.canvas_id.clone(),
                run_key: request.run_key.clone(),
                generation: request.generation,
                holder: request.holder.clone(),
                state: LeaseState::Active,
                acquired_at_unix_ms: now,
                expires_at_unix_ms: request.ttl_ms.map(|ttl| now.saturating_add(ttl)),
                released_at_unix_ms: None,
            };
            store.leases.push(lease.clone());
            Ok(lease)
        })
    }

    /// 释放租约（幂等：已释放的租约原样返回）。
    pub fn release_lease(&self, lease_id: &str) -> WorkspaceResult<Lease> {
        self.update_leases(|store| {
            let now = now_unix_ms();
            let lease = store
                .leases
                .iter_mut()
                .find(|lease| lease.lease_id == lease_id)
                .ok_or_else(|| WorkspaceError::LeaseNotFound {
                    lease_id: lease_id.to_owned(),
                })?;

            if lease.state == LeaseState::Active {
                lease.state = LeaseState::Released;
                lease.released_at_unix_ms = Some(now);
            }
            Ok(lease.clone())
        })
    }

    /// 列出当前生效的租约（过滤已释放 / 已过期）。
    pub fn list_active_leases(&self) -> WorkspaceResult<Vec<Lease>> {
        let store = self.load_leases()?;
        Ok(store.active_leases(now_unix_ms()))
    }

    /// 列出全部租约（含历史）。
    pub fn list_leases(&self) -> WorkspaceResult<Vec<Lease>> {
        Ok(self.load_leases()?.leases)
    }

    /// 某个 canvas 已知的最新 generation。
    pub fn current_generation(&self, owner: &str, canvas_id: &str) -> WorkspaceResult<Option<u64>> {
        Ok(self.load_leases()?.latest_generation(owner, canvas_id))
    }
}

/// `prepare_run_workspace` 的输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareWorkspaceSpec {
    /// canvas owner。
    pub owner: String,
    /// canvas id。
    pub canvas_id: String,
    /// 本次 run key（决定 `runs/<run_key>/`）。
    pub run_key: String,
    /// 触发本 run 的请求 id。
    pub request_id: String,
    /// canvas generation（租约 fencing 依据）。
    pub generation: u64,
    /// prepare 时计算的内容摘要。
    pub prepared_hash: String,
    /// 本 run 被授权的工具 / 资源范围。
    #[serde(default)]
    pub tool_scope: Vec<String>,
    /// 角色名（决定 `AGENTS.md` 模板）。
    #[serde(default)]
    pub role: String,
    /// 本 turn 的 socket 路径（写进 wrapper 环境变量）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_socket: Option<String>,
    /// 覆盖角色模板 body（可选，测试 / 定制用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_guidance: Option<String>,
    /// 指定 `woohaa3-cli` 二进制绝对路径（写入 `.woohaa3/bin/woohaa3-canvas` 包装脚本）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_bin: Option<String>,
}

impl PrepareWorkspaceSpec {
    /// 构造 spec（`role` 默认 `worker`，`tool_scope` 为空）。
    pub fn new(
        owner: impl Into<String>,
        canvas_id: impl Into<String>,
        run_key: impl Into<String>,
        request_id: impl Into<String>,
        generation: u64,
        prepared_hash: impl Into<String>,
    ) -> Self {
        Self {
            owner: owner.into(),
            canvas_id: canvas_id.into(),
            run_key: run_key.into(),
            request_id: request_id.into(),
            generation,
            prepared_hash: prepared_hash.into(),
            tool_scope: Vec::new(),
            role: "worker".to_owned(),
            turn_socket: None,
            role_guidance: None,
            cli_bin: None,
        }
    }

    /// 设置 tool scope。
    pub fn with_tool_scope<I, S>(mut self, scope: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.tool_scope = scope.into_iter().map(Into::into).collect();
        self
    }

    /// 设置角色。
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = role.into();
        self
    }

    /// 设置 turn socket。
    pub fn with_turn_socket(mut self, socket: impl Into<String>) -> Self {
        self.turn_socket = Some(socket.into());
        self
    }

    /// 覆盖角色指导 body。
    pub fn with_role_guidance(mut self, guidance: impl Into<String>) -> Self {
        self.role_guidance = Some(guidance.into());
        self
    }

    /// 指定 `woohaa3-cli` 二进制绝对路径，写入 wrapper 的 `exec` 行。
    pub fn with_cli_bin(mut self, cli_bin: impl Into<String>) -> Self {
        self.cli_bin = Some(cli_bin.into());
        self
    }

    /// 生效角色名（空串回退 `worker`）。
    pub fn effective_role(&self) -> &str {
        if self.role.trim().is_empty() {
            "worker"
        } else {
            self.role.as_str()
        }
    }

    /// 校验 spec 里所有会落到路径 / 环境变量的字段。
    pub fn validate(&self) -> WorkspaceResult<()> {
        validate_path_segment("owner", &self.owner)?;
        validate_path_segment("canvas_id", &self.canvas_id)?;
        validate_path_segment("run_key", &self.run_key)?;

        for (field, value) in [
            ("request_id", self.request_id.as_str()),
            ("prepared_hash", self.prepared_hash.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(WorkspaceError::InvalidSegment {
                    field,
                    value: value.to_owned(),
                    reason: "must not be empty",
                });
            }
            if value.contains('\0') {
                return Err(WorkspaceError::InvalidSegment {
                    field,
                    value: value.to_owned(),
                    reason: "must not contain NUL",
                });
            }
        }

        for item in &self.tool_scope {
            if item.trim().is_empty() || item.contains('\0') {
                return Err(WorkspaceError::InvalidSegment {
                    field: "tool_scope",
                    value: item.clone(),
                    reason: "entries must be non-empty and NUL-free",
                });
            }
        }

        if let Some(socket) = &self.turn_socket
            && (socket.trim().is_empty() || socket.contains('\0'))
        {
            return Err(WorkspaceError::InvalidSegment {
                field: "turn_socket",
                value: socket.clone(),
                reason: "must be non-empty and NUL-free",
            });
        }

        if let Some(cli_bin) = &self.cli_bin
            && (cli_bin.trim().is_empty() || cli_bin.contains('\0'))
        {
            return Err(WorkspaceError::InvalidSegment {
                field: "cli_bin",
                value: cli_bin.clone(),
                reason: "must be non-empty and NUL-free",
            });
        }
        Ok(())
    }
}

/// `prepare_run_workspace` 的产物。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedWorkspace {
    /// 完整布局。
    pub layout: WorkspaceLayout,
    /// 冻结（或复用的）manifest。
    pub manifest: WorkspaceManifest,
    /// `.woohaa3/manifest.json`。
    pub manifest_path: PathBuf,
    /// `AGENTS.md`。
    pub agents_md_path: PathBuf,
    /// `.woohaa3/canvas.md`。
    pub canvas_md_path: PathBuf,
    /// `.woohaa3/bin/woohaa3-canvas`。
    pub canvas_bin_path: PathBuf,
    /// `.woohaa3/bin/woohaa3-canvas.cmd`（Windows batch wrapper）。
    pub canvas_cmd_wrapper_path: PathBuf,
    /// `runs/<run_key>/`。
    pub run_dir: PathBuf,
    /// `runs/<run_key>/drafts/`。
    pub drafts_dir: PathBuf,
    /// `runs/<run_key>/media-staging/`。
    pub media_staging_dir: PathBuf,
    /// 本次是否复用了已存在的 manifest（幂等 prepare）。
    pub reused_manifest: bool,
}

impl PreparedWorkspace {
    /// canvas 根目录。
    pub fn canvas_root(&self) -> &Path {
        self.layout.canvas_root()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn spec() -> PrepareWorkspaceSpec {
        PrepareWorkspaceSpec::new("acct", "cv", "run-1", "req-1", 1, "sha256:abc")
            .with_tool_scope(["canvas.read", "canvas.write:drafts"])
            .with_role("worker")
            .with_turn_socket("/tmp/turn.sock")
    }

    #[test]
    fn spec_validation_rejects_unsafe_fields() {
        let mut bad = spec();
        bad.run_key = "../escape".into();
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.request_id = "  ".into();
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.tool_scope = vec!["ok".into(), "".into()];
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.turn_socket = Some(String::new());
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.cli_bin = Some(String::new());
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.cli_bin = Some("   ".into());
        assert!(bad.validate().is_err());

        let mut bad = spec();
        bad.cli_bin = Some("/opt/woohaa3\0/bin".into());
        assert!(bad.validate().is_err());

        spec()
            .with_cli_bin("/opt/woohaa3/bin/woohaa3-cli")
            .validate()
            .unwrap();

        spec().validate().unwrap();
    }

    #[test]
    fn prepare_writes_pinned_cli_bin_into_wrapper() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CanvasWorkspaceManager::new(dir.path());

        let prepared = manager
            .prepare_run_workspace(spec().with_cli_bin("/tmp/my dir/woohaa3-cli"))
            .unwrap();
        let wrapper = fs::read_to_string(&prepared.canvas_bin_path).unwrap();
        assert!(
            wrapper.contains("exec '/tmp/my dir/woohaa3-cli' canvas \"$@\""),
            "{wrapper}"
        );
        assert!(wrapper.contains("WOOHAA3_MANIFEST="));
    }

    #[test]
    fn prepare_without_cli_bin_stays_backward_compatible() {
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
    fn prepare_creates_files_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CanvasWorkspaceManager::new(dir.path());

        let first = manager.prepare_run_workspace(spec()).unwrap();
        assert!(!first.reused_manifest);
        assert!(first.manifest_path.is_file());
        assert!(first.agents_md_path.is_file());
        assert!(first.canvas_md_path.is_file());
        assert!(first.canvas_bin_path.is_file());
        assert!(first.canvas_cmd_wrapper_path.is_file());

        let second = manager.prepare_run_workspace(spec()).unwrap();
        assert!(second.reused_manifest);
        assert_eq!(first.manifest, second.manifest);
    }

    #[test]
    fn prepare_rejects_frozen_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CanvasWorkspaceManager::new(dir.path());
        manager.prepare_run_workspace(spec()).unwrap();

        let mut changed = spec();
        changed.generation = 2;
        let err = manager.prepare_run_workspace(changed).unwrap_err();
        assert!(matches!(err, WorkspaceError::FrozenManifestMismatch { .. }));
    }

    #[test]
    fn prepare_refuses_unsafe_spec() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CanvasWorkspaceManager::new(dir.path());
        let mut bad = spec();
        bad.canvas_id = "cv/../x".into();
        assert!(manager.prepare_run_workspace(bad).is_err());
        assert!(!dir.path().join("cv").exists());
    }

    #[test]
    fn concurrent_acquires_do_not_lose_updates() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        let handles: Vec<_> = (0..8)
            .map(|index| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let manager = CanvasWorkspaceManager::new(&root);
                    manager.acquire_lease(
                        LeaseRequest::new("acct", "cv", format!("run-{index}"), 1)
                            .with_holder(format!("agent-{index}")),
                    )
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap().unwrap();
        }

        let active = CanvasWorkspaceManager::new(&root)
            .list_active_leases()
            .unwrap();
        assert_eq!(active.len(), 8, "lock must serialize read-modify-write");
        assert!(
            !root.join(".leases.lock").exists(),
            "lock file must be released"
        );
    }

    #[test]
    fn acquire_release_and_stale_generation() {
        let dir = tempfile::tempdir().unwrap();
        let manager = CanvasWorkspaceManager::new(dir.path());

        let lease = manager
            .acquire_lease(LeaseRequest::new("acct", "cv", "run-1", 5).with_holder("agent-a"))
            .unwrap();
        assert!(lease.is_active_at(now_unix_ms()));
        assert_eq!(manager.list_active_leases().unwrap().len(), 1);

        // 幂等：同一身份重复获取返回同一条。
        let again = manager
            .acquire_lease(LeaseRequest::new("acct", "cv", "run-1", 5).with_holder("agent-a"))
            .unwrap();
        assert_eq!(again.lease_id, lease.lease_id);

        // 陈旧 generation。
        let err = manager
            .acquire_lease(LeaseRequest::new("acct", "cv", "run-2", 4))
            .unwrap_err();
        assert!(matches!(err, WorkspaceError::StaleGeneration { .. }));

        // 释放后 active 列表为空。
        let released = manager.release_lease(&lease.lease_id).unwrap();
        assert_eq!(released.state, LeaseState::Released);
        assert!(manager.list_active_leases().unwrap().is_empty());
        assert_eq!(manager.list_leases().unwrap().len(), 1);

        // 释放后仍可获取同 generation。
        manager
            .acquire_lease(LeaseRequest::new("acct", "cv", "run-2", 5))
            .unwrap();

        // 未知租约。
        assert!(matches!(
            manager.release_lease("nope").unwrap_err(),
            WorkspaceError::LeaseNotFound { .. }
        ));

        // 租约文件确实是 JSON 且不是临时文件残留。
        let raw = fs::read_to_string(manager.leases_path()).unwrap();
        assert!(raw.contains("\"leases\""));
    }
}
