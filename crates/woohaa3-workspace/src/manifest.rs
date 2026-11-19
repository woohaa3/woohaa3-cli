//! `.woohaa3/manifest.json` 的冻结身份。
//!
//! manifest 记录一个 canvas run 的**不可变**身份：`owner`、`canvas_id`、
//! `request_id`、`run_key`、`prepared_hash`、`tool_scope`、`generation`。
//! 这些字段一旦写盘，后续 `prepare_run_workspace` 只能原样复用；任何不一致都会
//! 被拒绝（[`WorkspaceError::FrozenManifestMismatch`]），从而防止租约 / 授权在
//! run 中途被悄悄改写。

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{WorkspaceError, WorkspaceResult};
use crate::fsx;

/// 当前 manifest schema 版本。
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;

/// 冻结的 workspace manifest。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceManifest {
    /// schema 版本，便于前向兼容。
    pub schema_version: u32,
    /// canvas owner（冻结）。
    pub owner: String,
    /// canvas id（冻结）。
    pub canvas_id: String,
    /// 触发本 run 的请求 id（冻结）。
    pub request_id: String,
    /// run key（冻结；与 `runs/<run_key>/` 对应）。
    pub run_key: String,
    /// prepare 时计算的内容摘要（冻结）。
    pub prepared_hash: String,
    /// 本 run 被授权的工具 / 资源范围（冻结）。
    pub tool_scope: Vec<String>,
    /// 单调递增的 canvas generation（冻结），用于租约 fencing。
    pub generation: u64,
    /// 角色名（非冻结：仅用于渲染 `AGENTS.md`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    /// 本 turn 的 socket 路径（非冻结：仅用于渲染 wrapper 环境变量）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_socket: Option<String>,
    /// 写盘时间（Unix 毫秒）。
    pub created_at_unix_ms: u64,
    /// 产出该 manifest 的 CLI 版本。
    pub cli_version: String,
}

impl WorkspaceManifest {
    /// 比较两个 manifest 的冻结字段，返回第一处不一致的描述。
    pub fn frozen_mismatch(&self, other: &Self) -> Option<String> {
        macro_rules! check {
            ($field:literal, $left:expr, $right:expr) => {
                if $left != $right {
                    return Some(format!(
                        "frozen field `{}` differs: on-disk {:?}, requested {:?}",
                        $field, $left, $right
                    ));
                }
            };
        }
        check!("owner", self.owner, other.owner);
        check!("canvas_id", self.canvas_id, other.canvas_id);
        check!("request_id", self.request_id, other.request_id);
        check!("run_key", self.run_key, other.run_key);
        check!("prepared_hash", self.prepared_hash, other.prepared_hash);
        check!("tool_scope", self.tool_scope, other.tool_scope);
        check!("generation", self.generation, other.generation);
        None
    }

    /// 序列化为 pretty JSON（带换行）。
    pub fn to_json_bytes(&self) -> WorkspaceResult<Vec<u8>> {
        let mut bytes =
            serde_json::to_vec_pretty(self).map_err(|e| WorkspaceError::json("<manifest>", e))?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

/// 读取 manifest；文件不存在时返回 `Ok(None)`。
pub fn read_manifest(path: &Path) -> WorkspaceResult<Option<WorkspaceManifest>> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let manifest: WorkspaceManifest =
                serde_json::from_slice(&bytes).map_err(|e| WorkspaceError::json(path, e))?;
            Ok(Some(manifest))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(WorkspaceError::io(path, err)),
    }
}

/// 原子写入 manifest。
pub fn write_manifest(path: &Path, manifest: &WorkspaceManifest) -> WorkspaceResult<()> {
    fsx::write_atomic(path, &manifest.to_json_bytes()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> WorkspaceManifest {
        WorkspaceManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            owner: "acct".into(),
            canvas_id: "cv".into(),
            request_id: "req-1".into(),
            run_key: "run-1".into(),
            prepared_hash: "sha256:abc".into(),
            tool_scope: vec!["canvas.read".into()],
            generation: 7,
            role: Some("worker".into()),
            turn_socket: None,
            created_at_unix_ms: 1,
            cli_version: "0.1.0".into(),
        }
    }

    #[test]
    fn round_trips_through_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        let original = manifest();
        write_manifest(&path, &original).unwrap();
        assert_eq!(read_manifest(&path).unwrap().unwrap(), original);
        assert!(
            read_manifest(&dir.path().join("missing.json"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn detects_frozen_mismatches() {
        let base = manifest();
        assert!(base.frozen_mismatch(&base).is_none());

        let mut changed = base.clone();
        changed.generation = 8;
        assert!(
            base.frozen_mismatch(&changed)
                .unwrap()
                .contains("generation")
        );

        let mut scope = base.clone();
        scope.tool_scope = vec!["canvas.write".into()];
        assert!(base.frozen_mismatch(&scope).unwrap().contains("tool_scope"));

        // 非冻结字段不触发不一致。
        let mut cosmetic = base.clone();
        cosmetic.role = Some("reviewer".into());
        cosmetic.turn_socket = Some("/tmp/sock".into());
        assert!(base.frozen_mismatch(&cosmetic).is_none());
    }
}
