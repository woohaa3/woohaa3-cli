//! `woohaa3-workspace` 的统一错误类型。

use std::path::{Path, PathBuf};

use thiserror::Error;

/// workspace 生命周期中可能出现的错误。
///
/// 所有 IO / JSON 错误都带上了出错路径，方便上层在跨进程转发时定位问题。
#[derive(Debug, Error)]
pub enum WorkspaceError {
    /// 标识符不能安全地用作单个路径片段。
    #[error("invalid path segment `{field}` = {value:?}: {reason}")]
    InvalidSegment {
        /// 字段名（`owner` / `canvas_id` / `run_key` …）。
        field: &'static str,
        /// 原始取值。
        value: String,
        /// 拒绝原因。
        reason: &'static str,
    },

    /// 相对路径里出现了 NUL 字节。
    #[error("path {path:?} contains a NUL byte")]
    NulByte {
        /// 原始路径。
        path: PathBuf,
    },

    /// 只接受 workspace 相对路径，绝对路径被拒绝。
    #[error("path {path:?} is absolute; only workspace-relative paths are allowed")]
    AbsolutePath {
        /// 原始路径。
        path: PathBuf,
    },

    /// 路径里含有 `..` 组件。
    #[error("path {path:?} contains a `..` component; path traversal is rejected")]
    ParentTraversal {
        /// 原始路径。
        path: PathBuf,
    },

    /// 路径（或其某个祖先）是符号链接，最终解析到 workspace 根目录之外。
    #[error("symlink escape: {path:?} resolves to {resolved:?}, outside workspace root {root:?}")]
    SymlinkEscape {
        /// workspace 根目录（已 canonicalize）。
        root: PathBuf,
        /// 被检查的路径。
        path: PathBuf,
        /// 解析后的真实路径。
        resolved: PathBuf,
    },

    /// 已存在的 `.woohaa3/manifest.json` 与本次 prepare 请求的冻结字段不一致。
    #[error("frozen manifest mismatch at {path:?}: {detail}")]
    FrozenManifestMismatch {
        /// manifest 路径。
        path: PathBuf,
        /// 第一个不一致的字段说明。
        detail: String,
    },

    /// 释放了一个不存在的租约。
    #[error("lease `{lease_id}` not found")]
    LeaseNotFound {
        /// 租约 id。
        lease_id: String,
    },

    /// 请求的 generation 落后于该 canvas 已知的最新 generation。
    #[error(
        "stale generation for owner `{owner}` canvas `{canvas_id}`: requested {requested}, current {current}"
    )]
    StaleGeneration {
        /// canvas owner。
        owner: String,
        /// canvas id。
        canvas_id: String,
        /// 调用方请求的 generation。
        requested: u64,
        /// 账本上已知的最新 generation。
        current: u64,
    },

    /// `.leases.json` 存在但无法解析。
    #[error("invalid lease store at {path:?}: {detail}")]
    InvalidLeaseStore {
        /// 租约文件路径。
        path: PathBuf,
        /// 解析失败原因。
        detail: String,
    },

    /// 文件系统错误。
    #[error("io error at {path:?}: {source}")]
    Io {
        /// 出错路径。
        path: PathBuf,
        /// 底层错误。
        #[source]
        source: std::io::Error,
    },

    /// JSON 序列化 / 反序列化错误。
    #[error("json error at {path:?}: {source}")]
    Json {
        /// 出错路径。
        path: PathBuf,
        /// 底层错误。
        #[source]
        source: serde_json::Error,
    },
}

impl WorkspaceError {
    /// 包装一个带路径的 IO 错误。
    pub fn io(path: impl AsRef<Path>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }

    /// 包装一个带路径的 JSON 错误。
    pub fn json(path: impl AsRef<Path>, source: serde_json::Error) -> Self {
        Self::Json {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }

    /// 该错误是否由路径穿越防护触发。
    pub fn is_traversal_rejection(&self) -> bool {
        matches!(
            self,
            Self::NulByte { .. }
                | Self::AbsolutePath { .. }
                | Self::ParentTraversal { .. }
                | Self::SymlinkEscape { .. }
        )
    }
}

/// `woohaa3-workspace` 的便捷 `Result`。
pub type WorkspaceResult<T> = Result<T, WorkspaceError>;
