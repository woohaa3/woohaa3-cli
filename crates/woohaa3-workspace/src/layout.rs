//! Workspace 目录布局。
//!
//! 单个 canvas 的布局为 `<global_root>/<owner>/<canvas_id>/`：
//!
//! ```text
//! <canvas_root>/
//! ├── AGENTS.md
//! ├── .woohaa3/
//! │   ├── manifest.json
//! │   ├── canvas.md
//! │   └── bin/
//! │       ├── woohaa3-canvas      # 0755, Unix sh wrapper，转发到 `woohaa3-cli canvas`
//! │       └── woohaa3-canvas.cmd  # Windows batch wrapper，转发到 `woohaa3-cli canvas`
//! ├── shared/                      # 跨协作者交换文件
//! └── runs/
//!     └── <run_key>/
//!         ├── drafts/
//!         └── media-staging/
//! ```

use std::path::{Path, PathBuf};

use crate::error::{WorkspaceError, WorkspaceResult};
use crate::path::safe_resolve_inside;

/// 单个 canvas 的目录布局。
///
/// 字段 `root` 指向 **canvas 根目录**（即 `<global_root>/<owner>/<canvas_id>`），
/// 而不是全局 workspace 根目录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceLayout {
    /// canvas 根目录。
    pub root: PathBuf,
    /// canvas owner（[`WorkspaceLayout::new`] 构造时为空串）。
    pub owner: String,
    /// canvas id（[`WorkspaceLayout::new`] 构造时为空串）。
    pub canvas_id: String,
}

impl WorkspaceLayout {
    /// 直接用 canvas 根目录构造（不校验 owner / canvas_id）。
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            owner: String::new(),
            canvas_id: String::new(),
        }
    }

    /// 按 `<global_root>/<owner>/<canvas_id>` 构造，并校验两个路径片段。
    pub fn for_canvas(
        global_root: impl AsRef<Path>,
        owner: impl Into<String>,
        canvas_id: impl Into<String>,
    ) -> WorkspaceResult<Self> {
        let owner = owner.into();
        let canvas_id = canvas_id.into();
        validate_path_segment("owner", &owner)?;
        validate_path_segment("canvas_id", &canvas_id)?;
        Ok(Self {
            root: global_root.as_ref().join(&owner).join(&canvas_id),
            owner,
            canvas_id,
        })
    }

    /// canvas 根目录。
    pub fn canvas_root(&self) -> &Path {
        &self.root
    }

    /// `AGENTS.md`。
    pub fn agents_md(&self) -> PathBuf {
        self.root.join("AGENTS.md")
    }

    /// `.woohaa3/`。
    pub fn woohaa3_dir(&self) -> PathBuf {
        self.root.join(".woohaa3")
    }

    /// `.woohaa3/manifest.json`。
    pub fn manifest_path(&self) -> PathBuf {
        self.woohaa3_dir().join("manifest.json")
    }

    /// `.woohaa3/canvas.md`。
    pub fn canvas_md_path(&self) -> PathBuf {
        self.woohaa3_dir().join("canvas.md")
    }

    /// `.woohaa3/bin/`。
    pub fn canvas_bin_dir(&self) -> PathBuf {
        self.woohaa3_dir().join("bin")
    }

    /// `.woohaa3/bin/woohaa3-canvas`。
    pub fn canvas_bin_path(&self) -> PathBuf {
        self.canvas_bin_dir().join("woohaa3-canvas")
    }

    /// `.woohaa3/bin/woohaa3-canvas.cmd`（Windows batch wrapper）。
    pub fn canvas_cmd_wrapper_path(&self) -> PathBuf {
        self.canvas_bin_dir().join("woohaa3-canvas.cmd")
    }

    /// `shared/`。
    pub fn shared_dir(&self) -> PathBuf {
        self.root.join("shared")
    }

    /// `runs/`。
    pub fn runs_dir(&self) -> PathBuf {
        self.root.join("runs")
    }

    /// `runs/<run_key>/`。
    pub fn run_dir(&self, run_key: &str) -> PathBuf {
        self.runs_dir().join(run_key)
    }

    /// `runs/<run_key>/drafts/`。
    pub fn run_drafts_dir(&self, run_key: &str) -> PathBuf {
        self.run_dir(run_key).join("drafts")
    }

    /// `runs/<run_key>/media-staging/`。
    pub fn run_media_staging_dir(&self, run_key: &str) -> PathBuf {
        self.run_dir(run_key).join("media-staging")
    }

    /// 把 `rel_path` 安全解析到 canvas 根目录之内（见 [`safe_resolve_inside`]）。
    pub fn safe_resolve_inside(&self, rel_path: impl AsRef<Path>) -> WorkspaceResult<PathBuf> {
        safe_resolve_inside(&self.root, rel_path)
    }

    /// 创建 canvas 根目录、`.woohaa3/`、`.woohaa3/bin/`、`shared/`、`runs/`。
    pub fn ensure_base_dirs(&self) -> WorkspaceResult<()> {
        for dir in [
            self.root.clone(),
            self.woohaa3_dir(),
            self.canvas_bin_dir(),
            self.shared_dir(),
            self.runs_dir(),
        ] {
            create_dir_all(&dir)?;
        }
        Ok(())
    }

    /// 创建 `runs/<run_key>/drafts/` 与 `runs/<run_key>/media-staging/`。
    pub fn ensure_run_dirs(&self, run_key: &str) -> WorkspaceResult<()> {
        validate_path_segment("run_key", run_key)?;
        create_dir_all(&self.runs_dir())?;
        for dir in [
            self.run_dir(run_key),
            self.run_drafts_dir(run_key),
            self.run_media_staging_dir(run_key),
        ] {
            create_dir_all(&dir)?;
        }
        Ok(())
    }
}

/// 校验一个字符串可以被安全地用作单个路径片段。
///
/// 拒绝：空串、`.`、`..`、路径分隔符、NUL、控制字符，以及超长片段。
pub fn validate_path_segment(field: &'static str, value: &str) -> WorkspaceResult<()> {
    let reject = |reason: &'static str| {
        Err(WorkspaceError::InvalidSegment {
            field,
            value: value.to_owned(),
            reason,
        })
    };

    if value.is_empty() {
        return reject("must not be empty");
    }
    if value.len() > 200 {
        return reject("must not exceed 200 bytes");
    }
    if value == "." || value == ".." {
        return reject("must not be `.` or `..`");
    }
    if value.contains('/') || value.contains('\\') {
        return reject("must not contain path separators");
    }
    if value.chars().any(|c| c == '\0' || c.is_control()) {
        return reject("must not contain NUL or control characters");
    }
    Ok(())
}

fn create_dir_all(path: &Path) -> WorkspaceResult<()> {
    std::fs::create_dir_all(path).map_err(|e| WorkspaceError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canvas_layout_points_at_expected_paths() {
        let layout = WorkspaceLayout::for_canvas("/ws", "acct_1", "cv_2").unwrap();
        assert_eq!(layout.canvas_root(), Path::new("/ws/acct_1/cv_2"));
        assert_eq!(layout.agents_md(), Path::new("/ws/acct_1/cv_2/AGENTS.md"));
        assert_eq!(
            layout.manifest_path(),
            Path::new("/ws/acct_1/cv_2/.woohaa3/manifest.json")
        );
        assert_eq!(
            layout.canvas_md_path(),
            Path::new("/ws/acct_1/cv_2/.woohaa3/canvas.md")
        );
        assert_eq!(
            layout.canvas_bin_path(),
            Path::new("/ws/acct_1/cv_2/.woohaa3/bin/woohaa3-canvas")
        );
        assert_eq!(
            layout.canvas_cmd_wrapper_path(),
            Path::new("/ws/acct_1/cv_2/.woohaa3/bin/woohaa3-canvas.cmd")
        );
        assert_eq!(layout.shared_dir(), Path::new("/ws/acct_1/cv_2/shared"));
        assert_eq!(
            layout.run_drafts_dir("run-1"),
            Path::new("/ws/acct_1/cv_2/runs/run-1/drafts")
        );
        assert_eq!(
            layout.run_media_staging_dir("run-1"),
            Path::new("/ws/acct_1/cv_2/runs/run-1/media-staging")
        );
    }

    #[test]
    fn legacy_new_constructor_keeps_plain_root() {
        let layout = WorkspaceLayout::new("/ws");
        assert_eq!(layout.agents_md(), Path::new("/ws/AGENTS.md"));
        assert_eq!(layout.woohaa3_dir(), Path::new("/ws/.woohaa3"));
        assert_eq!(layout.shared_dir(), Path::new("/ws/shared"));
        assert_eq!(layout.run_dir("r"), Path::new("/ws/runs/r"));
    }

    #[test]
    fn rejects_traversal_ish_identifiers() {
        for (owner, canvas) in [
            ("..", "cv"),
            ("acct/../x", "cv"),
            ("acct", ""),
            ("acct", "cv/../"),
            ("acct", "a\\b"),
            ("acct", "cv\0x"),
        ] {
            let err = WorkspaceLayout::for_canvas("/ws", owner, canvas).unwrap_err();
            assert!(
                matches!(err, WorkspaceError::InvalidSegment { .. }),
                "{owner:?}/{canvas:?} -> {err:?}"
            );
        }
    }

    #[test]
    fn ensure_dirs_creates_full_tree() {
        let dir = tempfile::tempdir().unwrap();
        let layout = WorkspaceLayout::for_canvas(dir.path(), "acct", "cv").unwrap();
        layout.ensure_base_dirs().unwrap();
        layout.ensure_run_dirs("run-1").unwrap();

        for path in [
            layout.canvas_root().to_path_buf(),
            layout.woohaa3_dir(),
            layout.canvas_bin_dir(),
            layout.shared_dir(),
            layout.runs_dir(),
            layout.run_drafts_dir("run-1"),
            layout.run_media_staging_dir("run-1"),
        ] {
            assert!(path.is_dir(), "{path:?} should be a directory");
        }
    }

    #[test]
    fn ensure_run_dirs_rejects_bad_run_key() {
        let dir = tempfile::tempdir().unwrap();
        let layout = WorkspaceLayout::for_canvas(dir.path(), "acct", "cv").unwrap();
        assert!(layout.ensure_run_dirs("../escape").is_err());
    }
}
