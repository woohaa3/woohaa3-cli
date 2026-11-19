//! 统一本机 Workspace 布局、租约管理与 `woohaa-canvas` 桥接。

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct WorkspaceLayout {
    pub root: PathBuf,
}

impl WorkspaceLayout {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    pub fn agents_md(&self) -> PathBuf {
        self.root.join("AGENTS.md")
    }

    pub fn woohaa_dir(&self) -> PathBuf {
        self.root.join(".woohaa")
    }

    pub fn shared_dir(&self) -> PathBuf {
        self.root.join("shared")
    }

    pub fn run_dir(&self, run_key: &str) -> PathBuf {
        self.root.join("runs").join(run_key)
    }
}
