//! 锁定式 npm 运行时包管理器。
//!
//! 对齐 `client/web/runtime-components` 与 `runtime-npm-lock.json`：
//! 精确版本 + SHA-512 校验 + 多镜像 TTFB 测速回退 + `<data>/cache/npm/` + `ready.json` + `.leases`。

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct PackageStoreConfig {
    pub data_dir: PathBuf,
    pub npm_lock_path: Option<PathBuf>,
}

impl PackageStoreConfig {
    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache").join("npm")
    }
}
