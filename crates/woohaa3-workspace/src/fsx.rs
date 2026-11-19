//! 小的文件系统辅助：原子写入与可执行位。

use std::io::Write;
use std::path::Path;

use crate::error::{WorkspaceError, WorkspaceResult};

/// `create_dir_all`，错误带路径。
pub fn create_dir_all(path: &Path) -> WorkspaceResult<()> {
    std::fs::create_dir_all(path).map_err(|e| WorkspaceError::io(path, e))
}

/// 原子写入：先写同目录下的临时文件，`sync_all` 后 `rename` 覆盖目标。
///
/// 同目录保证 `rename` 是原子替换（不会跨设备）。失败时尽力清理临时文件。
pub fn write_atomic(path: &Path, bytes: &[u8]) -> WorkspaceResult<()> {
    write_atomic_with_mode(path, bytes, None)
}

/// 与 [`write_atomic`] 相同，但可指定最终权限位（如 `0o755`）。
///
/// 权限在 `rename` 之前设置到临时文件上，因此目标文件一出现就具备正确权限。
pub fn write_atomic_with_mode(path: &Path, bytes: &[u8], mode: Option<u32>) -> WorkspaceResult<()> {
    let parent = path.parent().ok_or_else(|| {
        WorkspaceError::io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent"),
        )
    })?;
    create_dir_all(parent)?;

    let tmp = parent.join(format!(".woohaa3-tmp-{}", uuid::Uuid::new_v4().simple()));
    let write_result = (|| -> WorkspaceResult<()> {
        let mut file = std::fs::File::create(&tmp).map_err(|e| WorkspaceError::io(&tmp, e))?;
        file.write_all(bytes)
            .map_err(|e| WorkspaceError::io(&tmp, e))?;
        file.sync_all().map_err(|e| WorkspaceError::io(&tmp, e))?;
        drop(file);
        if let Some(mode) = mode {
            set_mode(&tmp, mode)?;
        }
        std::fs::rename(&tmp, path).map_err(|e| WorkspaceError::io(path, e))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    write_result
}

/// 设置文件权限位（Unix）。
#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> WorkspaceResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|e| WorkspaceError::io(path, e))
}

/// 非 Unix 平台上是 no-op。
#[cfg(not(unix))]
pub fn set_mode(_path: &Path, _mode: u32) -> WorkspaceResult<()> {
    Ok(())
}

/// 把可执行脚本写到 `path` 并保证 `0o755`。
pub fn write_executable(path: &Path, bytes: &[u8]) -> WorkspaceResult<()> {
    write_atomic_with_mode(path, bytes, Some(0o755))
}

/// 读文本文件，错误带路径。
pub fn read_to_string(path: &Path) -> WorkspaceResult<String> {
    std::fs::read_to_string(path).map_err(|e| WorkspaceError::io(path, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("value.json");
        write_atomic(&target, b"one").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"one");
        write_atomic(&target, b"two").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"two");

        let leftovers: Vec<_> = std::fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().starts_with(".woohaa3-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn executable_write_sets_exact_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("bin").join("woohaa3-canvas");
        write_executable(&target, b"#!/bin/sh\n").unwrap();
        let mode = std::fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }
}
