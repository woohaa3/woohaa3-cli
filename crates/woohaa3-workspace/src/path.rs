//! 路径穿越防护。
//!
//! [`safe_resolve_inside`] 是 workspace 内所有"用户可控相对路径"的唯一入口：
//!
//! 1. 拒绝含 NUL 字节的路径；
//! 2. 拒绝绝对路径与 Windows 盘符前缀；
//! 3. 拒绝任何 `..` 组件（即使它最终又被抵消）；
//! 4. 通过 canonicalize 检查符号链接逃逸——包括中间的目录软链与（可能悬空的）
//!    末尾软链。
//!
//! 返回值是**拼接后但未 canonicalize** 的路径，语义上保证"只要 workspace 根目录
//! 不被外部并发替换，写入就不会逃出根目录"。

use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};

use crate::error::{WorkspaceError, WorkspaceResult};

/// 把 `rel_path` 安全地解析到 `root` 之内。
///
/// * `rel_path` 为空时返回 `root` 本身。
/// * 拒绝 `..`、NUL 字节、绝对路径。
/// * 若路径（或其任一已存在的祖先）是符号链接且解析结果落在 `root` 之外，
///   返回 [`WorkspaceError::SymlinkEscape`]。
pub fn safe_resolve_inside(
    root: impl AsRef<Path>,
    rel_path: impl AsRef<Path>,
) -> WorkspaceResult<PathBuf> {
    let root = root.as_ref();
    let rel = rel_path.as_ref();

    // 1) NUL 字节。`as_encoded_bytes` 在 Unix 上就是原始字节。
    if rel.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(WorkspaceError::NulByte {
            path: rel.to_path_buf(),
        });
    }

    if rel.as_os_str().is_empty() {
        return Ok(root.to_path_buf());
    }

    // 2) 绝对路径 / 盘符前缀 + 3) `..` 组件。
    if rel.is_absolute() {
        return Err(WorkspaceError::AbsolutePath {
            path: rel.to_path_buf(),
        });
    }
    for component in rel.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => {
                return Err(WorkspaceError::ParentTraversal {
                    path: rel.to_path_buf(),
                });
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(WorkspaceError::AbsolutePath {
                    path: rel.to_path_buf(),
                });
            }
        }
    }

    let joined = root.join(rel);

    // 4) 符号链接逃逸：把根目录与候选路径都解析到"最深的已存在祖先"再比较前缀。
    let root_real = canonicalize_allow_missing(root).map_err(|e| WorkspaceError::io(root, e))?;
    let joined_real =
        canonicalize_allow_missing(&joined).map_err(|e| WorkspaceError::io(&joined, e))?;

    if !path_within(&joined_real, &root_real) {
        return Err(WorkspaceError::SymlinkEscape {
            root: root_real,
            path: joined,
            resolved: joined_real,
        });
    }

    Ok(joined)
}

/// 校验 `candidate` 是否位于 `base` 之内（两者都应是已解析的绝对路径）。
pub fn path_within(candidate: &Path, base: &Path) -> bool {
    candidate == base || candidate.starts_with(base)
}

/// canonicalize `path`；不存在的尾部组件会被原样拼回。
///
/// 与 [`std::fs::canonicalize`] 的区别：路径（或部分祖先）不存在时不会失败，而是
/// 找到最深的已存在祖先做 canonicalize，再把缺失的尾部按顺序接回去。若某个已存在
/// 的祖先是悬空软链，则 canonicalize 失败并向上抛出 IO 错误——这同样会被上层当作
/// 逃逸信号处理。
fn canonicalize_allow_missing(path: &Path) -> io::Result<PathBuf> {
    let absolute = absolutize(path)?;
    let mut missing: Vec<OsString> = Vec::new();
    let mut cursor = absolute.clone();

    loop {
        match std::fs::symlink_metadata(&cursor) {
            Ok(_) => {
                // 注意：对悬空软链这里会失败，错误向上传播。
                let mut resolved = cursor.canonicalize()?;
                for part in missing.iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(_) => {
                let Some(name) = cursor.file_name().map(OsString::from) else {
                    // 走到文件系统根仍未命中（基本不可能），退回绝对路径。
                    return Ok(absolute);
                };
                missing.push(name);
                match cursor.parent() {
                    Some(parent) if parent != cursor => cursor = parent.to_path_buf(),
                    _ => return Ok(absolute),
                }
            }
        }
    }
}

fn absolutize(path: &Path) -> io::Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolves_plain_relative_paths() {
        let root = Path::new("/tmp/ws-root");
        let resolved = safe_resolve_inside(root, "shared/a.txt").unwrap();
        assert_eq!(resolved, root.join("shared/a.txt"));
        assert_eq!(safe_resolve_inside(root, "").unwrap(), root);
        assert_eq!(safe_resolve_inside(root, ".").unwrap(), root.join("."));
    }

    #[test]
    fn rejects_parent_traversal() {
        let root = Path::new("/tmp/ws-root");
        for bad in [
            "../escape",
            "a/../../b",
            "a/b/..",
            "..",
            "shared/../../etc/passwd",
        ] {
            let err = safe_resolve_inside(root, bad).unwrap_err();
            assert!(
                matches!(err, WorkspaceError::ParentTraversal { .. }),
                "{bad} -> {err:?}"
            );
        }
    }

    #[test]
    fn rejects_nul_bytes_and_absolute_paths() {
        let root = Path::new("/tmp/ws-root");
        let err = safe_resolve_inside(root, "a\0b").unwrap_err();
        assert!(matches!(err, WorkspaceError::NulByte { .. }));

        let err = safe_resolve_inside(root, "/etc/passwd").unwrap_err();
        assert!(matches!(err, WorkspaceError::AbsolutePath { .. }));

        let err = safe_resolve_inside(root, Path::new("/").join("etc").join("passwd")).unwrap_err();
        assert!(matches!(err, WorkspaceError::AbsolutePath { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"nope").unwrap();

        // 中间目录软链指向根目录之外。
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let err = safe_resolve_inside(&root, "link/secret.txt").unwrap_err();
        assert!(
            matches!(err, WorkspaceError::SymlinkEscape { .. }),
            "{err:?}"
        );

        // 末尾软链指向根目录之外。
        std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("file")).unwrap();
        let err = safe_resolve_inside(&root, "file").unwrap_err();
        assert!(
            matches!(err, WorkspaceError::SymlinkEscape { .. }),
            "{err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn allows_symlinks_that_stay_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(root.join("real")).unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("alias")).unwrap();

        let resolved = safe_resolve_inside(&root, "alias/inside.txt").unwrap();
        assert_eq!(resolved, root.join("alias/inside.txt"));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(dir.path().join("missing-target"), root.join("dangling"))
            .unwrap();

        let err = safe_resolve_inside(&root, "dangling").unwrap_err();
        assert!(matches!(err, WorkspaceError::Io { .. }), "{err:?}");
    }

    #[test]
    fn works_when_root_does_not_exist_yet() {
        let root = Path::new("/tmp/does-not-exist-yet/ws-root");
        let resolved = safe_resolve_inside(root, "shared/a.txt").unwrap();
        assert_eq!(resolved, root.join("shared/a.txt"));
        assert!(safe_resolve_inside(root, "../x").is_err());
    }
}
