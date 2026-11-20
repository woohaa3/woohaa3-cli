//! 每次 turn 一个的隔离引擎 home。
//!
//! 目录位于 `<state_dir>/engine-homes/<turn_id>`。Unix 上创建为 `0o700`，
//! 其中的凭据文件以 `0o600` 写入。[`IsolatedEngineHome`] drop 时删除整个目录。

use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::EngineError;

/// 一次引擎运行的隔离 home。
#[derive(Debug)]
pub struct IsolatedEngineHome {
    path: PathBuf,
}

impl IsolatedEngineHome {
    /// 在 `state_dir/engine-homes/<turn_id>` 创建隔离目录。
    ///
    /// `turn_id` 必须是单个安全路径片段，拒绝分隔符、`..` 与控制字符，避免路径逃逸。
    pub fn create(state_dir: &Path, turn_id: &str) -> Result<Self, EngineError> {
        let turn_id = validate_turn_id(turn_id)?;
        let path = state_dir.join("engine-homes").join(turn_id);
        std::fs::create_dir_all(&path)?;
        #[cfg(unix)]
        set_mode(&path, 0o700)?;
        tracing::debug!(path = %path.display(), "已创建隔离引擎目录");
        Ok(Self { path })
    }

    /// 隔离目录的绝对（或调用方传入的）路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 在隔离目录内写入私有文件，并在 Unix 上设为 `0o600`。
    ///
    /// `rel` 必须是相对路径，拒绝绝对路径与任何 `..` 组件。中间目录会一并创建。
    pub fn write_private_file(&self, rel: &str, content: &[u8]) -> Result<PathBuf, EngineError> {
        let path = resolve_inside(&self.path, rel)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if parent != self.path {
                set_mode(parent, 0o700)?;
            }
        }

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(content)?;
        file.sync_all()?;
        #[cfg(unix)]
        set_mode(&path, 0o600)?;
        Ok(path)
    }
}

impl Drop for IsolatedEngineHome {
    fn drop(&mut self) {
        match std::fs::remove_dir_all(&self.path) {
            Ok(()) => {
                tracing::debug!(path = %self.path.display(), "已清理隔离引擎目录");
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(
                    path = %self.path.display(),
                    error = %err,
                    "清理隔离引擎目录失败"
                );
            }
        }
    }
}

fn validate_turn_id(turn_id: &str) -> Result<&str, EngineError> {
    if turn_id.is_empty() {
        return Err(EngineError::InvalidConfig("turn_id 不能为空".to_owned()));
    }
    if turn_id.len() > 200 {
        return Err(EngineError::InvalidConfig(
            "turn_id 不能超过 200 字节".to_owned(),
        ));
    }
    if turn_id == "." || turn_id == ".." {
        return Err(EngineError::InvalidConfig(
            "turn_id 不能是 `.` 或 `..`".to_owned(),
        ));
    }
    if turn_id.contains('/') || turn_id.contains('\\') || turn_id.contains('\0') {
        return Err(EngineError::InvalidConfig(
            "turn_id 包含路径分隔符或 NUL，拒绝路径逃逸".to_owned(),
        ));
    }
    if turn_id.chars().any(|ch| ch.is_control()) {
        return Err(EngineError::InvalidConfig(
            "turn_id 不能包含控制字符".to_owned(),
        ));
    }

    let path = Path::new(turn_id);
    if path.is_absolute() || path.components().any(is_escaping_component) {
        return Err(EngineError::InvalidConfig(
            "turn_id 不是安全的单个路径片段".to_owned(),
        ));
    }
    Ok(turn_id)
}

fn resolve_inside(root: &Path, rel: &str) -> Result<PathBuf, EngineError> {
    if rel.is_empty() {
        return Err(EngineError::InvalidConfig(
            "隔离文件相对路径不能为空".to_owned(),
        ));
    }
    if rel.contains('\0') || rel.contains('\\') {
        return Err(EngineError::InvalidConfig(
            "隔离文件路径包含 NUL 或反斜杠".to_owned(),
        ));
    }

    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        return Err(EngineError::InvalidConfig(
            "拒绝在隔离目录外写入绝对路径".to_owned(),
        ));
    }

    let mut has_normal = false;
    for component in rel_path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(EngineError::InvalidConfig(
                    "拒绝包含 `..` 的隔离文件路径".to_owned(),
                ));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(EngineError::InvalidConfig(
                    "拒绝在隔离目录外写入绝对路径".to_owned(),
                ));
            }
        }
    }
    if !has_normal {
        return Err(EngineError::InvalidConfig(
            "隔离文件相对路径不能只包含 `.`".to_owned(),
        ));
    }

    Ok(root.join(rel_path))
}

fn is_escaping_component(component: Component<'_>) -> bool {
    matches!(
        component,
        Component::ParentDir | Component::RootDir | Component::Prefix(_)
    )
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> Result<(), EngineError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    fn mode_bits(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn create_rejects_path_escape_in_turn_id() {
        let dir = tempfile::tempdir().unwrap();
        for turn_id in [
            "", ".", "..", "../evil", "foo/bar", "foo\\bar", "a\0b", "bad\n",
        ] {
            let err = IsolatedEngineHome::create(dir.path(), turn_id).expect_err(turn_id);
            assert!(
                matches!(err, EngineError::InvalidConfig(_)),
                "{turn_id}: {err}"
            );
        }
        assert!(!dir.path().join("evil").exists());
    }

    #[cfg(unix)]
    #[test]
    fn home_is_0700_and_private_file_is_0600() {
        let dir = tempfile::tempdir().unwrap();
        let home = IsolatedEngineHome::create(dir.path(), "turn-1").unwrap();
        let expected = dir.path().join("engine-homes").join("turn-1");
        assert_eq!(home.path(), expected);
        assert_eq!(mode_bits(home.path()), 0o700);

        let file = home
            .write_private_file("auth/config.json", b"secret")
            .unwrap();
        assert_eq!(file, expected.join("auth").join("config.json"));
        assert_eq!(std::fs::read(&file).unwrap(), b"secret");
        assert_eq!(mode_bits(&file), 0o600);
        assert_eq!(mode_bits(file.parent().unwrap()), 0o700);

        let escaped = home.write_private_file("../outside", b"no");
        assert!(matches!(escaped, Err(EngineError::InvalidConfig(_))));
        let absolute = home.write_private_file("/tmp/outside", b"no");
        assert!(matches!(absolute, Err(EngineError::InvalidConfig(_))));
        assert!(!dir.path().join("outside").exists());
    }

    #[test]
    fn drop_removes_the_isolated_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = {
            let home = IsolatedEngineHome::create(dir.path(), "turn-drop").unwrap();
            let path = home.path().to_path_buf();
            home.write_private_file("secret.txt", b"hide-me").unwrap();
            assert!(path.join("secret.txt").is_file());
            path
        };
        assert!(!path.exists(), "Drop 应删除隔离目录 {path:?}");
        assert!(dir.path().exists(), "不应删除 state_dir");
    }

    #[test]
    fn drop_ignores_already_removed_directory() {
        let dir = tempfile::tempdir().unwrap();
        let home = IsolatedEngineHome::create(dir.path(), "turn-gone").unwrap();
        std::fs::remove_dir_all(home.path()).unwrap();
        drop(home);
    }
}
