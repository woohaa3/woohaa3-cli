//! 跨进程租约锁。
//!
//! `.leases.json` 的更新是"读 → 改 → 原子写"序列；仅靠 rename 无法防住两个进程
//! 同时读到同一份旧账本再各自覆盖（丢更新会破坏 generation fencing）。这里用
//! `<root>/.leases.lock` 上的 `create_new` 独占创建做互斥，纯 std 实现：
//!
//! * 拿到锁时写入 pid + 时间戳，便于诊断；
//! * 超过 [`STALE_LOCK_AFTER`] 未释放的锁被认为是崩溃残留，会被回收；
//! * [`FileLock`] 在 `Drop` 时删除锁文件，因此 panic / 提前 return 也能释放。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::error::{WorkspaceError, WorkspaceResult};

/// 锁被视作崩溃残留的年龄。
pub const STALE_LOCK_AFTER: Duration = Duration::from_secs(30);

/// 默认获取锁的超时时间。
pub const DEFAULT_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

const RETRY_INTERVAL: Duration = Duration::from_millis(5);

/// 一个已持有的文件锁；`Drop` 时删除锁文件。
#[derive(Debug)]
pub struct FileLock {
    path: PathBuf,
    released: bool,
}

impl FileLock {
    /// 获取 `path` 上的独占锁，最多等待 [`DEFAULT_LOCK_TIMEOUT`]。
    pub fn acquire(path: impl Into<PathBuf>) -> WorkspaceResult<Self> {
        Self::acquire_timeout(path, DEFAULT_LOCK_TIMEOUT)
    }

    /// 获取 `path` 上的独占锁，最多等待 `timeout`。
    pub fn acquire_timeout(path: impl Into<PathBuf>, timeout: Duration) -> WorkspaceResult<Self> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            crate::fsx::create_dir_all(parent)?;
        }

        let deadline = Instant::now() + timeout;
        loop {
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(mut file) => {
                    let _ = writeln!(file, "pid={} at={:?}", std::process::id(), Instant::now());
                    let _ = file.sync_all();
                    return Ok(Self {
                        path,
                        released: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    // 崩溃残留：超过阈值直接回收。
                    if is_stale(&path) {
                        let _ = std::fs::remove_file(&path);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(WorkspaceError::io(
                            &path,
                            std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "timed out waiting for workspace lease lock",
                            ),
                        ));
                    }
                    std::thread::sleep(RETRY_INTERVAL);
                }
                Err(err) => return Err(WorkspaceError::io(&path, err)),
            }
        }
    }

    /// 锁文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 显式释放；等价于 drop。
    pub fn release(mut self) {
        self.unlock();
    }

    fn unlock(&mut self) {
        if !self.released {
            self.released = true;
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        self.unlock();
    }
}

fn is_stale(path: &Path) -> bool {
    std::fs::metadata(path)
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|age| age > STALE_LOCK_AFTER)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_is_exclusive_and_drop_releases() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".leases.lock");

        let lock = FileLock::acquire(&path).unwrap();
        assert!(path.is_file());

        // 另一个"进程"（这里是另一个句柄）拿不到。
        let err = FileLock::acquire_timeout(&path, Duration::from_millis(30)).unwrap_err();
        assert!(matches!(err, WorkspaceError::Io { .. }), "{err:?}");

        lock.release();
        assert!(!path.exists());
        FileLock::acquire(&path).unwrap();
    }

    #[test]
    fn stale_lock_is_reclaimed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".leases.lock");
        std::fs::write(&path, b"pid=99999\n").unwrap();
        // 把 mtime 拨回过去。
        let old = std::time::SystemTime::now() - (STALE_LOCK_AFTER + Duration::from_secs(5));
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_modified(old).unwrap();
        drop(file);

        let lock = FileLock::acquire_timeout(&path, Duration::from_millis(200)).unwrap();
        assert!(lock.path().is_file());
    }
}
