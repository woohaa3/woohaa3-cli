//! 跨平台进程树治理（首期 Linux Process Group，后续扩展 Windows Job Object）。
//!
//! 核心机制：
//!
//! 1. **独立进程组**：子进程创建时经 [`configure_isolated_group`] 调用
//!    [`std::os::unix::process::CommandExt::process_group`]`(0)`，使子进程自建进程组
//!    （`PGID == PID`）。此后 `kill(-pgid, sig)` 可对整棵进程树做原子化信号投递，
//!    既不会误伤主进程，也支持一次性清理所有后代。
//! 2. **PID 复用防护**：`/proc/<pid>/stat` 的 field 22（`starttime`，自启动以来的
//!    jiffies）对同一 PID 的不同实例几乎必然不同。[`ProcessIdentity`] 记录
//!    `pid / pgid / start_ticks / boot_id`，[`is_same_process`] 据此判定“还是不是当初
//!    那个进程”，避免误杀被 PID 复用的无关进程。
//! 3. **两阶段终止**：[`terminate_process_group`] 先向 `-pgid` 发 `SIGTERM`，在宽限期
//!    内轮询整组退场；超时则升级 `SIGKILL`，最后确认组内不再有存活成员。
//!
//! “存活”口径：状态为 `Z`（僵尸）的进程已经死亡、只是等待父进程回收，因此[刻意地]
//! 不计入进程组成员，也不视为存活。

use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(target_os = "linux")]
use std::fs;

/// SIGTERM 宽限期内轮询进程组状态的间隔。
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// 发出 SIGKILL 后，确认整组消失的最长等待时间。
const KILL_VERIFY_TIMEOUT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// 进程组隔离
// ---------------------------------------------------------------------------

/// 为子进程配置独立进程组（Unix 下避免信号波及主进程并支持整组清理）。
///
/// 调用后 `spawn` 出来的子进程满足 `PGID == PID`；其所有后代默认继承同一进程组，
/// 于是对 `-pgid` 发信号即可整树投递。
pub fn configure_isolated_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

// ---------------------------------------------------------------------------
// 公开类型
// ---------------------------------------------------------------------------

/// 进程身份指纹，用于抵御 PID 复用。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProcessIdentity {
    /// 进程 ID。
    pub pid: u32,
    /// 进程组 ID（本实现中等于组首进程的 pid）。
    pub pgid: i32,
    /// `/proc/<pid>/stat` 的 field 22：`starttime`（自系统启动以来的 jiffies）。
    /// 读取失败时为 [`None`]，此时只能退化为“是否存在”判定。
    pub start_ticks: Option<u64>,
    /// 内核启动 ID（`/proc/sys/kernel/random/boot_id`），提供跨重启的粗粒度防护。
    pub boot_id: String,
}

/// 进程组终止的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TerminateOutcome {
    /// 发起终止前，组内已无存活进程。
    AlreadyExited,
    /// 仅在 SIGTERM 宽限期内即整组退出。
    Graceful,
    /// SIGTERM 未生效，升级 SIGKILL 后整组退出。
    Killed,
}

/// 进程治理错误。
#[derive(Debug, thiserror::Error)]
pub enum ProcError {
    /// 底层 IO 失败（例如 `spawn`）。
    #[error("进程操作 IO 失败: {0}")]
    Io(#[from] std::io::Error),
    /// `pgid` 必须为正数。
    #[error("非法进程组 ID: {0}")]
    InvalidProcessGroup(i32),
    /// 信号投递失败。
    #[error("向进程组 {pgid} 发送信号 {signal} 失败: {source}")]
    Signal {
        /// 信号编号。
        signal: i32,
        /// 目标进程组。
        pgid: i32,
        /// 内核返回的错误。
        #[source]
        source: std::io::Error,
    },
    /// 进程组不存在（`ESRCH`）。
    #[error("进程组 {0} 不存在")]
    GroupNotFound(i32),
    /// SIGKILL 发出后，组内仍有存活成员。
    #[error("SIGKILL 之后进程组 {0} 仍有存活成员")]
    GroupStillAlive(i32),
    /// 当前平台不支持进程组管理。
    #[error("当前平台不支持进程组管理")]
    Unsupported,
}

// ---------------------------------------------------------------------------
// /proc 解析（Linux）
// ---------------------------------------------------------------------------

/// `/proc/<pid>/stat` 中我们关心的字段。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LinuxStat {
    /// field 3：进程状态（单字符，`Z` 表示僵尸）。
    state: char,
    /// field 5：进程组 ID。
    pgid: i32,
    /// field 22：starttime（jiffies）。
    start_ticks: u64,
}

/// 解析 `/proc/<pid>/stat`。
///
/// 注意 field 2（`comm`）被圆括号包裹且可包含空格与括号，因此必须从**最后一个** `)`
/// 之后开始切分。切分后偏移关系：`state` = 整体 field 3 = 局部索引 0，
/// `pgrp` = field 5 = 局部索引 2，`starttime` = field 22 = 局部索引 19。
#[cfg(target_os = "linux")]
fn read_linux_stat(pid: u32) -> Option<LinuxStat> {
    let content = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = content.rfind(')')?;
    let mut fields = content.get(close + 1..)?.split_whitespace();

    let state = fields.next()?.chars().next()?;
    let _ppid = fields.next()?;
    let pgid = fields.next()?.parse().ok()?;
    // 已消费局部索引 0..=2，starttime 位于局部索引 19，故再跳过 16 项。
    let start_ticks = fields.nth(16)?.parse().ok()?;

    Some(LinuxStat {
        state,
        pgid,
        start_ticks,
    })
}

/// 读取 `/proc/<pid>/stat` field 22（`starttime`）。
///
/// 该值配合 `boot_id` 构成抵御 PID 复用的指纹；进程不存在或无法解析时返回 [`None`]。
pub fn read_linux_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        read_linux_stat(pid).map(|stat| stat.start_ticks)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// 读取 `/proc/<pid>/stat` field 5（`pgrp`，进程组 ID）。
pub fn read_linux_pgid(pid: u32) -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        read_linux_stat(pid).map(|stat| stat.pgid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// 读取内核启动 ID。
///
/// 这是“跨重启 PID 复用”的廉价粗粒度防护：boot_id 变化即意味着所有历史身份全部失效。
pub fn read_boot_id() -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(String::new())
    }
}

// ---------------------------------------------------------------------------
// 进程存活与进程组枚举
// ---------------------------------------------------------------------------

/// `pid` 是否仍存在于内核进程表中（包括尚未被回收的僵尸）。
pub fn process_exists(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(not(target_os = "linux"), unix))]
    {
        let ret = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if ret == 0 {
            return true;
        }
        // EPERM 表示进程存在但无权限发信号。
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

/// `pid` 是否是**存活**进程（僵尸不算存活）。
pub fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(read_linux_stat(pid), Some(stat) if stat.state != 'Z')
    }
    #[cfg(not(target_os = "linux"))]
    {
        process_exists(pid)
    }
}

/// 枚举指定进程组中所有**存活**（非僵尸）成员的 PID，结果升序排列。
///
/// 采用扫描 `/proc` 的保守实现：僵尸虽然仍隶属于该进程组，但已经死亡，故被排除。
pub fn process_group_pids(pgid: i32) -> Vec<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut pids = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else {
            return pids;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if let Some(stat) = read_linux_stat(pid) {
                if stat.pgid == pgid && stat.state != 'Z' {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pgid;
        Vec::new()
    }
}

/// 进程组内是否还有存活成员。
pub fn process_group_has_live_members(pgid: i32) -> bool {
    !process_group_pids(pgid).is_empty()
}

// ---------------------------------------------------------------------------
// 身份校验
// ---------------------------------------------------------------------------

/// 判定 `identity` 描述的进程是否仍是“当初那个”进程。
///
/// - 进程不存在（或已成为僵尸）→ `false`；
/// - 记录了 `start_ticks` 且与当前 `/proc/<pid>/stat` field 22 不符 → `false`（PID 复用）；
/// - `start_ticks` 为 [`None`]（当初读取失败）时退化为存在性判定。
pub fn is_same_process(identity: &ProcessIdentity) -> bool {
    #[cfg(target_os = "linux")]
    {
        match read_linux_stat(identity.pid) {
            // 僵尸身份已不具“存活进程”语义。
            None | Some(LinuxStat { state: 'Z', .. }) => false,
            Some(stat) => match identity.start_ticks {
                Some(expected) => stat.start_ticks == expected,
                None => true,
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = identity;
        false
    }
}

// ---------------------------------------------------------------------------
// 信号投递与终止
// ---------------------------------------------------------------------------

/// 向整个进程组投递信号：`kill(-pgid, signal)`。
#[cfg(unix)]
fn send_signal_to_group(pgid: i32, signal: i32) -> Result<(), ProcError> {
    // pgid > 0 已由调用方保证；取负后作用于整组。
    let ret = unsafe { libc::kill(-(pgid as libc::pid_t), signal) };
    if ret == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Err(ProcError::GroupNotFound(pgid))
    } else {
        Err(ProcError::Signal {
            signal,
            pgid,
            source: err,
        })
    }
}

/// 终止整个进程组：`SIGTERM` → 宽限期轮询 → `SIGKILL` → 确认无存活成员。
///
/// 宽限期内组内全部退出返回 [`TerminateOutcome::Graceful`]；需要升级 SIGKILL 才退出的
/// 返回 [`TerminateOutcome::Killed`]；调用时组已不存在返回
/// [`TerminateOutcome::AlreadyExited`]。若 SIGKILL 之后仍有存活成员，返回
/// [`ProcError::GroupStillAlive`]。
#[cfg(unix)]
pub fn terminate_process_group(
    pgid: i32,
    grace_period: Duration,
) -> Result<TerminateOutcome, ProcError> {
    if pgid <= 0 {
        return Err(ProcError::InvalidProcessGroup(pgid));
    }

    if !process_group_has_live_members(pgid) {
        return Ok(TerminateOutcome::AlreadyExited);
    }

    match send_signal_to_group(pgid, libc::SIGTERM) {
        Ok(()) => {}
        // 组恰好在这一瞬间消失，同样视为已完成。
        Err(ProcError::GroupNotFound(_)) => return Ok(TerminateOutcome::AlreadyExited),
        Err(err) => return Err(err),
    }

    let deadline = Instant::now() + grace_period;
    loop {
        if !process_group_has_live_members(pgid) {
            return Ok(TerminateOutcome::Graceful);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(POLL_INTERVAL));
    }

    // 宽限期已过，升级为不可捕获、不可忽略的 SIGKILL。
    match send_signal_to_group(pgid, libc::SIGKILL) {
        Ok(()) => {}
        Err(ProcError::GroupNotFound(_)) => return Ok(TerminateOutcome::Graceful),
        Err(err) => return Err(err),
    }

    let kill_deadline = Instant::now() + KILL_VERIFY_TIMEOUT;
    loop {
        if !process_group_has_live_members(pgid) {
            return Ok(TerminateOutcome::Killed);
        }
        if Instant::now() >= kill_deadline {
            return Err(ProcError::GroupStillAlive(pgid));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// 非 Unix 平台的占位实现。
#[cfg(not(unix))]
pub fn terminate_process_group(
    pgid: i32,
    grace_period: Duration,
) -> Result<TerminateOutcome, ProcError> {
    let _ = (pgid, grace_period);
    Err(ProcError::Unsupported)
}

// ---------------------------------------------------------------------------
// 隔离启动
// ---------------------------------------------------------------------------

/// 以独立进程组启动子进程，并返回子进程句柄与其身份指纹。
///
/// 内部会先调用 [`configure_isolated_group`]，因此 `identity.pgid` 即子进程 pid；
/// `start_ticks` 在 `spawn` 返回后立即从 `/proc/<pid>/stat` 读取。
pub fn spawn_isolated(
    cmd: &mut Command,
    boot_id: &str,
) -> Result<(std::process::Child, ProcessIdentity), ProcError> {
    configure_isolated_group(cmd);
    let child = cmd.spawn()?;
    let pid = child.id();
    // process_group(0) 保证 PGID == PID；读取失败时按此约定兜底。
    let pgid = read_linux_pgid(pid).unwrap_or(pid as i32);
    let identity = ProcessIdentity {
        pid,
        pgid,
        start_ticks: read_linux_start_ticks(pid),
        boot_id: boot_id.to_string(),
    };
    Ok((child, identity))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configures_command_without_panic() {
        let mut cmd = Command::new("true");
        configure_isolated_group(&mut cmd);
    }

    #[test]
    #[cfg(unix)]
    fn rejects_invalid_process_group_id() {
        assert!(matches!(
            terminate_process_group(0, Duration::from_millis(1)),
            Err(ProcError::InvalidProcessGroup(0))
        ));
        assert!(matches!(
            terminate_process_group(-42, Duration::from_millis(1)),
            Err(ProcError::InvalidProcessGroup(-42))
        ));
    }

    #[test]
    fn missing_pid_has_no_stat_fingerprint() {
        assert_eq!(read_linux_start_ticks(999_999_999), None);
        assert_eq!(read_linux_pgid(999_999_999), None);
        assert!(!process_alive(999_999_999));
        assert!(!process_exists(999_999_999));
    }
}
