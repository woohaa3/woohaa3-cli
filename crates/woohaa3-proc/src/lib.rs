//! 跨平台进程树治理（Linux Process Group / macOS libproc + Process Group / Windows Job Object）。
//!
//! 核心机制：
//!
//! 1. **独立进程组 / 作业对象**：
//!    - Unix（Linux / macOS）下子进程创建时经 [`configure_isolated_group`] 调用
//!      [`std::os::unix::process::CommandExt::process_group`]`(0)`，使子进程自建进程组
//!      （`PGID == PID`），此后 `kill(-pgid, sig)` 可对整棵进程树做原子化信号投递。
//!    - Windows 下配置 `CREATE_NEW_PROCESS_GROUP` 并在 [`spawn_isolated`] 中为子进程绑定
//!      带 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的 `WindowsJobObject`，保证退出或强杀时
//!      整棵子进程树被内核回收。
//! 2. **PID 复用防护**：
//!    - Linux 读取 `/proc/<pid>/stat` field 22（`starttime`，jiffies）；
//!    - macOS 读取 `proc_pidinfo(PROC_PIDTBSDINFO)` 的启动时间（微秒级 `u64`）；
//!    - Windows 读取 `GetProcessTimes` 的 `lpCreationTime`（100ns 级 `u64`）。
//!
//!    [`ProcessIdentity`] 记录 `pid / pgid / start_ticks / boot_id`，[`is_same_process`] 据此判定
//!    “还是不是当初那个进程”，避免误杀被 PID 复用的无关进程。
//! 3. **两阶段终止**：[`terminate_process_group`] 先尝试温和结束（Unix `SIGTERM` / Windows
//!    `CTRL_BREAK_EVENT`），在宽限期内轮询整组退场；超时则升级强杀（Unix `SIGKILL` / Windows
//!    `TerminateJobObject` + 关闭 Job Handle），最后确认组内不再有存活成员。
//!
//! “存活”口径：状态为僵尸（Linux `Z` / macOS `SZOMB`）或 Windows 已结束进程的残留句柄
//! 均不计入进程组成员，也不视为存活。

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

use std::process::Command;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

#[cfg(windows)]
pub use windows::WindowsJobObject;

/// SIGTERM / 温和终止宽限期内轮询进程组状态的间隔。
#[cfg(any(unix, windows))]
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// 发出强杀后，确认整组消失的最长等待时间。
#[cfg(any(unix, windows))]
pub(crate) const KILL_VERIFY_TIMEOUT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// 进程组隔离
// ---------------------------------------------------------------------------

/// 为子进程配置独立进程组（Unix 下 `setpgid(0, 0)`，Windows 下 `CREATE_NEW_PROCESS_GROUP`）。
///
/// 调用后 Unix 下 `spawn` 出来的子进程满足 `PGID == PID`；其所有后代默认继承同一进程组，
/// 于是对 `-pgid` 发信号即可整树投递。
pub fn configure_isolated_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        windows::configure_isolated_group(cmd);
    }
    #[cfg(all(not(unix), not(windows)))]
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
    /// 进程启动时间指纹：
    /// - Linux：`/proc/<pid>/stat` 的 field 22（`starttime`，自系统启动以来的 jiffies）；
    /// - macOS：`proc_bsdinfo` 的启动时间（微秒）；
    /// - Windows：`GetProcessTimes` 的 `lpCreationTime`（100ns FILETIME 整数值）。
    ///
    /// 读取失败时为 [`None`]，此时只能退化为“是否存活”判定。
    pub start_ticks: Option<u64>,
    /// 宿主启动 ID（Linux `boot_id` / macOS `kern.boottime` / Windows 启动时间戳），
    /// 提供跨重启的粗粒度防护。
    pub boot_id: String,
}

/// 进程组终止的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum TerminateOutcome {
    /// 发起终止前，组内已无存活进程。
    AlreadyExited,
    /// 仅在宽限期内即整组退出。
    Graceful,
    /// 温和终止未生效，升级强杀后整组退出。
    Killed,
}

/// 进程治理错误。
#[derive(Debug, thiserror::Error)]
pub enum ProcError {
    /// 底层 IO 失败（例如 `spawn` 或 Win32 Job Object 系统调用）。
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
    /// 强杀发出后，组内仍有存活成员。
    #[error("SIGKILL 之后进程组 {0} 仍有存活成员")]
    GroupStillAlive(i32),
    /// 当前平台不支持进程组管理。
    #[error("当前平台不支持进程组管理")]
    Unsupported,
}

/// 受管隔离进程封装：将 [`std::process::Child`] 与 [`ProcessIdentity`]（以及 Windows
/// 下的 `WindowsJobObject` 引用）组合在一起，便于统一管理生命周期与整组终止。
#[derive(Debug)]
pub struct ManagedProcess {
    child: std::process::Child,
    identity: ProcessIdentity,
    #[cfg(windows)]
    job: Option<std::sync::Arc<WindowsJobObject>>,
}

impl ManagedProcess {
    /// 以独立进程组 / Job Object 启动子进程并返回受管句柄。
    pub fn spawn(cmd: &mut Command, boot_id: &str) -> Result<Self, ProcError> {
        configure_isolated_group(cmd);
        let child = cmd.spawn()?;
        let pid = child.id();

        #[cfg(windows)]
        let job = windows::attach_child_to_new_job(&child)?;

        let pgid = read_process_pgid(pid).unwrap_or(pid as i32);
        let identity = ProcessIdentity {
            pid,
            pgid,
            start_ticks: read_process_start_ticks(pid),
            boot_id: boot_id.to_string(),
        };
        Ok(Self {
            child,
            identity,
            #[cfg(windows)]
            job,
        })
    }

    /// 返回底层 [`std::process::Child`] 的不可变引用。
    pub fn child(&self) -> &std::process::Child {
        &self.child
    }

    /// 返回底层 [`std::process::Child`] 的可变引用。
    pub fn child_mut(&mut self) -> &mut std::process::Child {
        &mut self.child
    }

    /// 返回该进程的身份指纹。
    pub fn identity(&self) -> &ProcessIdentity {
        &self.identity
    }

    /// 拆出底层 [`std::process::Child`] 与 [`ProcessIdentity`]。
    pub fn into_parts(self) -> (std::process::Child, ProcessIdentity) {
        (self.child, self.identity)
    }

    /// 终止该受管进程所属的整棵进程树。
    pub fn terminate(&self, grace_period: Duration) -> Result<TerminateOutcome, ProcError> {
        terminate_process_group(self.identity.pgid, grace_period)
    }

    /// 返回 Windows 下绑定的 Job Object 引用（若进程在绑定前已退出则为 [`None`]）。
    #[cfg(windows)]
    pub fn job(&self) -> Option<&std::sync::Arc<WindowsJobObject>> {
        self.job.as_ref()
    }
}

// ---------------------------------------------------------------------------
// 进程指纹与启动 ID
// ---------------------------------------------------------------------------

/// 读取 `/proc/<pid>/stat` field 22（`starttime`）。
///
/// Linux 专用接口，保持向后兼容；非 Linux 平台返回 [`None`]。
/// 跨平台调用方请使用 [`read_process_start_ticks`]。
pub fn read_linux_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux::read_start_ticks(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// 读取 `/proc/<pid>/stat` field 5（`pgrp`，进程组 ID）。
///
/// Linux 专用接口，保持向后兼容；非 Linux 平台返回 [`None`]。
/// 跨平台调用方请使用 [`read_process_pgid`]。
pub fn read_linux_pgid(pid: u32) -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::read_pgid(pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        None
    }
}

/// 跨平台读取进程启动时间指纹（用于防 PID 复用）：
/// - Linux：`/proc/<pid>/stat` field 22（jiffies）；
/// - macOS：`proc_pidinfo(PROC_PIDTBSDINFO)` 的启动时间（微秒 `u64`）；
/// - Windows：`GetProcessTimes` 的 `lpCreationTime`（100ns `u64`）。
pub fn read_process_start_ticks(pid: u32) -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux::read_start_ticks(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_start_ticks(pid)
    }
    #[cfg(windows)]
    {
        windows::read_start_ticks(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = pid;
        None
    }
}

/// 跨平台读取进程的进程组 ID（Windows 下返回对应逻辑组 ID / 根进程 PID）。
pub fn read_process_pgid(pid: u32) -> Option<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::read_pgid(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_pgid(pid)
    }
    #[cfg(windows)]
    {
        windows::read_pgid(pid)
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let pid_t = libc::pid_t::try_from(pid).ok()?;
        if pid_t <= 0 {
            return None;
        }
        let pgid = unsafe { libc::getpgid(pid_t) };
        (pgid > 0).then_some(pgid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        None
    }
}

/// 读取内核启动 ID。
///
/// 这是“跨重启 PID 复用”的廉价粗粒度防护：boot_id 变化即意味着所有历史身份全部失效。
/// - Linux：`/proc/sys/kernel/random/boot_id`；
/// - macOS：`sysctl` `kern.boottime`；
/// - Windows：系统启动时间戳推导的稳定标识。
pub fn read_boot_id() -> std::io::Result<String> {
    #[cfg(target_os = "linux")]
    {
        linux::read_boot_id()
    }
    #[cfg(target_os = "macos")]
    {
        macos::read_boot_id()
    }
    #[cfg(windows)]
    {
        windows::read_boot_id()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Ok(String::new())
    }
}

// ---------------------------------------------------------------------------
// 进程存活与进程组枚举
// ---------------------------------------------------------------------------

/// `pid` 是否仍存在于内核进程表中（包括尚未被回收的僵尸 / Windows 已退出但仍有句柄打开的进程）。
pub fn process_exists(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::process_exists(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::process_exists(pid)
    }
    #[cfg(windows)]
    {
        windows::process_exists(pid)
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let Ok(pid_t) = libc::pid_t::try_from(pid) else {
            return false;
        };
        if pid_t <= 0 {
            return false;
        }
        let ret = unsafe { libc::kill(pid_t, 0) };
        if ret == 0 {
            return true;
        }
        // EPERM 表示进程存在但无权限发信号。
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

/// `pid` 是否是**存活**进程（僵尸与已退出进程不算存活）。
pub fn process_alive(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::process_alive(pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::process_alive(pid)
    }
    #[cfg(windows)]
    {
        windows::process_alive(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        process_exists(pid)
    }
}

/// 枚举指定进程组中所有**存活**（非僵尸）成员的 PID，结果升序排列。
///
/// - Linux：扫描 `/proc` 排除状态 `Z`；
/// - macOS：`libproc` 枚举进程组成员并排除状态 `SZOMB`；
/// - Windows：查询受管 Job Object 成员列表并过滤 `STILL_ACTIVE`。
pub fn process_group_pids(pgid: i32) -> Vec<u32> {
    #[cfg(target_os = "linux")]
    {
        linux::process_group_pids(pgid)
    }
    #[cfg(target_os = "macos")]
    {
        macos::process_group_pids(pgid)
    }
    #[cfg(windows)]
    {
        windows::process_group_pids(pgid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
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
/// - 进程不存在（或已成为僵尸 / 已退出）→ `false`；
/// - 记录了 `start_ticks` 且与当前进程启动时间指纹不符 → `false`（PID 复用）；
/// - `start_ticks` 为 [`None`]（当初读取失败）时退化为存活判定。
pub fn is_same_process(identity: &ProcessIdentity) -> bool {
    #[cfg(target_os = "linux")]
    {
        linux::is_same_process(identity)
    }
    #[cfg(target_os = "macos")]
    {
        macos::is_same_process(identity)
    }
    #[cfg(windows)]
    {
        windows::is_same_process(identity)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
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

/// 终止整个进程组：温和终止 → 宽限期轮询 → 强杀 → 确认无存活成员。
///
/// - Unix（Linux / macOS）：`kill(-pgid, SIGTERM)` → 宽限期轮询 → `kill(-pgid, SIGKILL)`；
/// - Windows：`CTRL_BREAK_EVENT` → 宽限期轮询 → `TerminateJobObject` + 关闭 Job Handle。
///
/// 宽限期内组内全部退出返回 [`TerminateOutcome::Graceful`]；需要升级强杀才退出的
/// 返回 [`TerminateOutcome::Killed`]；调用时组已不存在返回
/// [`TerminateOutcome::AlreadyExited`]。若强杀之后仍有存活成员，返回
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

/// Windows 平台实现：经 Job Object 与进程组表终止整棵进程树。
#[cfg(windows)]
pub fn terminate_process_group(
    pgid: i32,
    grace_period: Duration,
) -> Result<TerminateOutcome, ProcError> {
    windows::terminate_process_group(pgid, grace_period)
}

/// 其他未知平台的占位实现。
#[cfg(not(any(unix, windows)))]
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

/// 以独立进程组 / Job Object 启动子进程，并返回子进程句柄与其身份指纹。
///
/// 内部会先调用 [`configure_isolated_group`]，因此 `identity.pgid` 即子进程 pid；
/// `start_ticks` 在 `spawn` 返回后立即经 [`read_process_start_ticks`] 读取。
pub fn spawn_isolated(
    cmd: &mut Command,
    boot_id: &str,
) -> Result<(std::process::Child, ProcessIdentity), ProcError> {
    let managed = ManagedProcess::spawn(cmd, boot_id)?;
    Ok(managed.into_parts())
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
    #[cfg(any(unix, windows))]
    fn rejects_invalid_process_group_id() {
        assert!(matches!(
            terminate_process_group(0, Duration::from_millis(1)),
            Err(ProcError::InvalidProcessGroup(0))
        ));
        assert!(matches!(
            terminate_process_group(-42, Duration::from_millis(1)),
            Err(ProcError::InvalidProcessGroup(-42))
        ));
        assert!(matches!(
            terminate_process_group(i32::MIN, Duration::from_millis(1)),
            Err(ProcError::InvalidProcessGroup(i32::MIN))
        ));
    }

    #[test]
    fn missing_pid_has_no_stat_fingerprint() {
        assert_eq!(read_linux_start_ticks(999_999_999), None);
        assert_eq!(read_linux_pgid(999_999_999), None);
        assert_eq!(read_process_start_ticks(999_999_999), None);
        assert_eq!(read_process_pgid(999_999_999), None);
        assert!(!process_alive(999_999_999));
        assert!(!process_exists(999_999_999));
    }

    #[test]
    fn zero_pid_and_non_positive_pgid_are_handled_safely() {
        assert!(!process_exists(0));
        assert!(!process_alive(0));
        assert_eq!(read_process_start_ticks(0), None);
        assert_eq!(read_process_pgid(0), None);
        assert!(process_group_pids(0).is_empty());
        assert!(process_group_pids(-1).is_empty());
        assert!(!process_group_has_live_members(0));
        assert!(!process_group_has_live_members(-99));
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn current_process_identity_and_start_ticks_contract() {
        let pid = std::process::id();
        assert!(process_exists(pid), "当前进程必须存在");
        assert!(process_alive(pid), "当前进程必须存活");

        let start_ticks = read_process_start_ticks(pid);
        assert!(start_ticks.is_some(), "当前进程应能读取启动时间指纹");
        assert_eq!(
            read_process_start_ticks(pid),
            start_ticks,
            "同一进程的启动时间指纹应保持稳定"
        );

        let pgid = read_process_pgid(pid).expect("当前进程应有有效 pgid");
        assert!(pgid > 0, "当前进程 pgid 应为正数");

        let boot_id = read_boot_id().expect("应能读取 boot_id");
        assert!(!boot_id.is_empty(), "boot_id 不应为空");

        let identity = ProcessIdentity {
            pid,
            pgid,
            start_ticks,
            boot_id,
        };
        assert!(
            is_same_process(&identity),
            "当前进程应与其自身身份指纹匹配"
        );

        let mut tampered = identity.clone();
        tampered.start_ticks = start_ticks.map(|t| t.wrapping_add(1));
        assert!(
            !is_same_process(&tampered),
            "篡改 start_ticks 后必须判定为不同进程（防 PID 复用）"
        );

        let mut degraded = identity.clone();
        degraded.start_ticks = None;
        assert!(
            is_same_process(&degraded),
            "start_ticks 缺失时应退化为存活判定"
        );

        let absent = ProcessIdentity {
            pid: 999_999_999,
            pgid: 999_999_999,
            start_ticks: None,
            boot_id: String::new(),
        };
        assert!(!is_same_process(&absent), "不存在的 PID 不应匹配");
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn current_process_appears_in_its_process_group_on_unix() {
        let pid = std::process::id();
        let pgid = read_process_pgid(pid).expect("当前进程 pgid");
        let members = process_group_pids(pgid);
        assert!(
            members.contains(&pid),
            "当前进程 {pid} 应出现在其进程组 {pgid} 的存活成员列表中: {members:?}"
        );
        assert!(process_group_has_live_members(pgid));
    }
}
