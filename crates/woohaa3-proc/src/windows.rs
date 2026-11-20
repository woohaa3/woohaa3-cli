//! Windows 进程树治理实现：基于最小化 Win32 `kernel32` FFI 与 Job Object。
//!
//! 零额外外部依赖，完全离线可编：
//! - [`WindowsJobObject`] 封装 `CreateJobObjectW` + `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` +
//!   `AssignProcessToJobObject` + `TerminateJobObject` + `Drop` 自动 `CloseHandle`；
//! - 全局进程组表 `Mutex<HashMap<i32, Arc<WindowsJobObject>>>` 记录经 `spawn_isolated` 启动的
//!   Job Object，使 `terminate_process_group(pgid, grace)` 能先尝试温和结束再强杀并关闭句柄，
//!   一次性回收父进程及全部孙进程。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::{KILL_VERIFY_TIMEOUT, POLL_INTERVAL, ProcError, ProcessIdentity, TerminateOutcome};

type Handle = *mut c_void;
type Bool = i32;
type Dword = u32;
type Uint = u32;
type UlongLong = u64;
type UlongPtr = usize;
type SizeT = usize;
type Lpcwstr = *const u16;
type Lpvoid = *mut c_void;

const FALSE: Bool = 0;
const STILL_ACTIVE: Dword = 259;
const PROCESS_TERMINATE: Dword = 0x0001;
const PROCESS_SET_QUOTA: Dword = 0x0100;
const PROCESS_QUERY_LIMITED_INFORMATION: Dword = 0x1000;
const CREATE_NEW_PROCESS_GROUP: Dword = 0x0000_0200;
const CTRL_BREAK_EVENT: Dword = 1;
const JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS: u32 = 3;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: Dword = 0x0000_2000;
const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_MORE_DATA: i32 = 234;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FileTime {
    dw_low_date_time: Dword,
    dw_high_date_time: Dword,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: Dword,
    minimum_working_set_size: SizeT,
    maximum_working_set_size: SizeT,
    active_process_limit: Dword,
    affinity: UlongPtr,
    priority_class: Dword,
    scheduling_class: Dword,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IoCounters {
    read_operation_count: UlongLong,
    write_operation_count: UlongLong,
    other_operation_count: UlongLong,
    read_transfer_count: UlongLong,
    write_transfer_count: UlongLong,
    other_transfer_count: UlongLong,
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: SizeT,
    job_memory_limit: SizeT,
    peak_process_memory_used: SizeT,
    peak_job_memory_used: SizeT,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(lp_job_attributes: Lpvoid, lp_name: Lpcwstr) -> Handle;
    fn SetInformationJobObject(
        h_job: Handle,
        job_object_information_class: u32,
        lp_job_object_information: Lpvoid,
        cb_job_object_information_length: Dword,
    ) -> Bool;
    fn QueryInformationJobObject(
        h_job: Handle,
        job_object_information_class: u32,
        lp_job_object_information: Lpvoid,
        cb_job_object_information_length: Dword,
        lp_return_length: *mut Dword,
    ) -> Bool;
    fn AssignProcessToJobObject(h_job: Handle, h_process: Handle) -> Bool;
    fn TerminateJobObject(h_job: Handle, u_exit_code: Uint) -> Bool;
    fn OpenProcess(
        dw_desired_access: Dword,
        b_inherit_handle: Bool,
        dw_process_id: Dword,
    ) -> Handle;
    fn TerminateProcess(h_process: Handle, u_exit_code: Uint) -> Bool;
    fn GetExitCodeProcess(h_process: Handle, lp_exit_code: *mut Dword) -> Bool;
    fn GetProcessTimes(
        h_process: Handle,
        lp_creation_time: *mut FileTime,
        lp_exit_time: *mut FileTime,
        lp_kernel_time: *mut FileTime,
        lp_user_time: *mut FileTime,
    ) -> Bool;
    fn GenerateConsoleCtrlEvent(dw_ctrl_event: Dword, dw_process_group_id: Dword) -> Bool;
    fn CloseHandle(h_object: Handle) -> Bool;
    fn GetTickCount64() -> UlongLong;
    fn GetSystemTimeAsFileTime(lp_system_time_as_file_time: *mut FileTime);
}

/// 内部 RAII 句柄守卫，确保通过 `OpenProcess` 打开的句柄绝不泄漏。
struct OwnedHandle(Handle);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Windows Job Object 句柄封装。
///
/// 通过 [`WindowsJobObject::new_kill_on_close`] 创建的 Job Object 会立即配置
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`，在最后一个句柄被 [`Drop`] 关闭时由内核
/// 自动终止并回收整棵子进程树。
#[derive(Debug)]
pub struct WindowsJobObject {
    handle: Handle,
}

// SAFETY: Win32 Job Object 内核句柄可安全跨线程传递及并发调用内核 API。
unsafe impl Send for WindowsJobObject {}
unsafe impl Sync for WindowsJobObject {}

impl WindowsJobObject {
    /// 创建一个启用 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` 的匿名 Job Object。
    pub fn new_kill_on_close() -> std::io::Result<Self> {
        let handle = unsafe { CreateJobObjectW(ptr::null_mut(), ptr::null()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let job = Self { handle };

        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = unsafe {
            SetInformationJobObject(
                job.handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&mut info as *mut JobObjectExtendedLimitInformation).cast::<c_void>(),
                size_of::<JobObjectExtendedLimitInformation>() as Dword,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(job)
    }

    /// 将已打开的进程句柄加入当前 Job Object。
    pub fn assign_raw_handle(&self, process_handle: Handle) -> std::io::Result<()> {
        let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// 将 `std::process::Child` 加入当前 Job Object。
    pub fn assign_child(&self, child: &Child) -> std::io::Result<()> {
        self.assign_raw_handle(child.as_raw_handle())
    }

    /// 按 PID 打开进程并加入当前 Job Object。
    pub fn assign_pid(&self, pid: u32) -> std::io::Result<()> {
        let raw = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid) };
        if raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let handle = OwnedHandle(raw);
        self.assign_raw_handle(handle.0)
    }

    /// 强行终止当前 Job Object 中的全部进程（含全部后代）。
    pub fn terminate(&self, exit_code: u32) -> std::io::Result<()> {
        let ok = unsafe { TerminateJobObject(self.handle, exit_code) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// 枚举当前仍归属该 Job Object 的进程 PID 列表。
    pub fn process_ids(&self) -> std::io::Result<Vec<u32>> {
        // JOBOBJECT_BASIC_PROCESS_ID_LIST 布局：
        // offset 0: DWORD NumberOfAssignedProcesses
        // offset 4: DWORD NumberOfProcessIdsInList
        // offset 8: ULONG_PTR ProcessIdList[N]
        const HEADER_BYTES: usize = 2 * size_of::<Dword>();
        let mut cap: usize = 32;

        for _ in 0..6 {
            let total_bytes = HEADER_BYTES + cap * size_of::<UlongPtr>();
            // 使用 Vec<u64> 保证 8 字节对齐，满足 DWORD(4) 与 ULONG_PTR(4/8) 的对齐要求。
            let words = total_bytes.div_ceil(size_of::<u64>());
            let mut buf = vec![0u64; words];
            let mut ret_len: Dword = 0;

            let buf_bytes = Dword::try_from(words.saturating_mul(size_of::<u64>()))
                .map_err(|_| std::io::Error::other("job process list buffer too large"))?;
            let ok = unsafe {
                QueryInformationJobObject(
                    self.handle,
                    JOB_OBJECT_BASIC_PROCESS_ID_LIST_CLASS,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes,
                    &mut ret_len,
                )
            };

            let base_ptr = buf.as_ptr().cast::<u8>();
            // SAFETY: `buf` 长度至少为 `HEADER_BYTES` 且按 8 字节对齐。
            let assigned = unsafe { ptr::read(base_ptr.cast::<Dword>()) } as usize;
            let in_list =
                unsafe { ptr::read(base_ptr.add(size_of::<Dword>()).cast::<Dword>()) } as usize;

            if ok == 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_MORE_DATA) {
                    cap = assigned.max(cap.saturating_mul(2)).saturating_add(16);
                    continue;
                }
                return Err(err);
            }

            let count = in_list.min(cap);
            let list_ptr = unsafe { base_ptr.add(HEADER_BYTES).cast::<UlongPtr>() };
            let mut pids = Vec::with_capacity(count);
            for i in 0..count {
                // SAFETY: `i < count <= cap`，位于 `buf` 已分配范围且 8 字节对齐。
                let raw_pid = unsafe { ptr::read(list_ptr.add(i)) };
                if let Ok(pid) = u32::try_from(raw_pid)
                    && pid > 0
                {
                    pids.push(pid);
                }
            }
            return Ok(pids);
        }

        Err(std::io::Error::other(
            "QueryInformationJobObject exceeded retry limit",
        ))
    }
}

impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = ptr::null_mut();
        }
    }
}

/// 全局 Job Object 注册表：按逻辑 `pgid`（即根子进程 PID）索引对应的 [`WindowsJobObject`]。
fn job_registry() -> &'static Mutex<HashMap<i32, Arc<WindowsJobObject>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<i32, Arc<WindowsJobObject>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_registry() -> std::sync::MutexGuard<'static, HashMap<i32, Arc<WindowsJobObject>>> {
    match job_registry().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

pub(crate) fn configure_isolated_group(cmd: &mut Command) {
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

/// 为新启动的子进程创建并绑定 [`WindowsJobObject`]，登记至全局表。
pub(crate) fn attach_child_to_new_job(
    child: &Child,
) -> Result<Option<Arc<WindowsJobObject>>, ProcError> {
    let pid = child.id();
    let job = WindowsJobObject::new_kill_on_close()?;
    if let Err(err) = job.assign_child(child) {
        // 子进程极速退出后 `AssignProcessToJobObject` 可能失败；若已不在运行则视作正常结束。
        if !process_alive(pid) {
            return Ok(None);
        }
        return Err(ProcError::Io(err));
    }

    let job = Arc::new(job);
    let pgid = pid as i32;
    let mut reg = lock_registry();
    if reg.len() >= 64 {
        reg.retain(|_, existing| {
            existing
                .process_ids()
                .map(|pids| pids.into_iter().any(process_alive))
                .unwrap_or(false)
        });
    }
    reg.insert(pgid, Arc::clone(&job));
    Ok(Some(job))
}

fn lookup_job(pgid: i32) -> Option<Arc<WindowsJobObject>> {
    lock_registry().get(&pgid).cloned()
}

fn remove_job(pgid: i32) -> Option<Arc<WindowsJobObject>> {
    lock_registry().remove(&pgid)
}

enum OpenQueryResult {
    Opened(OwnedHandle),
    AccessDenied,
    NotFound,
}

fn open_process_query(pid: u32) -> OpenQueryResult {
    if pid == 0 {
        return OpenQueryResult::NotFound;
    }
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
    if !raw.is_null() {
        return OpenQueryResult::Opened(OwnedHandle(raw));
    }
    if std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED) {
        OpenQueryResult::AccessDenied
    } else {
        OpenQueryResult::NotFound
    }
}

pub(crate) fn process_exists(pid: u32) -> bool {
    matches!(
        open_process_query(pid),
        OpenQueryResult::Opened(_) | OpenQueryResult::AccessDenied
    )
}

pub(crate) fn process_alive(pid: u32) -> bool {
    match open_process_query(pid) {
        OpenQueryResult::Opened(handle) => {
            let mut exit_code: Dword = 0;
            let ok = unsafe { GetExitCodeProcess(handle.0, &mut exit_code) };
            ok != 0 && exit_code == STILL_ACTIVE
        }
        OpenQueryResult::AccessDenied => true,
        OpenQueryResult::NotFound => false,
    }
}

pub(crate) fn read_start_ticks(pid: u32) -> Option<u64> {
    let OpenQueryResult::Opened(handle) = open_process_query(pid) else {
        return None;
    };
    let mut creation = FileTime::default();
    let mut exit = FileTime::default();
    let mut kernel = FileTime::default();
    let mut user = FileTime::default();
    let ok = unsafe {
        GetProcessTimes(
            handle.0,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return None;
    }
    Some(((creation.dw_high_date_time as u64) << 32) | (creation.dw_low_date_time as u64))
}

pub(crate) fn read_pgid(pid: u32) -> Option<i32> {
    let pid_i32 = i32::try_from(pid).ok()?;
    if pid_i32 <= 0 {
        return None;
    }
    if lookup_job(pid_i32).is_some() || process_alive(pid) {
        Some(pid_i32)
    } else {
        None
    }
}

pub(crate) fn read_boot_id() -> std::io::Result<String> {
    static BOOT_ID: OnceLock<String> = OnceLock::new();
    let id = BOOT_ID.get_or_init(|| {
        let mut now = FileTime::default();
        unsafe {
            GetSystemTimeAsFileTime(&mut now);
        }
        let now_100ns = ((now.dw_high_date_time as u64) << 32) | (now.dw_low_date_time as u64);
        let uptime_100ns = unsafe { GetTickCount64() }.saturating_mul(10_000);
        let boot_secs = now_100ns.saturating_sub(uptime_100ns) / 10_000_000;
        format!("win-boot-{boot_secs}")
    });
    Ok(id.clone())
}

pub(crate) fn process_group_pids(pgid: i32) -> Vec<u32> {
    if pgid <= 0 {
        return Vec::new();
    }
    let mut pids = if let Some(job) = lookup_job(pgid) {
        job.process_ids()
            .unwrap_or_default()
            .into_iter()
            .filter(|&pid| process_alive(pid))
            .collect::<Vec<_>>()
    } else if process_alive(pgid as u32) {
        vec![pgid as u32]
    } else {
        Vec::new()
    };
    pids.sort_unstable();
    pids.dedup();
    pids
}

pub(crate) fn is_same_process(identity: &ProcessIdentity) -> bool {
    if !process_alive(identity.pid) {
        return false;
    }
    match identity.start_ticks {
        Some(expected) => read_start_ticks(identity.pid) == Some(expected),
        None => true,
    }
}

fn terminate_single_process(pid: u32) -> Result<(), ProcError> {
    let raw = unsafe { OpenProcess(PROCESS_TERMINATE, FALSE, pid) };
    if raw.is_null() {
        if !process_alive(pid) {
            return Ok(());
        }
        return Err(ProcError::Io(std::io::Error::last_os_error()));
    }
    let handle = OwnedHandle(raw);
    let ok = unsafe { TerminateProcess(handle.0, 1) };
    if ok == 0 && process_alive(pid) {
        return Err(ProcError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn terminate_process_group(
    pgid: i32,
    grace_period: Duration,
) -> Result<TerminateOutcome, ProcError> {
    if pgid <= 0 {
        return Err(ProcError::InvalidProcessGroup(pgid));
    }

    if process_group_pids(pgid).is_empty() {
        let _ = remove_job(pgid);
        return Ok(TerminateOutcome::AlreadyExited);
    }

    // 第一阶段：向独立进程组发送 CTRL_BREAK_EVENT，并在宽限期内轮询成员退场。
    // 非控制台进程可能拒绝该事件，失败时继续等待宽限期并由第二阶段强杀兜底。
    unsafe {
        let _ = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pgid as Dword);
    }

    let deadline = Instant::now() + grace_period;
    loop {
        if process_group_pids(pgid).is_empty() {
            let _ = remove_job(pgid);
            return Ok(TerminateOutcome::Graceful);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(POLL_INTERVAL));
    }

    // 第二阶段：终止 Job Object 并关闭句柄，确保父进程及全部孙进程被内核回收。
    let tracked_job = remove_job(pgid);
    let mut tracked_pids = Vec::new();
    if let Some(job) = tracked_job {
        tracked_pids = job.process_ids().unwrap_or_default();
        if let Err(err) = job.terminate(1) {
            // 仅当仍有存活成员时才上报错误；若此刻已全部退场则视为成功。
            if tracked_pids.iter().copied().any(process_alive) || process_alive(pgid as u32) {
                return Err(ProcError::Io(err));
            }
        }
        // 显式释放本地 Arc，促使 Job Handle 在无外部持有者时立即关闭。
        drop(job);
    } else {
        terminate_single_process(pgid as u32)?;
    }

    let kill_deadline = Instant::now() + KILL_VERIFY_TIMEOUT;
    loop {
        let root_alive = process_alive(pgid as u32);
        let members_alive = tracked_pids.iter().copied().any(process_alive);
        if !root_alive && !members_alive {
            return Ok(TerminateOutcome::Killed);
        }
        if Instant::now() >= kill_deadline {
            return Err(ProcError::GroupStillAlive(pgid));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}
