//! macOS 进程治理实现：基于 `libproc`（`proc_listpgrppids` / `proc_listallpids` /
//! `proc_pidinfo(PROC_PIDTBSDINFO)`）与 `sysctl(CTL_KERN, KERN_BOOTTIME)`。

use std::mem::{MaybeUninit, size_of};
use std::ptr;

use crate::ProcessIdentity;

/// `proc_pidinfo(PROC_PIDTBSDINFO)` 查询结果。
enum BsdInfoLookup {
    Found(libc::proc_bsdinfo),
    PermissionDenied,
    NotFound,
}

fn lookup_bsdinfo(pid: u32) -> BsdInfoLookup {
    let Ok(pid_i32) = libc::c_int::try_from(pid) else {
        return BsdInfoLookup::NotFound;
    };
    if pid_i32 <= 0 {
        return BsdInfoLookup::NotFound;
    }

    let mut info = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let expected_size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid_i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast::<libc::c_void>(),
            expected_size,
        )
    };
    if ret == expected_size {
        // SAFETY: `proc_pidinfo` 已完整写入 `expected_size` 字节的 `proc_bsdinfo`。
        BsdInfoLookup::Found(unsafe { info.assume_init() })
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        BsdInfoLookup::PermissionDenied
    } else {
        BsdInfoLookup::NotFound
    }
}

fn read_bsdinfo(pid: u32) -> Option<libc::proc_bsdinfo> {
    match lookup_bsdinfo(pid) {
        BsdInfoLookup::Found(info) => Some(info),
        BsdInfoLookup::PermissionDenied | BsdInfoLookup::NotFound => None,
    }
}

/// 将 `proc_bsdinfo` 中的进程启动时间转为微秒级 `u64` 指纹。
fn bsdinfo_start_micros(info: &libc::proc_bsdinfo) -> u64 {
    info.pbi_start_tvsec
        .saturating_mul(1_000_000)
        .saturating_add(info.pbi_start_tvusec)
}

pub(crate) fn read_start_ticks(pid: u32) -> Option<u64> {
    read_bsdinfo(pid).map(|info| bsdinfo_start_micros(&info))
}

pub(crate) fn read_pgid(pid: u32) -> Option<i32> {
    if let Some(info) = read_bsdinfo(pid) {
        return Some(info.pbi_pgid as i32);
    }
    let pid_t = libc::pid_t::try_from(pid).ok()?;
    if pid_t <= 0 {
        return None;
    }
    let pgid = unsafe { libc::getpgid(pid_t) };
    (pgid > 0).then_some(pgid)
}

/// 读取 `kern.boottime`（`CTL_KERN`, `KERN_BOOTTIME`）作为 macOS 跨重启 boot ID。
pub(crate) fn read_boot_id() -> std::io::Result<String> {
    let mut mib: [libc::c_int; 2] = [libc::CTL_KERN, libc::KERN_BOOTTIME];
    let mut boottime = MaybeUninit::<libc::timeval>::zeroed();
    let mut size: libc::size_t = size_of::<libc::timeval>();
    let ret = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            boottime.as_mut_ptr().cast::<libc::c_void>(),
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if size < size_of::<libc::timeval>() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "sysctl kern.boottime returned truncated timeval",
        ));
    }
    // SAFETY: `sysctl` 返回 0 且已写入完整的 `libc::timeval`。
    let tv = unsafe { boottime.assume_init() };
    Ok(format!("{}.{:06}", tv.tv_sec, tv.tv_usec))
}

pub(crate) fn process_exists(pid: u32) -> bool {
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
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

pub(crate) fn process_alive(pid: u32) -> bool {
    match lookup_bsdinfo(pid) {
        BsdInfoLookup::Found(info) => info.pbi_status != libc::SZOMB,
        BsdInfoLookup::PermissionDenied => true,
        BsdInfoLookup::NotFound => false,
    }
}

/// 优先经 `proc_listpgrppids` 按进程组枚举候选 PID；返回值是 PID 数量（非字节数）。
fn list_pids_via_pgrp(pgid: libc::pid_t) -> Option<Vec<libc::pid_t>> {
    let estimated = unsafe { libc::proc_listpgrppids(pgid, ptr::null_mut(), 0) };
    if estimated < 0 {
        return None;
    }
    if estimated == 0 {
        return Some(Vec::new());
    }

    let mut cap = (estimated as usize).saturating_add(32).max(32);
    for _ in 0..4 {
        let mut buf = vec![0 as libc::pid_t; cap];
        let byte_len =
            libc::c_int::try_from(cap.saturating_mul(size_of::<libc::pid_t>())).ok()?;
        let count = unsafe {
            libc::proc_listpgrppids(pgid, buf.as_mut_ptr().cast::<libc::c_void>(), byte_len)
        };
        if count < 0 {
            return None;
        }
        let count_usize = count as usize;
        if count_usize < cap {
            buf.truncate(count_usize.min(buf.len()));
            return Some(buf);
        }
        cap = cap.saturating_mul(2);
    }
    None
}

/// 兜底经 `proc_listallpids` 枚举系统全部 PID；返回值是 PID 数量（非字节数）。
fn list_all_pids() -> Vec<libc::pid_t> {
    let estimated = unsafe { libc::proc_listallpids(ptr::null_mut(), 0) };
    if estimated <= 0 {
        return Vec::new();
    }

    let mut cap = (estimated as usize).saturating_add(64).max(64);
    for _ in 0..4 {
        let mut buf = vec![0 as libc::pid_t; cap];
        let Ok(byte_len) =
            libc::c_int::try_from(cap.saturating_mul(size_of::<libc::pid_t>()))
        else {
            break;
        };
        let count =
            unsafe { libc::proc_listallpids(buf.as_mut_ptr().cast::<libc::c_void>(), byte_len) };
        if count <= 0 {
            return Vec::new();
        }
        let count_usize = count as usize;
        if count_usize < cap {
            buf.truncate(count_usize.min(buf.len()));
            return buf;
        }
        cap = cap.saturating_mul(2);
    }
    Vec::new()
}

pub(crate) fn process_group_pids(pgid: i32) -> Vec<u32> {
    if pgid <= 0 {
        return Vec::new();
    }
    let candidates = list_pids_via_pgrp(pgid as libc::pid_t).unwrap_or_else(list_all_pids);
    let mut pids = Vec::new();
    for raw_pid in candidates {
        if raw_pid <= 0 {
            continue;
        }
        let pid = raw_pid as u32;
        if let Some(info) = read_bsdinfo(pid)
            && info.pbi_pgid as i32 == pgid
            && info.pbi_status != libc::SZOMB
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

pub(crate) fn is_same_process(identity: &ProcessIdentity) -> bool {
    match lookup_bsdinfo(identity.pid) {
        BsdInfoLookup::Found(info) => {
            if info.pbi_status == libc::SZOMB {
                return false;
            }
            match identity.start_ticks {
                Some(expected) => bsdinfo_start_micros(&info) == expected,
                None => true,
            }
        }
        BsdInfoLookup::PermissionDenied => identity.start_ticks.is_none(),
        BsdInfoLookup::NotFound => false,
    }
}
