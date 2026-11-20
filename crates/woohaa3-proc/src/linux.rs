//! Linux 进程治理实现：基于 `/proc/<pid>/stat` 与 `/proc/sys/kernel/random/boot_id`。

use std::fs;
use std::path::Path;

use crate::ProcessIdentity;

/// `/proc/<pid>/stat` 中我们关心的字段。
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
fn read_stat(pid: u32) -> Option<LinuxStat> {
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

pub(crate) fn read_start_ticks(pid: u32) -> Option<u64> {
    read_stat(pid).map(|stat| stat.start_ticks)
}

pub(crate) fn read_pgid(pid: u32) -> Option<i32> {
    read_stat(pid).map(|stat| stat.pgid)
}

pub(crate) fn read_boot_id() -> std::io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_string())
}

pub(crate) fn process_exists(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new(&format!("/proc/{pid}")).exists()
}

pub(crate) fn process_alive(pid: u32) -> bool {
    matches!(read_stat(pid), Some(stat) if stat.state != 'Z')
}

pub(crate) fn process_group_pids(pgid: i32) -> Vec<u32> {
    if pgid <= 0 {
        return Vec::new();
    }
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some(stat) = read_stat(pid)
            && stat.pgid == pgid
            && stat.state != 'Z'
        {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids
}

pub(crate) fn is_same_process(identity: &ProcessIdentity) -> bool {
    match read_stat(identity.pid) {
        // 僵尸身份已不具“存活进程”语义。
        None | Some(LinuxStat { state: 'Z', .. }) => false,
        Some(stat) => match identity.start_ticks {
            Some(expected) => stat.start_ticks == expected,
            None => true,
        },
    }
}
