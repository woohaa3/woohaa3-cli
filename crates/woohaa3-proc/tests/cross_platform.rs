//! 跨平台进程树治理契约集成测试（Linux / macOS / Windows）。

use std::process::Command;
use std::time::{Duration, Instant};

use woohaa3_proc::{
    ManagedProcess, ProcError, TerminateOutcome, is_same_process, process_alive,
    process_group_has_live_members, process_group_pids, read_boot_id, read_process_pgid,
    read_process_start_ticks, terminate_process_group,
};

fn wait_until<F>(timeout: Duration, mut predicate: F) -> bool
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + timeout;
    loop {
        if predicate() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn invalid_and_absent_groups_contract() {
    assert!(matches!(
        terminate_process_group(0, Duration::from_millis(5)),
        Err(ProcError::InvalidProcessGroup(0))
    ));
    assert!(matches!(
        terminate_process_group(-123, Duration::from_millis(5)),
        Err(ProcError::InvalidProcessGroup(-123))
    ));

    let absent_pgid = i32::MAX - 1;
    assert!(process_group_pids(absent_pgid).is_empty());
    assert!(!process_group_has_live_members(absent_pgid));
    assert_eq!(
        terminate_process_group(absent_pgid, Duration::from_millis(20))
            .expect("终止不存在的进程组应幂等成功"),
        TerminateOutcome::AlreadyExited
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn managed_process_terminates_unix_tree_and_prevents_pid_reuse() {
    let boot_id = read_boot_id().expect("读取 boot_id");
    assert!(!boot_id.is_empty());

    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg("sleep 30 & sleep 30 & wait");

    let mut managed = ManagedProcess::spawn(&mut cmd, &boot_id).expect("受管启动进程树");
    let identity = managed.identity().clone();

    assert_eq!(identity.pgid, identity.pid as i32);
    assert!(identity.start_ticks.is_some());
    assert_eq!(
        read_process_start_ticks(identity.pid),
        identity.start_ticks
    );
    assert_eq!(read_process_pgid(identity.pid), Some(identity.pgid));
    assert!(is_same_process(&identity));

    let ready = wait_until(Duration::from_secs(10), || {
        process_group_pids(identity.pgid).len() >= 3
    });
    let members = process_group_pids(identity.pgid);
    assert!(ready, "进程树未成形，当前成员: {members:?}");

    let outcome = managed
        .terminate(Duration::from_millis(300))
        .expect("终止受管进程树");
    assert!(matches!(
        outcome,
        TerminateOutcome::Graceful | TerminateOutcome::Killed
    ));

    managed.child_mut().wait().expect("回收直接子进程");

    for pid in members {
        assert!(
            wait_until(Duration::from_secs(5), || !process_alive(pid)),
            "pid {pid} 终止后仍存活"
        );
    }
    assert!(!is_same_process(&identity));
    assert!(!process_group_has_live_members(identity.pgid));
}

#[test]
#[cfg(windows)]
fn managed_process_terminates_windows_job_tree_and_prevents_pid_reuse() {
    let boot_id = read_boot_id().expect("读取 boot_id");
    assert!(!boot_id.is_empty());

    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "ping -n 30 127.0.0.1 >NUL"]);

    let mut managed = ManagedProcess::spawn(&mut cmd, &boot_id).expect("受管启动 Windows 进程树");
    let identity = managed.identity().clone();

    assert!(managed.job().is_some(), "应成功绑定 WindowsJobObject");
    assert!(identity.start_ticks.is_some());
    assert_eq!(
        read_process_start_ticks(identity.pid),
        identity.start_ticks
    );
    assert_eq!(read_process_pgid(identity.pid), Some(identity.pgid));
    assert!(is_same_process(&identity));

    let ready = wait_until(Duration::from_secs(10), || {
        !process_group_pids(identity.pgid).is_empty()
    });
    assert!(ready, "Windows Job Object 成员列表不应为空");

    let outcome = managed
        .terminate(Duration::from_millis(200))
        .expect("终止 Windows 进程树");
    assert!(matches!(
        outcome,
        TerminateOutcome::Graceful | TerminateOutcome::Killed
    ));

    let _ = managed.child_mut().wait();
    assert!(
        wait_until(Duration::from_secs(5), || !process_alive(identity.pid)),
        "Windows 子进程终止后仍存活"
    );
    assert!(!is_same_process(&identity));
    assert!(!process_group_has_live_members(identity.pgid));
}
