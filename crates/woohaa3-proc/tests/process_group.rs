//! Linux 进程树治理的真实集成测试。
//!
//! 这些测试会真正 `fork`/`exec` 出一棵进程树（父进程 + 两个后台孙进程），再用
//! `kill(-pgid, …)` 做整组清理，并逐一断言父进程与所有孙进程均已死亡、进程组零残留。
#![cfg(target_os = "linux")]

use std::process::Command;
use std::time::{Duration, Instant};

use woohaa3_proc::{
    TerminateOutcome, is_same_process, process_alive, process_exists, process_group_pids,
    read_boot_id, read_linux_start_ticks, spawn_isolated, terminate_process_group,
};

/// 轮询等待谓词成立；超过 `timeout` 仍未成立则返回 `false`。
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

/// 场景：`sh -c 'sleep 30 & sleep 30 & wait'` 形成父进程 + 两个孙进程的进程树。
/// 断言 `terminate_process_group` 后父进程与全部孙进程死亡，且组内零残留。
#[test]
fn terminate_process_group_kills_parent_and_grandchildren() {
    let boot_id = read_boot_id().expect("读取 boot_id");
    assert!(!boot_id.is_empty(), "boot_id 不应为空");

    let mut cmd = Command::new("sh");
    cmd.arg("-c").arg("sleep 30 & sleep 30 & wait");

    let (mut child, identity) = spawn_isolated(&mut cmd, &boot_id).expect("隔离启动进程树");
    let parent_pid = identity.pid;

    assert_eq!(
        identity.pgid, parent_pid as i32,
        "隔离启动的进程应自建进程组（PGID == PID）"
    );
    assert!(identity.start_ticks.is_some(), "应读到 /proc/<pid>/stat 的 starttime");
    assert_eq!(identity.boot_id, boot_id);

    // 等待 sh 与两个后台 sleep 全部进入同一进程组。
    let ready = wait_until(Duration::from_secs(10), || {
        process_group_pids(identity.pgid).len() >= 3
    });
    let members = process_group_pids(identity.pgid);
    assert!(ready, "进程树未在预期时间内成形，当前成员: {members:?}");
    assert!(members.contains(&parent_pid), "父进程应在组内: {members:?}");
    assert_eq!(
        members.len(),
        3,
        "应恰好包含 sh + 2 个 sleep，实际: {members:?}"
    );

    let outcome =
        terminate_process_group(identity.pgid, Duration::from_millis(300)).expect("终止进程组");
    assert!(
        matches!(
            outcome,
            TerminateOutcome::Graceful | TerminateOutcome::Killed
        ),
        "意外的终止结果: {outcome:?}"
    );

    // 直接子进程由本测试负责回收（僵尸态在回收前仍隶属于原进程组）。
    let reaped = wait_until(Duration::from_secs(5), || {
        matches!(child.try_wait(), Ok(Some(_)))
    });
    assert!(reaped, "父进程未被回收");

    // 父进程与全部孙进程都不再存活。
    for pid in &members {
        assert!(
            wait_until(Duration::from_secs(5), || !process_alive(*pid)),
            "pid {pid} 在终止后仍存活"
        );
    }
    assert!(
        !process_exists(parent_pid),
        "父进程 pid {parent_pid} 仍存在于 /proc"
    );

    // 进程组零残留（僵尸不计入存活成员）。
    assert!(
        wait_until(Duration::from_secs(5), || process_group_pids(identity.pgid)
            .is_empty()),
        "进程组 {} 仍有残留成员: {:?}",
        identity.pgid,
        process_group_pids(identity.pgid)
    );
}

/// 场景：`is_same_process` 对存活子进程为真，对 `start_ticks` 不匹配或已退出的进程为假。
#[test]
fn is_same_process_guards_against_pid_reuse() {
    let boot_id = read_boot_id().expect("读取 boot_id");

    let mut cmd = Command::new("sleep");
    cmd.arg("30");
    let (mut child, identity) = spawn_isolated(&mut cmd, &boot_id).expect("隔离启动 sleep");

    assert!(identity.start_ticks.is_some(), "应读到 starttime");
    assert!(
        wait_until(Duration::from_secs(5), || is_same_process(&identity)),
        "存活子进程应与其身份指纹匹配"
    );

    // 模拟 PID 复用 / 身份漂移：start_ticks 不匹配 → false。
    let mut tampered = identity.clone();
    tampered.start_ticks = identity.start_ticks.map(|ticks| ticks.wrapping_add(1));
    assert!(
        !is_same_process(&tampered),
        "start_ticks 不匹配时必须判定为不同进程"
    );

    // 终止并回收后 → false。
    let outcome = terminate_process_group(identity.pgid, Duration::from_millis(300))
        .expect("终止 sleep 进程组");
    assert!(
        matches!(
            outcome,
            TerminateOutcome::Graceful | TerminateOutcome::Killed
        ),
        "意外的终止结果: {outcome:?}"
    );
    child.wait().expect("回收子进程");

    assert!(!is_same_process(&identity), "已退出进程不应再匹配");
    assert!(!process_alive(identity.pid), "已退出进程不应存活");
}

/// 场景：对不存在的进程组终止是幂等的；非法 pgid 被拒绝；缺失 pid 无指纹。
#[test]
fn termination_is_idempotent_for_absent_groups() {
    let absent_pgid = i32::MAX - 1;
    assert!(
        process_group_pids(absent_pgid).is_empty(),
        "远端 pgid 不应有成员"
    );
    assert_eq!(
        terminate_process_group(absent_pgid, Duration::from_millis(50)).expect("终止不存在的组"),
        TerminateOutcome::AlreadyExited
    );
    assert!(terminate_process_group(0, Duration::from_millis(1)).is_err());
    assert!(terminate_process_group(-7, Duration::from_millis(1)).is_err());

    assert_eq!(read_linux_start_ticks(999_999_999), None);
    assert_eq!(woohaa3_proc::read_linux_pgid(999_999_999), None);
}
