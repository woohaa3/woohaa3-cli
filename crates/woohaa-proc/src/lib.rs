//! 跨平台进程树治理（首期 Linux Process Group，后续扩展 Windows Job Object）。

use std::process::Command;

/// 为子进程配置独立进程组（Linux/Unix 下避免信号波及主进程并支持整组清理）。
pub fn configure_isolated_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // 后续在 M1 引入 libc / nix 调用 setsid 或 setpgid(0, 0)
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configures_command_without_panic() {
        let mut cmd = Command::new("true");
        configure_isolated_group(&mut cmd);
    }
}
