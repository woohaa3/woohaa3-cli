//! Herdr 适配层。
//!
//! 根据对 `herdrdev/herdr-core` (Apache-2.0, Rust 2024) 的源码核验：
//! - `herdr-core` 本身已提供 `lib.rs` (pub mod runtime/server/holder/api/paths/client)，且不依赖 `herdr-app` UI；
//! - 但源码编译依赖 `ghostty-vt` (`vendor/ghostty` 子模块 + Zig 0.16)，且 `Core::start_holder` 会自拉起
//!   `<current_exe> hold --socket <path>` 进程；
//! - 本 crate 抽象 `HerdrBackend` 边界，同时支持：
//!   1. `EmbeddedLibrary`：静态链接 `herdr-core` crate，主程序转发隐藏子命令 `hold --socket` 至 `herdr_core::holder::run`；
//!   2. `PrivateSidecar`：零 Zig 编译依赖，托管私有 `herdr-core` 二进制（独立 `HC_SESSION` 与 socket）。

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HerdrBackendMode {
    EmbeddedLibrary,
    PrivateSidecar { binary_path: PathBuf },
}

#[derive(Debug, Clone)]
pub struct SessionSpawnSpec {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub session_name: String,
}

pub trait AgentSessionDriver {
    fn backend_mode(&self) -> &HerdrBackendMode;
    fn describe(&self) -> String;
}
