//! 进程外标准协议 Provider 插件宿主（`woohaa-provider-v1` over stdio JSON-RPC）。
//!
//! 密钥仅通过 stdin 传入；大体积媒体只传本地路径与 checksum。

use std::path::PathBuf;

pub const PROVIDER_PROTOCOL_V1: &str = "woohaa-provider-v1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginRuntime {
    Node,
    Native,
    Python,
}

#[derive(Debug, Clone)]
pub struct ProviderPluginDescriptor {
    pub extension_id: String,
    pub version: String,
    pub runtime: PluginRuntime,
    pub entry: PathBuf,
    pub config_prefix: String,
}
