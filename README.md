# woohaa3-cli

`woohaa3` 的独立原生本机执行底座（Rust Workspace，首期聚焦 Linux x64）。

## 目录结构

- `crates/woohaa-cli`：主二进制入口（`serve --stdio`、`daemon`、`agent`、`pkg`、`provider`、`canvas` 及预留的 `hold` 内部子命令）。
- `crates/woohaa-protocol`：主仓 ⇄ CLI 线协议、事件帧与错误码定义。
- `crates/woohaa-kernel`：单 writer 运行时内核（Rollout JSONL、SQLite 索引、`writer.lock`、`bootId` fencing、`cursor` 接管）。
- `crates/woohaa-herdr`：`herdr-core` 无头适配层（支持 `embedded-herdr` 库嵌入与私有 `herdr-core` 实例两种后端）。
- `crates/woohaa-pkg`：锁定式 npm 运行时包管理器（兼容 `runtime-npm-lock.json` 与 `.leases` 租约）。
- `crates/woohaa-workspace`：统一 Workspace 租约、`AGENTS.md` / `.woohaa/` 生成与 `woohaa-canvas` 转发桥。
- `crates/woohaa-provider-host`：进程外标准协议 Provider 插件宿主（`woohaa-provider-v1` over stdio JSON-RPC）。
- `crates/woohaa-proc`：跨平台进程树清理（首期 Linux Process Group，后续扩展 Windows Job Object）。

## 构建与验证

```bash
cargo test
cargo run -p woohaa-cli -- --help
```
