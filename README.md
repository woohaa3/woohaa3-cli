# woohaa3-cli

`woohaa3` 的独立原生本机执行底座（Rust Workspace，首期聚焦 Linux x64）。

## 目录结构

- `crates/woohaa3-cli`：主二进制入口（`serve --stdio`、`daemon`、`agent`、`pkg`、`provider`、`canvas` 及预留的 `hold` 内部子命令）。
- `crates/woohaa3-protocol`：主仓 ⇄ CLI 线协议、事件帧与错误码定义。
- `crates/woohaa3-kernel`：单 writer 运行时内核（Rollout JSONL、SQLite 索引、`writer.lock`、`bootId` fencing、`cursor` 接管）。
- `crates/woohaa3-engines`：外部 CLI 引擎适配层（Codex / Claude / `dsh` / OpenCode），统一请求、取消信号、脱敏与隔离 home 契约。
- `crates/woohaa3-herdr`：`herdr-core` 无头适配层（支持 `embedded-herdr` 库嵌入与私有 `herdr-core` 实例两种后端）。
- `crates/woohaa3-pkg`：锁定式 npm 运行时包管理器（兼容 `runtime-npm-lock.json` 与 `.leases` 租约）。
- `crates/woohaa3-workspace`：统一 Workspace 租约、`AGENTS.md` / `.woohaa3/` 生成与 `woohaa3-canvas` 转发桥。
- `crates/woohaa3-provider-host`：进程外标准协议 Provider 插件宿主（`woohaa3-provider-v1` over stdio JSON-RPC）。
- `crates/woohaa3-proc`：跨平台进程树清理（首期 Linux Process Group，后续扩展 Windows Job Object）。

## SDK 引擎（woohaa3-engines）

`woohaa3-engines` 冻结四路外部 CLI 引擎共用的执行契约，`agent run --engine` 与 `turn.run` 的 `engine` 字段都走这条路径：

| 引擎 | 凭据注入方式 | 说明 |
| --- | --- | --- |
| `codex` | 环境变量 `OPENAI_API_KEY` | 独立 `CODEX_HOME` |
| `claude` | 环境变量 `ANTHROPIC_API_KEY` + `ANTHROPIC_BASE_URL` | 独立配置目录 |
| `dsh` | 环境变量 `WOOHAA3_SDK_API_KEY` | 经 `--engine-bin` / `woohaa3-pkg` 解析 Node 入口 |
| `opencode` | 环境变量 `WOOHAA3_SDK_API_KEY` | 经 `--engine-bin` / `PATH` 解析 |

- **隔离 home 零落盘**：每次 turn 在 `<state>/engine-homes/<turn_id>/` 创建私有目录（Unix `0700`，内部文件 `0600`），只写 `base_url` / `model` / `env_key` 等非敏感配置；回合结束或取消时通过 RAII 删除整个目录。
- **凭据仅进子进程 env**：真实 `api_key` / MCP bearer 以 `SecretString` 保存于内存，经 `env_clear()` 后的子进程环境变量注入，绝不写入配置文件、SQLite、Rollout JSONL、manifest 或诊断日志；所有输出事件先经 `Redactor` 脱敏。
- **上游校验**：`base_url` 仅允许 `https://`，或 host 为 loopback 的 `http://`（`127.0.0.1` / `localhost` / `::1`）；禁止内嵌用户名密码。
- **真取消**：子进程经 `woohaa3-proc` 启动后上报 `ProcessIdentity`，`turn.cancel` 据此强杀整个进程组。

## 引擎安装与目录布局（woohaa3-pkg）

`agent run --engine` 默认按 `<state>/runtime-npm-lock.json`（可用 `--lock` 或 `WOOHAA3_RUNTIME_NPM_LOCK_FILE` 覆盖）自动安装缺失引擎，可用 `--no-auto-install` 关闭。

包管理器使用**独立版本化目录**，不与主仓 `client/web/runtime-components` 共享缓存：

```
<pkg_dir>/engines/<id>/<version>/<platform>/   # 安装落盘，含 ready.json
<pkg_dir>/cache/npm/                           # npm tarball 缓存
<pkg_dir>/engines/.leases/                     # 运行租约，避免安装目录被并发清理
```

- `<pkg_dir>` 默认 `<state>/packages`，可用 `--pkg-dir` 覆盖。
- `<platform>` 为 npm 平台键（如 `linux-x64`、`darwin-arm64`、`win32-x64`）。
- 安装先解压到 `.staging-*` 校验后再原子替换目标目录，生命周期脚本按白名单执行。
- `agent run` / `turn.run` 还可用 `--engine-bin` 直接指定已有二进制，跳过下载。

## `agent run`（外部网关）

未显式提供 `--engine` 时沿用 `--executor`（`echo` / `process` / `herdr`）演示路径；提供后会忽略 `--executor`，并强制要求 `--prompt`、`--base-url`、`--model` 以及一种凭据来源。

```bash
woohaa3-cli agent run \
  --engine codex \
  --base-url https://api.example.com/v1 \
  --api-key-env MY_GATEWAY_KEY \
  --model gpt-5-codex \
  --wire-api responses \
  --reasoning-effort high \
  --prompt "修复登录页样式" \
  --lock ./runtime-npm-lock.json \
  --pkg-dir ./.woohaa3-state/packages \
  --workspace-root ./.woohaa3-state/workspace \
  --owner acme --canvas-id terrain --role worker \
  --wait
```

| 参数 | 作用 |
| --- | --- |
| `--engine codex\|claude\|dsh\|opencode` | 选择 SDK 引擎；未提供时走 `--executor`。 |
| `--base-url` | 上游网关地址（必填，`https` 或 loopback `http`）。 |
| `--api-key-env` / `--api-key-stdin` / `--api-key` | 三种凭据来源（三选一，必填）：读环境变量、从 stdin 读一行、或直接传值。 |
| `--model` | 模型名（必填）。 |
| `--wire-api responses\|chat` | 上游 wire API，默认 `responses`。 |
| `--reasoning-effort` | 可选推理强度。 |
| `--lock` / `--pkg-dir` | 覆盖 lockfile 与独立包目录。 |
| `--auto-install` / `--no-auto-install` | 未安装时是否自动安装，默认开启。 |
| `--engine-bin` / `--node-bin` | 直接指定已有二进制 / Node，跳过托管安装。 |
| `--workspace-root` / `--owner` / `--canvas-id` / `--role` | 统一 Workspace 身份（默认 `<state>/workspace` 与 `default` / `default` / `worker`）。 |
| `--wait` / `--no-wait` | 等待终态；指定 `--engine` 时默认等待，`--no-wait` 关闭。 |

- **存活 daemon 自动转发**：若 `<state>/runtime/daemon.sock` 上存在可 ping 通的 daemon，`agent run` 会自动把同一份参数转成 `turn.run` 交给 daemon 执行；否则在本地进程内直接执行。`--wait` 时两种路径都会轮询 `turn.query` 直到终态，并通过 `turn.events` 回放事件。
- stdout 始终输出单行 JSON（非等待模式返回 `{turn_id,session_id,status}`，等待模式附带 `turn` 与 `events`）。

## JSON-RPC 方法

`serve --stdio` 与 `daemon.sock` 共用同一套路由，以下为引擎供给相关方法。请求/响应均为单行 JSON。

### `turn.run`

启动一次回合；提供 `engine` 时走 SDK 引擎路径，否则按 `executor` 执行。回合异步推进，立即返回 `queued`；同一 `turn_id` 在途或已进入终态时返回 `idempotent: true`。

```json
{
  "session_id": "sess-1",
  "turn_id": "turn-1",
  "engine": "codex",
  "prompt": "修复登录页样式",
  "endpoint": {
    "base_url": "https://api.example.com/v1",
    "api_key": "sk-...",
    "model": "gpt-5-codex",
    "wire_api": "responses",
    "reasoning_effort": "high"
  },
  "install": {
    "auto_install": true,
    "lock_path": "./runtime-npm-lock.json",
    "pkg_dir": "./.woohaa3-state/packages"
  },
  "workspace": {
    "root": "./.woohaa3-state/workspace",
    "owner": "acme",
    "canvas_id": "terrain",
    "run_key": "default",
    "role": "worker"
  }
}
```

- `engine`：`codex` / `claude` / `dsh` / `opencode`；非空时 `prompt`、`endpoint.base_url`、`endpoint.model`、`endpoint.api_key` 必填。
- `endpoint`：上游网关与凭据；`api_key` 允许从请求反序列化，但永不回写序列化。
- `install`：`auto_install`（默认 `true`）、`lock_path`、`pkg_dir`、`engine_bin`、`node_bin`。
- `workspace`：`root`、`owner`、`canvas_id`、`request_id`、`run_key`、`role`、`tool_scope` 等；缺省时自动对齐已有 manifest。
- 成功返回：`{"turn_id":"...","session_id":"...","status":"queued"}`。

### `turn.query`

查询回合状态机（`Queued` / `Running` / `Succeeded` / `Failed` / `Cancelled`）：

```json
{"turn_id": "turn-1"}
```

返回 `turn_id` / `session_id` / `kind` / `status` / `boot_id` / `last_cursor` / `prepared_hash` / `updated_at`；未知 `turn_id` 返回 `null`。

### `pkg.ensure`

确保目标引擎已安装（必要时自动安装）并返回入口信息：

```json
{"id": "codex", "auto_install": true, "lock_path": "./runtime-npm-lock.json", "pkg_dir": "./.woohaa3-state/packages"}
```

- `id` 必填，取值同 `--engine`。
- `auto_install` 默认 `true`；`lock_path` / `pkg_dir` 覆盖默认解析。
- 返回 `{"id","version","kind","entry","native_node_path"}`。

## 构建与验证

```bash
cargo test
cargo run -p woohaa3-cli -- --help
```
