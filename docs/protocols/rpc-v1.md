# `woohaa3-cli` 本机线协议 v1（RPC）

状态：**正式真源（normative）**。本文档是 `woohaa3-cli` daemon 与主仓宿主 / 扩展 / 测试替身之间
本机 RPC 的唯一权威描述。任何实现（Rust daemon、宿主 TypeScript 客户端、测试 harness）与本文件
冲突时，以本文件为准；修改协议必须先改本文件。

相关文档：

| 文档 | 内容 |
| --- | --- |
| [`workspace-v1.md`](./workspace-v1.md) | 19 个 `workspace.*` RPC 的完整契约 |
| [`host-bridge-v1.md`](./host-bridge-v1.md) | daemon → 宿主的反向回调协议 |
| [`provider-v1.md`](./provider-v1.md) | `woohaa3-provider-v1` 插件发现与 stdio 协议 |
| [`terminal-v1.md`](./terminal-v1.md) | `terminal.*` 嵌入式 Herdr 终端与 `pkg.catalogProbe` 协议 |
| [`credentials-v1.md`](./credentials-v1.md) | `credentials.*` 统一加密凭据与 Provider 配置协议 |

本文档描述的是 **v1**。破坏性变更必须提升 major（`rpc-v2.md`），新增方法 / 新增可选字段属于
向后兼容变更，可直接在 v1 内演进；实现必须对未知字段宽容（不使用 `deny_unknown_fields`）。

---

## 1. 传输层

### 1.1 JSONL 帧格式

所有消息都是 **单行 JSON**（newline-delimited JSON，JSONL）：

- 一帧 = 一个 JSON 对象 + 一个 `\n`（`0x0A`）。接收方必须容忍 `\r\n`（读入后 `trim_end_matches(['\n','\r'])`）。
- 帧内不得出现裸换行；`serde_json` / `JSON.stringify` 默认转义字符串中的换行，因此天然满足。
- 空行必须被忽略，不得当作错误帧。
- 单帧上限 **8 MiB**；超过时接收方以 `-32600` 关闭该连接。二进制内容一律走 base64 字段
  （`workspace.assetBytes`、`media.read`、`proc.events` 的 `data`），不得直接把二进制写进流。
- 一帧只承载一条消息。**不支持** JSON-RPC batch 数组；收到数组必须以 `-32600` 拒绝。

> 端点命名与实现在 `woohaa3-cli` 的 IPC 抽象层，协议层只承诺"单行 JSON + `\n`"这一件事。
> `serve --stdio`、daemon socket、host bridge 三处共用同一套编解码（`woohaa3-protocol::jsonrpc`）。

### 1.2 端点选择

| 平台 | 端点 | 说明 |
| --- | --- | --- |
| Linux / macOS | Unix Domain Socket（UDS） | 默认 `<state>/runtime/daemon.sock`，权限 `0600` |
| Windows | Named Pipe `\\.\pipe\woohaa3-cli-<workspaceKey>` | `workspaceKey` 必须已做文件名安全化 |
| 任意平台（嵌入 / 调试） | `stdio` | `woohaa3-cli serve --stdio`，stdin/stdout 各一条 JSONL 流 |

**`workspaceKey` 的安全化规则**：`workspaceKey` 由宿主用 checkout / 安装目录摘要派生（40 位小写
hex 或等价短标识）。写入管道名之前必须只保留 `[A-Za-z0-9._-]`，其余字符替换为 `_`，并把结果截断到
64 字节；截断后再附加 `-<sha256(原值)前8位>` 保证不同 workspace 不会撞名。宿主与 daemon 必须使用
同一套规则，否则会连到不同的管道。

```text
Unix:    <state>/runtime/daemon.sock
Windows: \\.\pipe\woohaa3-cli-<safeWorkspaceKey>
```

### 1.3 macOS 104 字节 `SUN_LEN` 短路径兜底

`sockaddr_un.sun_path` 的长度上限是 **104 字节（含结尾 NUL）**：macOS 上 `sun_len` 为
`u8`，超出后 `bind`/`connect` 会直接失败（Linux 为 108 字节，同样需要兜底）。因此：

1. 计算默认路径 `<state>/runtime/daemon.sock` 的 **UTF-8 字节长度**。
2. 若 `bytes + 1 <= 104`，直接使用该路径。
3. 否则折叠为短路径：

```text
<short_root>/woohaa3/<hash>.sock
hash = sha256(默认路径的规范化绝对路径) 的前 24 位小写 hex
short_root = $TMPDIR（macOS）或 /tmp（Linux），必须是真实目录、非符号链接
```

产物形如 `/var/folders/xx/…/T/woohaa3/9f2c1a…（24 位）.sock`，整体远低于 104 字节。

**关键约束**：

- 折叠结果只是**端点位置**，不改变身份。`identity.json.socketPath` 记录的永远是**实际绑定的**路径。
- 客户端**必须**从 `identity.json` 读取 `socketPath` 并原样连接；**禁止**自行按规则重算短路径
  （重算会在 TMPDIR 变化、沙箱容器迁移、路径规范化差异时连错端点）。
- 短路径 socket 所在目录权限必须为 `0700`，socket 文件 `0600`，与默认路径一致。
- 折叠发生与否对协议语义零影响；同一 workspace 同时只允许一个绑定。

### 1.4 `stdio` 模式

`woohaa3-cli serve --stdio [--state <dir>] [--workspace-key <key>]`：

- 与 daemon **共用同一套 `route()`**，方法集合完全一致（`daemon.stop` 在 stdio 下等价于"结束进程"）。
- 进程生命周期 = 流生命周期；stdin 关闭即视为 `daemon.stop`。
- 鉴权规则与 socket 模式**相同**（见 §3），唯一区别是宿主可通过环境变量注入期望的
  `token` / `workspaceKey`，缺省时以启动参数为准。
- stdio 模式下 `identity.json` 仍然写出（供宿主定位 pid 与版本），但 `socketPath` 写空串 `""`，
  避免客户端误连一个不存在的文件。
- stdio 禁止用于生产长期运行（无接管能力），仅用于嵌入、CI 与测试替身。

---

## 2. 消息信封

### 2.1 请求

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "turn.query",
  "params": { "turn_id": "turn-1" },
  "token": "9f2c…（64 位 hex）",
  "workspaceKey": "a1b2c3…"
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `jsonrpc` | string | 是 | 恒为 `"2.0"`；其他值返回 `-32600` |
| `id` | number \| string | 是 | 关联 id；数字与字符串均可，响应原样回传 |
| `method` | string | 是 | 方法名，见 §5；空串或纯空白返回 `-32600` |
| `params` | object | 否 | 结构化参数，缺省视为 `{}` |
| `token` | string | 是 | 会话令牌，见 §3 |
| `workspaceKey` | string | 是 | workspace 身份，见 §3 |

> `token` 与 `workspaceKey` 是**本协议在 JSON-RPC 之上的扩展字段**，位于请求顶层而不是 `params`
> 内。原因是：它们属于传输层身份，任何方法（含未来的未知方法）都必须先校验，不能让方法实现
> 有机会"先看到参数再决定要不要鉴权"。

**不支持通知（notification）**：每帧请求必须带 `id`，服务端永远回一帧响应。无 `id` 的帧按
`-32600` 处理（而不是静默执行）。

### 2.2 成功响应

```json
{ "jsonrpc": "2.0", "id": 7, "result": { "turn_id": "turn-1", "status": "running", "cursor": 42 } }
```

### 2.3 失败响应

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "error": {
    "code": -32005,
    "message": "turn `turn-9` not found",
    "data": { "code": "turn-not-found", "turnId": "turn-9", "retryable": false }
  }
}
```

`result` 与 `error` **恰好存在一个**；两者同时出现或同时缺失都视为协议错误，调用方必须按
`-32603` 处理而不是猜测。

`error.data.code` 是稳定的机器可读字符串码（见 §6），`error.code` 只是它的粗分类。
UI 与宿主逻辑必须按 `data.code` 分支，**不得**解析 `message` 文本。

---

## 3. 身份快照与鉴权

### 3.1 `identity.json`（`schemaVersion: 2`）

路径：`<state>/runtime/identity.json`。目录 `<state>/runtime/` 权限 **`0700`**，文件 **`0600`**，
两者都必须非符号链接且属主为当前用户；不满足时拒绝复用该端点（按"身份不匹配"处理）。

```json
{
  "schemaVersion": 2,
  "workspaceKey": "a1b2c3d4e5f6…",
  "pid": 48121,
  "socketPath": "/Users/me/Library/Application Support/woohaa3/runtime/daemon.sock",
  "token": "9f2c1a…（32 字节随机数的 64 位小写 hex）",
  "startedAt": 1763684731000,
  "runtimeVersion": "0.3.0",
  "runtimeBuild": "sha256:6b1f…"
}
```

| 字段 | 类型 | 必填 | 语义 |
| --- | --- | --- | --- |
| `schemaVersion` | integer | 是 | 固定 `2`。缺失即视为 legacy 快照，**不兼容、不接管** |
| `workspaceKey` | string | 是 | 非空；与 daemon 启动参数一致 |
| `pid` | integer | 是 | `> 0`，daemon 进程号 |
| `socketPath` | string | 是 | 实际绑定的端点（UDS 绝对路径，或 `\\.\pipe\…` 管道名；stdio 模式为 `""`） |
| `token` | string | 是 | 32 字节 CSPRNG 的 64 位小写 hex；每次 daemon 启动重新生成 |
| `startedAt` | integer | 是 | Unix 毫秒时间戳，`> 0` |
| `runtimeVersion` | string | 是 | 语义化版本，例如 `0.3.0` |
| `runtimeBuild` | string | 是 | 制品摘要，形如 `sha256:<hex>` 或 `<hex>`；宿主据此判断是否需要 drain 升级 |

写入必须**原子**：写入 `<runtime>/.identity.json.<pid>.tmp`（`0600`）→ `fsync` → `rename` →
必要时 `chmod 0600`。读方必须把"字段缺失 / 类型错误 / `schemaVersion != 2`"一律判为不兼容，
**不得**按缺失字段补默认值（半成品快照必须被拒绝，否则会把别人的端点当成自己的）。

删除也必须带 CAS 条件：只有当 `pid` 与 `workspaceKey` 仍等于当前进程时才能删除，
避免旧进程清掉接管者刚写入的新快照。

### 3.2 强制鉴权规则

每一个请求（**包括** `daemon.ping`）都必须通过以下校验：

1. `token` 与 daemon 内存中的令牌**按字节常量时间比较**（timing-safe），不一致 → 拒绝。
2. `workspaceKey` 与 daemon 的 workspace 身份**完全相等**，不一致 → 拒绝。
3. 任一校验失败 → 返回 `-32001`（`data.code = "unauthorized"`），响应体**只**包含：

```json
{ "jsonrpc": "2.0", "id": 7, "error": { "code": -32001, "message": "unauthorized", "data": { "code": "unauthorized" } } }
```

**绝对禁止**在鉴权失败时：

- 泄漏任何回合、事件、进程、workspace 路径、凭据或版本信息；
- 返回"token 不匹配"与"workspace 不匹配"的区分（统一为 `unauthorized`，避免枚举探测）；
- **终止、重启或清理对方的进程 / socket / 状态目录**。身份不匹配的正确反应是"什么都不做，
  让对方继续跑"，由宿主决定是否用 `daemon.stop`（带正确凭据）优雅排空。

daemon 启动顺序必须是 **先获取 `WriterLock` → 再清理陈旧 socket → 再 bind → 再写 identity**。
顺序颠倒会让二次启动误删仍被存活 daemon 占用的 socket，造成"僵尸 daemon + 失联端点"。

### 3.3 客户端复用判定

宿主在复用已有实例前必须同时满足：

- `identity.json` 可读且 `schemaVersion == 2`；
- `workspaceKey` 相等；
- `runtimeVersion` 满足宿主最低要求；
- `daemon.ping` 在超时（建议 750 ms）内返回 `ok: true`，且响应里的 `pid` / `workspaceKey` 与快照一致。

任一不满足 → **不接管、不结束对方进程**，改用新的端点或等待用户处置。

---

## 4. 会话与生命周期

```text
宿主                                   daemon
 │  read identity.json                   │
 │ ── daemon.ping ─────────────────────► │  （校验 token/workspaceKey）
 │ ◄──────────────── {ok,pid,version} ── │
 │ ── daemon.health ───────────────────► │
 │ ◄────────── {turns,processes,...} ─── │
 │ ── turn.run ────────────────────────► │  幂等受理，立即返回 queued
 │ ◄──────────── {turn_id,status} ────── │
 │ ── turn.events(since) ──────────────► │  cursor 轮询，断线可重放
 │ ── daemon.stop ─────────────────────► │  drain → 清 identity → 退出
 │ ◄──────────────────── {stopping:true} │
```

- **短连接**：每次 RPC 允许新建一条连接（客户端实现为 call-per-connection），协议不要求长连接，
  也不保证同一连接上的请求顺序影响语义。事件跟随由调用方用 `cursor` 轮询完成。
- **超时**：普通 RPC 建议 10 s；`turn.events` 跟随不使用该超时（按 cursor 推进）。超时属于
  **通道错误**，调用方必须使用自己的 `transportErrorCode`，不得伪造领域错误码。
- 单连接同时只处理一帧的响应；实现可以并发处理多连接，但不承诺跨连接顺序。

---

## 5. 方法清单

方法名采用点分命名空间，全部 **camelCase 的二级段**（`stopAll`、`probeLocal`），与 JSON-RPC
方法名字面量一致。所有方法都要求 §3.2 鉴权。

### 5.1 `daemon.*`

| 方法 | 参数 | 结果 |
| --- | --- | --- |
| `daemon.ping` | `{}` | `{ ok, workspaceKey, pid, socketPath, startedAt, runtimeVersion, runtimeBuild, schemaVersion, bootId }` |
| `daemon.health` | `{}` | `{ ok, bootId, uptimeMs, turns: {total, active}, processes: {total, active}, draining, stateDir }` |
| `daemon.stop` | `{ drain?: boolean, timeoutMs?: number }` | `{ stopping: true, drained: boolean }` |

- `daemon.ping` 是最轻量的存活探测，**不读 SQLite、不扫目录**，实现必须 O(1)。
- `daemon.health` 允许读内存计数；`stateDir` 仅用于本机诊断，不得跨进程转发进浏览器。
- `daemon.stop`：`drain` 缺省 `true`，语义为"拒绝新的 `turn.run` / `proc.ensure`，等待在途回合进入
  终态或 `timeoutMs`（缺省 30 s）到期后强杀整棵进程树，然后清理端点与身份并退出"。
  重复调用幂等，返回 `stopping: true`。
- 旧别名 `ping` / `health` / `stop` 已废弃：宿主必须改用 `daemon.*`；daemon 在 v1 内可保留别名，
  但新代码禁止使用。

### 5.2 `turn.*`

| 方法 | 参数 | 结果 |
| --- | --- | --- |
| `turn.run` | `TurnRunParams` | `{ turn_id, session_id, status, idempotent? }` |
| `turn.query` | `{ turn_id, session_id? }` | `TurnView \| null` |
| `turn.events` | `{ turn_id, session_id?, since?: u64, limit?: u32 }` | `{ events: RuntimeEvent[], cursor: u64 }` |
| `turn.cancel` | `{ turn_id, reason? }` | `{ turn_id, cancelled: boolean }` |
| `turn.adopt` | `{ turn_id, request_id, owner, adopter, leaseMs? }` | `{ adopted: boolean, leaseUntil, cursor }` |
| `turn.drain` | `{ turn_id, timeoutMs? }` | `{ drained: boolean, status }` |
| `turn.list` | `{ status?, kind?, limit?, offset? }` | `{ turns: TurnView[] }` |

`TurnRunParams`：

```json
{
  "turn_id": "turn-1",
  "session_id": "sess-1",
  "owner": "acct_1",
  "request_id": "req-9",
  "kind": "agent",
  "engine": "codex",
  "executor": "echo",
  "prompt": "修复登录页样式",
  "input": { "…": "结构化输入，与 prompt 二选一" },
  "endpoint": {
    "base_url": "https://api.example.com/v1",
    "model": "gpt-5-codex",
    "api_key": "sk-…",
    "wire_api": "responses",
    "reasoning_effort": "high",
    "mcp": { "name": "canvas", "url": "https://mcp.example.com", "bearer_token": "…" }
  },
  "install": { "auto_install": true, "lock_path": null, "pkg_dir": null, "engine_bin": null, "node_bin": null },
  "workspace": {
    "root": "/…/workspace", "owner": "acct_1", "canvas_id": "cv_2",
    "request_id": "req-9", "run_key": "…", "role": "worker",
    "tool_scope": ["canvas.read"], "generation": 3,
    "prepared_hash": "sha256:…", "turn_socket": "/…/turn-9.sock"
  },
  "host": { "socketPath": "…/host-bridge.sock", "token": "…", "workspaceKey": "…", "leaseId": "hl1.…" },
  "timeoutMs": 600000
}
```

- `kind` 取 `agent`（默认）或 `generation`。
- `engine` 存在时走 SDK / 原生引擎路径（`codex` / `claude` / `dsh` / `opencode` / `codebuddy` /
  `remote-http`）；否则按 `executor` 走内置演示执行器。`engine` 优先级高于 `executor`。
- `endpoint.api_key` 与 `endpoint.mcp.bearer_token` 是**只进不出**字段：允许反序列化进内存，
  但**永不**出现在任何序列化结果、SQLite、rollout JSONL、manifest 或 `Debug` 输出中
  （`Debug` 打印 `[REDACTED]`）。任何响应里出现真实密钥即视为协议违规。
- `host` 是宿主依赖桥句柄（见 `host-bridge-v1.md`）；缺省表示本回合不回调宿主。
- `timeoutMs` 到期按 `cancelled` 结算并 abort 子进程树，不按 `failed`。

`TurnView`：

```json
{
  "turnId": "turn-1",
  "sessionId": "sess-1",
  "requestId": "req-9",
  "kind": "agent",
  "executor": "codex",
  "status": "succeeded",
  "createdAt": "2026-11-21T01:25:31.000Z",
  "updatedAt": "2026-11-21T01:25:58.000Z",
  "cursor": 42,
  "result": { "…": "终态结构化结果" },
  "error": { "code": "engine_failed", "message": "…" },
  "preparedHash": "sha256:…"
}
```

`status` 取值：`queued` / `running` / `materializing` / `succeeded` / `failed` / `cancelled` /
`unknown`。终态为 `succeeded` / `failed` / `cancelled`；`unknown` **不是终态**，表示"无法证明
原进程终态"，必须由宿主显式结算（见 §8）。

`RuntimeEvent`：

```json
{ "cursor": 12, "turnId": "turn-1", "type": "tool-started", "payload": { "tool": "bash", "callId": "c1" }, "at": "2026-11-21T01:25:40.000Z" }
```

事件 `type` 由引擎规范化产出：`message` / `stage` / `tool-started` / `tool-completed` /
`completed` / `failed` / `cancelled`，以及内核级的 `accepted`。未知 `type` 必须被原样转发，
不得丢弃或改写（前向兼容）。

### 5.3 `proc.*`

| 方法 | 参数 | 结果 |
| --- | --- | --- |
| `proc.ensure` | `ProcessEnsureInput` | `ProcessHandleInfo` |
| `proc.stop` | `{ adapterId, owner, connectionId }` 或 `key` 字符串 | `{ stopped: true }` |
| `proc.stopAll` | `{}` | `{ stopped: true, count }` |
| `proc.query` | `{ key? , adapterId?, owner?, connectionId?, requestId? }` 或 `key` 字符串 | `ProcessRunRecord \| null` |
| `proc.events` | `{ key?, adapterId?, owner?, connectionId?, after?: u64 }` 或 `key` 字符串 | `{ key, events: [{cursor, data}], cursor }` |
| `proc.list` | `{}` | `{ processes: ProcessHandleInfo[] }` |

`ProcessEnsureInput`：`{ adapterId, owner, connectionId, requestId?, command, args?, cwd, env?, kind: "http"|"stdio", portMin?, portMax?, httpHeaders? }`。

- **稳定 key**：`key = adapterId \u0000 owner \u0000 connectionId`。同一 key 重复 `ensure` 且进程存活时
  直接返回既有句柄，**不重复启动**（这就是 `proc.*` 的幂等语义）。
- `kind: "http"`：在 `[portMin, portMax]`（默认 `42000..42100`）内探测空闲回环端口，注入
  `PORT` / `HOST=127.0.0.1` 并追加 `--port <port>`；返回 `loopbackUrl`。端口耗尽返回
  `-32003` / `proc-port-exhausted`。
- `kind: "stdio"`：返回一个本地 stdio 桥端点（`stdioPath`），按字节把 socket 流量与子进程
  stdin/stdout 互相转发；事件按 base64 记录到 journal，`after` 用于增量重放。
- `proc.events` 的 `data` 是 **base64** 的原始字节，不是 UTF-8 文本（避免截断多字节序列）。
- `proc.stop` 必须回收**整棵进程树**：Unix 用进程组信号（SIGTERM → grace → SIGKILL），
  Windows 关闭 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）。对不存在的 key 幂等返回。

### 5.4 `pkg.*`

| 方法 | 参数 | 结果 |
| --- | --- | --- |
| `pkg.list` | `{}` | `{ engines: EngineStatus[] }` |
| `pkg.status` | `{ id }` | `EngineStatus` |
| `pkg.ensure` | `{ id, onProgress? }` | `InstalledEngine` |
| `pkg.install` | `{ id, onProgress?, force? }` | `InstalledEngine` |
| `pkg.cancel` | `{ id }` | `{ cancelled: boolean }` |
| `pkg.verify` | `{ id }` | `ReadyRecord` |
| `pkg.remove` | `{ id }` | `{ removed: boolean }` |
| `pkg.probeLocal` | `{ id }` | `{ found: boolean, path?, version? }` |

`EngineStatus`：`{ id, installed, version?, entry? }`。`ReadyRecord`：`{ schema_version, entry, version, kind, native_node_path?, platform? }`。

- 包布局固定 `<pkg_dir>/engines/<id>/<version>/<platform>/`，含 `ready.json`；tar 缓存
  `<pkg_dir>/cache/npm/`；运行租约 `<pkg_dir>/engines/.leases/`。
- 安装必须"解压到 `.staging-*` → 校验 integrity/布局 → 原子 rename"，失败不得激活 staging；
  lifecycle 脚本只按 lockfile 白名单执行，**不解析 semver、不读 dist-tag、不执行 `npx`**。
- `pkg.probeLocal` 只做只读探测（用户 PATH / 已有二进制），**不得**写盘或修改缓存。
- `pkg.install` 的进度通过 **同一条连接上的通知式事件** 无法表达（v1 不支持 notification），因此
  进度以 `pkg.list` / `pkg.status` 轮询 + rollout 事件为准；`onProgress` 仅作为请求端可选回调标记，
  服务端不承诺逐条回推。

### 5.5 `workspace.*`

19 个方法（`acquire` / `lookup` / `settle` / `leases` / `settings` / `location` / `clean` /
`migrate` / `cancelMigration` / `release` / `cancel` / `list` / `assetBytes` / `read` / `mkdir` /
`write` / `execute` / `query` / `stop`）的完整契约见 [`workspace-v1.md`](./workspace-v1.md)。

### 5.6 `provider.*`

`provider.list` / `provider.reload` / `provider.manifest` / `provider.catalog` / `provider.submit` /
`provider.status` / `provider.cancel` 是 daemon 对媒体生成插件宿主的控制面，插件侧协议见
[`provider-v1.md`](./provider-v1.md)。`provider.submit` 产生的长耗时任务持久化于 `provider_jobs`，
支持 daemon/宿主重启后通过 `provider.status` 自动续轮询；当请求携带 `credentialId` 时由 daemon
直接从 `woohaa3-secrets` 金库解封密钥注入插件进程。

### 5.7 `credentials.*`

`credentials.list` / `credentials.get` / `credentials.save` / `credentials.delete` / `credentials.test` /
`credentials.importLegacy` 是 `woohaa3-cli` 统一加密凭据金库接口，完整契约见
[`credentials-v1.md`](./credentials-v1.md)。所有方法均遵循 write-only 约束，响应永不返回明文 `apiKey`。

---

## 6. 错误码

### 6.1 数值码（`error.code`）

| 数值 | 名称 | 用途 |
| --- | --- | --- |
| `-32700` | Parse error | 帧不是合法 JSON |
| `-32600` | Invalid Request | `jsonrpc != "2.0"`、缺 `id`、`method` 为空、batch、超长帧 |
| `-32601` | Method not found | 未知方法（**必须**在鉴权之后才可能返回） |
| `-32602` | Invalid params | 参数缺失/类型错误/越界 |
| `-32603` | Internal error | 未分类的内部失败；`data.code` 补充细节 |
| `-32001` | Unauthorized | `token` / `workspaceKey` 不匹配（统一，不区分） |
| `-32002` | Workspace unavailable | 非桌面宿主、workspace 根不可用、持久状态损坏 |
| `-32003` | Conflict | 幂等键冲突、CAS 失败、目标已存在、同一操作身份不同输入 |
| `-32004` | Busy / draining | `WriterLock` 被占、daemon 正在 drain、安装器繁忙 |
| `-32005` | Not found | 回合 / 进程 / 执行 / 迁移 / 引擎不存在 |
| `-32006` | Path invalid | 路径越界、绝对路径、`..`、NUL、符号链接逃逸、`\.woohaa*` 保留前缀 |
| `-32007` | Stale | generation 落后、快照过期 |
| `-32008` | Migrating | 工作目录迁移进行中，暂不可执行该操作 |
| `-32009` | Unavailable | 引擎缺失、`runtime-missing`、宿主桥未就绪、插件进程已退出 |
| `-32010` | Timeout | 调用方超时（服务端一般不主动返回，用于网关/代理层） |
| `-32011` | Cancelled | 回合或执行被取消 |
| `-32012` | Limit exceeded | 文件过大（read 4 MiB / assetBytes 64 MiB）、事件窗口、参数长度 |

### 6.2 字符串码（`error.data.code`）

以下字符串码是**稳定契约**，宿主与 UI 按它分支：

| 字符串码 | 数值 | 说明 |
| --- | --- | --- |
| `parse-error` | -32700 | 帧解析失败 |
| `invalid-request` | -32600 | 信封非法 |
| `method-not-found` | -32601 | 未知方法 |
| `invalid-params` | -32602 | 参数非法 |
| `internal` | -32603 | 内部错误 |
| `unauthorized` | -32001 | 身份校验失败（不区分 token / workspace） |
| `workspace-unavailable` | -32002 | 非桌面门禁或根不可用 |
| `workspace-forbidden` | -32003 | 句柄/租约不匹配、越权 |
| `workspace-conflict` | -32003 | 幂等/摘要/CAS 冲突 |
| `workspace-stale` | -32007 | generation 已变 |
| `workspace-migrating` | -32008 | 迁移进行中 |
| `workspace-path-invalid` | -32006 | 路径校验失败 |
| `workspace-io-failed` | -32009 | 文件 IO 失败（含超限） |
| `runtime-missing` | -32009 | 命令或引擎二进制缺失 |
| `execution-not-found` | -32005 | 执行不存在或无权访问 |
| `turn-not-found` | -32005 | 回合不存在 |
| `turn-terminal` | -32003 | 终态回合不可重新授权/取消 |
| `turn-adopt-conflict` | -32003 | 接管 CAS 失败（已有接管者） |
| `turn-journal-missing` | -32005 | rollout 缺失，无法证明终态 |
| `write-unconfirmed` | -32002 | 结算写入未确认 |
| `proc-port-exhausted` | -32003 | 回环端口耗尽 |
| `proc-not-found` | -32005 | 进程 key 不存在 |
| `pkg-integrity-mismatch` | -32003 | integrity / 布局校验失败 |
| `pkg-engine-not-installed` | -32009 | 引擎未安装 |
| `pkg-busy` | -32004 | 安装器被占用 |
| `provider-unknown` | -32005 | 插件未发现 |
| `provider-exited` | -32009 | 插件进程提前退出 |
| `provider-protocol` | -32603 | 插件协议错误（版本 / 响应非法） |
| `provider-invalid-extension` | -32003 | 插件扩展目录/清单/入口非法（发现阶段） |
| `host-lease-invalid` | -32001 | 宿主桥 lease 签名/格式无效 |
| `host-lease-expired` | -32007 | 宿主桥 lease 过期 |
| `host-method-not-allowed` | -32003 | 白名单外的方法 |
| `host-turn-authority-missing` | -32005 | 宿主账本无该回合授权 |
| `host-lease-adopt-failed` | -32009 | 新宿主无法重建处理器 |
| `canvas-offline` | -32009 | 宿主 canvas 不可用 |
| `timeout` | -32010 | 超时 |
| `cancelled` | -32011 | 已取消 |
| `limit-exceeded` | -32012 | 超出大小/数量上限 |

规则：

- 新错误码只能**追加**，不得改变既有字符串码的语义或数值分类。
- `message` 面向人，可自由改写（甚至本地化）；**任何逻辑不得依赖 `message`**。
- `data` 可附带诊断字段（`turnId`、`path`、`retryable`），但**不得**包含 token、api key、绝对
  用户目录或凭据内容。

---

## 7. 幂等语义

v1 的幂等键全部是**确定性派生**的，不依赖随机 id，因此跨进程重启仍然成立。

| 操作 | 幂等键 | 行为 |
| --- | --- | --- |
| `turn.run` | `(owner, requestId)` → `turnId = sha256([owner, requestId])` 的 64 位 hex | 已存在且在途/终态 → 返回 `idempotent: true`，**不重复推理** |
| `turn.run`（无 `owner`） | `turnId` 字面量 | 调用方自担重复风险；实现仍按 `turnId` 去重 |
| `proc.ensure` | `adapterId \0 owner \0 connectionId` | 存活则复用句柄，不重启 |
| `proc.stop` / `proc.stopAll` | key / 全量 | 不存在也返回成功 |
| `turn.cancel` | `turn_id` | 已终态返回 `cancelled: false`，不报错 |
| `pkg.install` / `pkg.ensure` | `(id, version, platform)` + 运行租约 | 已 ready 直接返回；并发安装由租约串行化 |
| `pkg.cancel` | `id` | 无在途安装返回 `cancelled: false` |
| `workspace.acquire` | `(installation, owner, canvasId, requestId)` | 已有租约则返回同一 handle，不重建目录 |
| `workspace.execute` | `(leaseKey, operationId)` + `digest` | 同 digest 返回既有执行；不同 digest → `workspace-conflict` |
| `workspace.write` | `expectedHash` CAS | 期望值不匹配 → `workspace-conflict`，不写入 |
| `workspace.migrate` | `operationId` + `(target, expectedRootRevision)` | 同输入返回既有迁移；不同输入 → `workspace-conflict` |
| `workspace.clean` | `(owner, canvasId)` | 逐 run 幂等删除，已删除的计入 `removed` 或跳过 |

**幂等不等于"自动重跑"**。任何"无法证明上一次执行结果"的情况，正确行为是保留 `unknown` 并
交由宿主显式结算，而不是原地重试（见 §8）。

---

## 8. 跨重启接管

宿主崩溃 / 热重载 / 升级后，新的宿主进程必须在**不重跑回合**的前提下续接执行并只结算一次。

### 8.1 前置状态

- daemon 仍在运行：`identity.json` 的 `pid` 存活，`daemon.ping` 成功，`schemaVersion == 2`
  且 `workspaceKey` 匹配。
- 若 daemon 已退出：新 daemon 启动时扫描 `StateStore.agent_turns` 与 rollout 目录，把
  `queued` / `running` 的回合标记为 **`unknown`**（不是 `failed`），并保留全部事件。
  `woohaa3-kernel` 的 `WriterLock` 保证同一 state 目录只有一个 writer，旧进程无法继续写。

### 8.2 接管三步

```text
1) turn.query { turn_id }
   → TurnView | null
   · null            ⇒ 执行器已丢失该回合：不得重跑，按宿主账本结算 failed / journal-missing
   · 终态            ⇒ 直接按该终态结算（不 adopt）
   · active/unknown  ⇒ 进入第 2 步

2) turn.adopt { turn_id, request_id, owner, adopter, leaseMs }
   → { adopted, leaseUntil, cursor }
   · adopted=false   ⇒ 已有接管者：只读观察，绝不并行消费
   · adopted=true    ⇒ 取到 SQLite CAS 租约（adoption_leases 表，
                        ON CONFLICT … WHERE owner_id=? OR lease_until_ms<=now）

3) turn.events { turn_id, since: cursor }
   → 从 cursor 起重放，直到终态
   · 每批处理完必须持久化本地 cursor，再拉下一批
   · 终态到达后调用一次结算（仅一次）
```

### 8.3 规则

- **只允许一个接管者消费流**：`turn.adopt` 是 CAS，失败方必须降级为只读轮询，不能并发写账本。
- **只结算一次**：结算必须写宿主持久账本（`agent_conversation_turns` + `TurnAuthority`），并以
  `(turnId, cursor)` 作为幂等键；重复提交必须被识别为同一结算。
- **绝不自动重跑**：无法证明终态时结算为 `failed`，错误码取 `journal-missing`（rollout 缺失）或
  `write-unconfirmed`（结算写入未确认）。重跑只能由用户显式发起，且必须是新的 `requestId`。
- **租约要续期**：长回合必须周期性 `turn.adopt` 续租（`renew_adoption_lease`），否则租约到期后
  可能被另一个接管者抢走；主动放弃时立即释放，不要等超时。
- **事件 cursor 单调**：`turn.events` 的 `since` 是**排他**下界（`cursor > since`），响应里的
  `cursor` 是当前水位。客户端不得假设事件连续，只保证单调递增。
- **fencing**：`workspace.generation` 变化会让旧 `CanvasWorkspaceHandle` 失效
  （`workspace-stale`），这是有意的——接管者必须重新 `workspace.acquire`。

### 8.4 升级 drain

宿主升级且 `runtimeBuild` 摘要变化时：

1. 用**旧** identity 的 token 调 `daemon.stop { drain: true }`，等待 `drained: true`；
2. 确认端点文件消失、identity 被清理；
3. 启动新版二进制，重新读取 identity 并按 §8.2 接管 `unknown` 回合。

不得直接 kill 旧 daemon：那会让所有在途回合变成 `unknown`，把可证明的终态变成不可证明。

---

## 9. 版本演进

| 变更类型 | 兼容性 | 处理 |
| --- | --- | --- |
| 新增方法 | 向后兼容 | 直接加入 v1；旧客户端不受影响 |
| 新增可选字段（响应） | 向后兼容 | 客户端必须忽略未知字段 |
| 新增可选字段（请求） | 向后兼容 | 服务端必须有缺省值 |
| 新增 `error.data.code` | 向后兼容 | 旧客户端按 `error.code` 粗分类 |
| 改变字段语义 / 删除字段 / 改变幂等键 | **破坏性** | 必须 `rpc-v2.md` + `schemaVersion` 提升 |
| 改变鉴权方式 | **破坏性** | 同上；`schemaVersion` 提升并拒绝旧快照 |

`identity.json.schemaVersion` 是本协议兼容性的**唯一开关**：`!= 2` 一律不接管。

---

## 10. 最小合规清单（实现自检）

- [ ] 所有消息单行 JSON + `\n`；空行忽略；batch 拒绝；8 MiB 上限。
- [ ] UDS 路径超 104 字节时折叠为短 hash 路径；客户端只信 `identity.json.socketPath`。
- [ ] Windows 管道名 `\\.\pipe\woohaa3-cli-<safeWorkspaceKey>`，安全化规则与宿主一致。
- [ ] `stdio` 与 socket 共用同一 `route()`，且同样强制鉴权。
- [ ] `identity.json` 为 `schemaVersion: 2`，七字段齐全，目录 `0700` / 文件 `0600`，原子写。
- [ ] 每个请求（含 `daemon.ping`）校验 `token` + `workspaceKey`，失败统一 `-32001` 且不泄漏信息、
      不杀对方进程。
- [ ] 启动顺序：`WriterLock` → 清理陈旧 socket → bind → 写 identity。
- [ ] `turn.run` 按 `(owner, requestId)` 幂等，返回 `idempotent: true` 而非重复推理。
- [ ] 跨重启走 `turn.query` → `turn.adopt`（CAS）→ `turn.events(since)`，只结算一次，不自动重跑。
- [ ] 错误使用 `error.data.code` 字符串码，`message` 不承载逻辑。
- [ ] `api_key` / `bearer_token` 只进不出，序列化与 `Debug` 一律脱敏。
