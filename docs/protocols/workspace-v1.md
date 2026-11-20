# `workspace.*` 线协议 v1

状态：**正式真源（normative）**。本文档定义 `woohaa3-cli` daemon 暴露的全部 **19 个
`workspace.*` RPC** 的完整契约，以及背后的目录布局、租约状态机、迁移与清理语义。

传输、信封、鉴权、错误码数值请先读 [`rpc-v1.md`](./rpc-v1.md)；本文只补充 `workspace.*` 专属部分。

---

## 0. 定位

`workspace.*` 是"桌面画布助手工作目录"的**唯一权威**：

- 决定某个 `(owner, canvasId, requestId)` 回合能用哪个本机目录；
- 把目录使用情况**持久化**成租约，防止两个回合同时改同一目录；
- 提供目录内受控的文件 / 命令句柄，让模型只能通过 RPC 操作画布目录；
- 负责"换根"（迁移）与"清空"（清理），且**绝不丢失无法证明终态的数据**。

**关键边界**：

- 仅在桌面宿主显式传入 `canvasWorkspaceRoot` 时启用。Web / 非桌面宿主必须让所有
  `workspace.*` 返回 `-32002` / `workspace-unavailable`，**不得**静默退化为临时目录。
- 目录的绝对路径只存在于 daemon 状态与宿主侧；**绝不**写进画布 Y.Doc、画布节点或任何广播给
  浏览器的数据。
- `woohaa3-cli` 不解释角色、不读画布、不签发工具 grant；它只做"目录 + 句柄 + 命令"。

### 方法分组

| 组 | 方法 | 数量 |
| --- | --- | --- |
| 目录 / 租约类 | `acquire`、`lookup`、`settle`、`leases`、`settings`、`location`、`clean`、`migrate`、`cancelMigration` | 9 |
| 句柄类 | `release`、`cancel`、`list`、`assetBytes`、`read`、`mkdir`、`write`、`execute`、`query`、`stop` | 10 |

---

## 1. 核心标识

### 1.1 `installation`

```text
installation = sha256(profileKey) 的前 64 位小写 hex
```

`profileKey` 由宿主提供（桌面安装 profile / 用户数据根），确保同一台机器上不同安装实例不会共享
目录命名空间。

### 1.2 `directoryKey` 与 `runKey`

```text
directoryKey = sha256(JSON.stringify([installation, owner, canvasId]))          // 64 hex
runKey       = sha256(JSON.stringify([owner, requestId]))                       // 64 hex
```

- `directoryKey`：**画布级**目录名。同一 `(installation, owner, canvasId)` 永远映射到同一目录。
- `runKey`：**回合级**子目录名。同一 `(owner, requestId)` 永远映射到同一 `runs/<runKey>/`。

两者都是 64 位小写 hex，不允许包含任何用户可控字符，因此天然免疫路径注入。

### 1.3 `CanvasWorkspaceHandle`

```json
{
  "schemaVersion": 1,
  "owner": "acct_1",
  "canvasId": "cv_2",
  "requestId": "req-9",
  "directoryKey": "3f0c…（64 hex）",
  "runKey": "9a41…（64 hex）",
  "generation": 3
}
```

| 字段 | 校验 |
| --- | --- |
| `schemaVersion` | 必须 `=== 1` |
| `owner` / `canvasId` / `requestId` | 非空字符串，长度 ≤ 512 |
| `directoryKey` / `runKey` | `/^[a-f0-9]{64}$/` |
| `generation` | 安全整数且 ≥ 1 |

**解码必须严格**：出现任何额外字段即判为无效（`workspace-forbidden`）。句柄是**授权凭证**，
不是普通参数——伪造一个字段就必须被拒绝，而不是被忽略。

`generation` 是 fencing 依据：`handle.generation !== state.generation` 时一律
`workspace-stale`（目录已换根），旧句柄永久失效。

---

## 2. 目录布局

### 2.1 全局根

```text
<global_root>/
├── .leases.json                    # 租约账本（0600），原子写
└── <directoryKey>/                 # 每个 canvas 一个目录
```

`global_root` 由宿主在 `settings()` 中读取的 `rootPath` 给出。**所有** `directoryKey` 都直接位于
`global_root` 之下——没有 `owner/canvasId` 嵌套（命名靠 hash，避免大小写与非法字符问题）。

### 2.2 单个 canvas 目录

```text
<global_root>/<directoryKey>/
├── AGENTS.md                       # 角色指导模板（"发现 ≠ 授权"）
├── .woohaa3/
│   ├── manifest.json               # 冻结身份（见 §2.3）
│   ├── canvas.md                   # woohaa3-canvas 命令参考
│   └── bin/
│       ├── woohaa3-canvas          # 0755 shell wrapper（Unix）
│       └── woohaa3-canvas.cmd      # Windows 批处理垫片
├── shared/                         # 跨协作者交换文件
└── runs/
    └── <runKey>/
        ├── drafts/                 # 中间草稿
        └── media-staging/          # 待发布媒体
```

- `.woohaa-workspace.json`：目录归属标记（`{installation, owner, canvasId}`，`0600`）。`acquire`
  用它判断"目录是否属于我"，防止不同 installation 复用同一 `directoryKey` 造成串味。
- **保留前缀**：`.woohaa`（以及 `.woohaa3`）是保留前缀，任何句柄级路径解析遇到以 `.woohaa`
  开头的路径片段都必须返回 `workspace-path-invalid`。
- `AGENTS.md` 中的冻结身份表（owner / canvas_id / request_id / run_key / prepared_hash /
  generation）**不可变**；观察到不一致必须停止并通过 `woohaa3-canvas context` 重新确认。

### 2.3 `.woohaa3/manifest.json`

```json
{
  "schema_version": 1,
  "owner": "acct_1",
  "canvas_id": "cv_2",
  "request_id": "req-9",
  "run_key": "9a41…",
  "prepared_hash": "sha256:…",
  "tool_scope": ["canvas.read"],
  "generation": 3,
  "role": "worker",
  "turn_socket": "/…/turn-9.sock",
  "created_at_unix_ms": 1763684731000,
  "cli_version": "0.3.0"
}
```

**冻结字段**：`owner`、`canvas_id`、`request_id`、`run_key`、`prepared_hash`、`tool_scope`、
`generation`。后续 `prepare` 只能原样复用；任何不一致 → `FrozenManifestMismatch`，拒绝写入。

**非冻结字段**：`role`、`turn_socket`（仅用于渲染 `AGENTS.md` 与 wrapper 环境变量）。

### 2.4 `woohaa3-canvas` wrapper

Unix 生成 `0755` shell 脚本，Windows 生成 `woohaa3-canvas.cmd`。两者都把参数原样转发：

```sh
exec woohaa3-cli canvas "$@"      # 或固定为绝对二进制路径
```

并注入以下环境变量：

| 变量 | 含义 |
| --- | --- |
| `WOOHAA3_WORKSPACE_ROOT` | canvas 根目录 |
| `WOOHAA3_MANIFEST` | `.woohaa3/manifest.json` 路径 |
| `WOOHAA3_TURN_SOCKET` | 本 turn 的 socket（可能为空串） |
| `WOOHAA3_OWNER` / `WOOHAA3_CANVAS_ID` / `WOOHAA3_RUN_KEY` | 冻结身份 |
| `WOOHAA3_REQUEST_ID` / `WOOHAA3_GENERATION` / `WOOHAA3_PREPARED_HASH` | 请求与 generation |
| `WOOHAA3_TOOL_SCOPE` | 冒号分隔的授权范围 |

> Windows 下 `.cmd` 必须能被 `cmd /c` 与直接 `CreateProcess` 两条路径启动；`resolveSpawnTarget`
> 遇到 `.cmd` / `.bat` 时走 shell 并对参数做引号包裹。

---

## 3. 状态模型

### 3.1 租约状态

| 状态 | 含义 | 允许的操作 |
| --- | --- | --- |
| `active` | 回合正在使用目录 | 全部句柄操作 |
| `terminal` | 回合正常结束 | 只读操作（`query`）、`clean` 可回收 |
| `cancelled` | 回合被取消 | 只读、`clean` 可回收 |
| `unknown` | **无法证明**回合终态 | 只读；**阻断** `migrate` 与 `clean` |

`unknown` 的来源（全部必须保留为 `unknown`，不得"乐观"改写成 `terminal`）：

1. daemon 重启时，所有 `active` 或 `harnessRunning` 的租约；
2. daemon 重启时，所有处于活动状态的执行（`queued` / `running` / `cancel-requested`）；
3. `settle` 时发现 `harnessRunning` 但内存中没有对应 harness 计数（说明是上一个进程留下的）。

### 3.2 真实 harness 占用持久保持

`attachHarness(handle)` 是**内部**语义（不直接暴露为 RPC），但决定了 `release` / `cancel` 的行为：

- 宿主把一条 `harnessRunning: true` 与引用计数写入磁盘后，才会把 cwd 交给真实 harness。
- harness 正在运行时，**即使**宿主调用 `release`，租约也**不得**变成 `terminal`——因为进程可能
  还在跑。正确结果是把租约保持为 `active`（或 `unknown`），直到 harness 真正退出。
- 引用计数归零时才清除 `harnessRunning` 并持久化。
- 同 key 重复 `attachHarness` 且已有 `harnessRunning` 但没有内存计数 → `workspace-unavailable`
  （"前次 harness 尚未确认退出"）。这是防止"以为释放了其实还在跑"的关键闸门。

> 一句话：**释放是意图，退出是事实。** 只有事实才能把租约推进到 `terminal`。

### 3.3 执行状态

| 状态 | 含义 |
| --- | --- |
| `queued` | 已受理，尚未 spawn |
| `running` | 子进程运行中 |
| `cancel-requested` | 已请求停止，尚未确认 |
| `exited` | 正常退出（`exitCode === 0`） |
| `failed` | 失败（非 0 退出、spawn 失败、`runtime-missing`） |
| `interrupted` | 宿主主动中断 |
| `unknown` | **无法证明**终态（进程树未排空、Windows 收据缺失、持久化失败） |

活动状态 = `queued` / `running` / `cancel-requested` / `unknown`。`unknown` 既算活动（阻断迁移），
又不可自动重跑。

---

## 4. 目录 / 租约类 RPC（9 个）

所有参数对象都**严格校验**：出现未声明字段 → `workspace-forbidden`（`工作目录请求格式无效`）。
这是防"参数走私"的第一道闸门——socket 已鉴权，但畸形句柄绝不能进入路径解析。

字符串长度上限：`owner` / `canvasId` / `requestId` ≤ 512；`operationId` ≤ 256；`path` ≤ 32768；
含 NUL 一律拒绝。

### 4.1 `workspace.acquire`

```json
{ "owner": "acct_1", "canvasId": "cv_2", "requestId": "req-9" }
```

**结果**：`CanvasWorkspaceHandle`

语义：

1. 三个标识必须为非空、≤ 512 的字符串，否则 `workspace-forbidden`。
2. 已有同 key 租约 → 校验既有 handle 后**原样返回**（幂等，不重建目录）。
3. 迁移进行中（任何非终态 phase） → `workspace-migrating`（`-32008`）。
4. 计算 `directoryKey` / `runKey`；目标目录：
   - 已存在：若是符号链接或缺少归属标记 → `workspace-conflict`；归属标记的
     `installation` / `owner` / `canvasId` 不匹配 → `workspace-conflict`（"已属于其他主体"）。
   - 不存在：`mkdir 0700`，写 `.woohaa-workspace.json`（`0600`，`wx`）。
5. 确保 `shared/`、`runs/<runKey>/`、`runs/<runKey>/drafts/`、`runs/<runKey>/media-staging/` 存在。
6. 写入 `directories[directoryKey] = {owner, canvasId}` 与 `leases[leaseKey] = {handle, status: "active"}`，
   **原子持久化**后返回。

失败码：`workspace-forbidden`（标识非法）、`workspace-migrating`、`workspace-conflict`（目录归属）、
`workspace-unavailable`（daemon 正在停止）、`workspace-path-invalid`（路径被替换为链接）。

> `acquire` **不做**任何"角色解析"或"权限推导"：`tool_scope` 由宿主 `prepare` 时冻结在 manifest。

### 4.2 `workspace.lookup`

```json
{ "owner": "acct_1", "canvasId": "cv_2", "requestId": "req-9" }
```

**结果**：`CanvasWorkspaceHandle`

- 无租约 → `workspace-forbidden`（"回合未取得工作目录授权"）。
- 有租约 → 先用完整 `check()` 校验（gen、根目录、画布目录未被替换）再返回**副本**。
- 典型用途：宿主重启后找回上一个进程签出的句柄，而不重建目录。

### 4.3 `workspace.settle`

```json
{ "owner": "acct_1", "canvasId": "cv_2", "requestId": "req-9", "outcome": "terminal" }
```

`outcome` ∈ `active` | `terminal` | `unknown` | `cancelled`。

**结果**：`null`（无返回值）

语义：

- 租约不存在 → 静默成功（幂等）。
- `handle.generation !== state.generation` → 静默成功（旧 generation 的结算没有意义）。
- `outcome: "active"` 只允许从 `active` / `unknown` 进入；终态回合**不可**重新授权
  （`workspace-forbidden`，"终态回合不可重新授权"）。
- 若 `harnessRunning` 为真但内存无计数 → 强制 `unknown` 并持久化后返回（**不**采信调用方的
  `terminal`）。这是"执行器已重启，无法证明原 harness 退出"的兜底。
- `outcome: "cancelled"`：把所有同租约的活动执行逐个 `stop`，再推进迁移。
- 结算后必须 `resumeMigration()`（可能刚好排空，可以继续迁移）。

> `settle` 是**可信宿主恢复**专用方法：它绝不重跑命令、绝不清除 `unknown` 执行。

### 4.4 `workspace.leases`

```json
{}
```

**结果**：

```json
[
  { "owner": "acct_1", "canvasId": "cv_2", "requestId": "req-9", "status": "active" }
]
```

只暴露身份与状态，**不**暴露 `directoryKey` / `runKey` / 绝对路径（避免路径泄漏到 UI 层）。

### 4.5 `workspace.settings`

```json
{}
```

**结果**：`CanvasWorkspaceSettings`

```json
{
  "available": true,
  "rootPath": "/Users/me/Library/Application Support/woohaa3/canvas-workspace",
  "rootRevision": 3,
  "generation": 5,
  "migration": {
    "operationId": "mig-1",
    "source": "/…/old-root",
    "target": "/…/new-root",
    "expectedRootRevision": 3,
    "phase": "waiting-for-idle",
    "error": "存在状态未知的回合或进程，无法确认已排空；请先核对任务状态，或取消本次迁移。"
  }
}
```

- `migration` 只在有当前迁移时出现。
- 当 `phase === "waiting-for-idle"` 且存在 `unknown` 租约或 `unknown` 执行时，**必须**附带
  `error` 说明"为什么不能继续"，让 UI 能给出可行动提示，而不是干等。
- `rootRevision` 每次成功换根 +1；`generation` 每次成功换根 +1（两者同源但语义不同：
  revision 是"根位置版本"，generation 是"句柄 fencing 版本"）。

### 4.6 `workspace.location`

```json
{ "owner": "acct_1", "canvasId": "cv_2" }
```

**结果**：`string`（画布目录的绝对路径）

- 该画布从未 `acquire` → `workspace-unavailable`（"该画布尚未创建工作目录"）。
- 返回 `path.join(rootPath, directoryKey)`。这是**唯一**会把绝对路径交给宿主的读取方法，且仅限
  本机调用方，不得转发进浏览器。

### 4.7 `workspace.clean`

```json
{ "owner": "acct_1", "canvasId": "cv_2" }
```

**结果**：`{ "removed": ["<runKey>", …], "retained": ["<runKey>", …] }`

语义：

1. 迁移进行中 → `workspace-migrating`。
2. 对 `rootPath`、画布目录、`<画布>/runs` 三层做链接检查：符号链接或 realpath 不一致 →
   `workspace-path-invalid`（"清理目录已被替换为链接"）。
3. 遍历该画布**所有**租约对应的 `runs/<runKey>`，逐条判定保留：
   - 同 `directoryKey` 下存在 `harnessRunning` 的租约 → 保留；
   - 租约状态不是 `terminal` / `cancelled`（即 `active` 或 `unknown`） → 保留；
   - 存在活动执行 → 保留；
   - 目标是符号链接 → 保留；
   - `rm -rf` 抛错 → 保留（不吞错）。
4. 其余删除并计入 `removed`；不存在的直接跳过（不计入任何一侧）。

> `clean` **只删 `runs/<runKey>/`**，不删 `shared/`、`AGENTS.md`、`.woohaa3/`——共享区与冻结
> 身份必须跨清理保留。

### 4.8 `workspace.migrate`

```json
{ "operationId": "mig-1", "targetPath": "/Volumes/Work/woohaa-canvas", "expectedRootRevision": 3 }
```

**结果**：`WorkspaceMigration`

```json
{
  "operationId": "mig-1",
  "source": "/…/old-root",
  "target": "/Volumes/Work/woohaa-canvas",
  "expectedRootRevision": 3,
  "phase": "waiting-for-idle",
  "error": null,
  "cleanupPending": false
}
```

`phase` 取值：`validating` / `waiting-for-idle` / `copying` / `verifying` / `switching` /
`completed` / `failed` / `recovering` / `cancelled`。

校验顺序（任一失败即拒绝，**不改状态**）：

1. `operationId` 非空、≤ 256；`targetPath` 为绝对路径、非空、无 NUL → 否则 `workspace-path-invalid`。
2. 解析别名：向上找到第一个存在的祖先做 `realpath`，再拼回相对尾段，得到 `canonical`。
3. 同 `operationId` 已有迁移：
   - `target` 与 `expectedRootRevision` 相同 → 返回既有迁移（幂等）；
   - 否则 → `workspace-conflict`（"同一迁移身份对应不同输入"）。
4. `expectedRootRevision !== state.rootRevision`，或已有非终态迁移，或已有迁移任务在跑 →
   `workspace-conflict`（"根位置版本已变化或已有迁移"）。
5. `canonical !== currentRoot` 时：
   - 新根与旧根**互相包含** → `workspace-path-invalid`；
   - 与 `stateDir` 及 `protectedPaths` 任一**互相包含** → `workspace-path-invalid`
     （"目标位置与应用运行数据重叠"）。
6. 写入迁移记录，`source` = 当前根，`target` = canonical；
   `canonical === currentRoot` 直接 `completed`，否则 `waiting-for-idle`；
   设为当前 `migrationId`，持久化并尝试 `resumeMigration()`。

### 4.9 `workspace.cancelMigration`

```json
{ "operationId": "mig-1" }
```

**结果**：`WorkspaceMigration`

- 不存在 → `workspace-conflict`（"迁移不存在"）。
- 仅 `validating` / `waiting-for-idle` / `copying` / `verifying` 可取消；置为 `cancelled` 并持久化。
- **`switching` 不可取消**：此时已经在 rename 阶段，中止会留下半切根。正确做法是等它完成或失败，
  再用 `recovering` 回滚。
- 已 `completed` / `failed` / `cancelled` 的迁移调用本方法为无操作（返回当前记录）。

---

## 5. 句柄类 RPC（10 个）

### 5.1 共同前置校验 `check()`

除 `query`（允许终态）外，所有句柄方法都必须通过：

1. `decodeCanvasWorkspaceHandle(handle)` 严格解码成功 → 否则 `workspace-forbidden`。
2. 租约存在，且 handle 的**每个字段**与租约中记录的 handle 完全相等 → 否则 `workspace-forbidden`。
3. `handle.generation === state.generation` → 否则 `workspace-stale`。
4. 租约状态为 `active`（`query` 允许 `terminal` / `cancelled` / `unknown`）→ 否则 `workspace-forbidden`。
5. 根目录存在且 `realpath(root) === root` → 否则 `workspace-unavailable`。
6. 画布目录存在、非符号链接、`realpath === 自身` → 否则 `workspace-path-invalid`。

### 5.2 路径解析 `resolve(relative, {missing, authorized})`

所有 `path` 参数都走同一套解析，**不允许**任何方法绕过：

| 检查 | 结果 |
| --- | --- |
| 非字符串 / 含 NUL | `workspace-path-invalid` |
| 绝对路径，或 `/^[A-Za-z]:/`（Windows 盘符） | `workspace-path-invalid` |
| 含 `\` 或 `:` | `workspace-path-invalid` |
| 任一片段为 `..`，或以 `.woohaa` 开头 | `workspace-path-invalid` |
| `path.resolve(base, …parts)` 后不在 `base` 之内 | `workspace-path-invalid`（"路径超出画布目录"） |
| 逐段 `lstat`：符号链接 / 非普通文件且非目录 | `workspace-path-invalid` |
| 逐段 realpath 逃出 `base` | `workspace-path-invalid` |
| `missing: true` 时中间段 `ENOENT` | 允许（用于 `mkdir` / `write` 建新路径） |

空串 / `.` 视为画布根目录（`list` 的默认值就是 `.`）。

### 5.3 `workspace.release`

```json
{ "handle": { … }, "outcome": "terminal" }
```

`outcome` ∈ `terminal` | `unknown`。

**结果**：`null`

- 走 `check(handle, allowTerminal = true)`。
- 租约状态置为 `outcome`，持久化，`resumeMigration()`。
- 若 harness 仍在运行，实际状态会被 §3.2 的规则拦回 `active` / `unknown`（见 `settle`）。
- `outcome` 不是这两个值 → `workspace-forbidden`（"回合结算状态非法"）。

### 5.4 `workspace.cancel`

```json
{ "handle": { … } }
```

**结果**：`null`

- 走 `check(handle, allowTerminal = true)`。
- 租约置 `cancelled`，然后**逐个停止**同租约的所有活动执行（`stop`），再 `resumeMigration()`。

### 5.5 `workspace.list`

```json
{ "handle": { … }, "path": "runs/9a41…/drafts" }
```

`path` 可省略（默认 `"."`）。

**结果**：

```json
[
  { "path": "runs/9a41…/drafts/plan.md", "kind": "file", "size": 2048 },
  { "path": "runs/9a41…/drafts/sub", "kind": "directory", "size": 96 }
]
```

- 过滤规则：跳过以 `.woohaa` 开头的条目、跳过符号链接、跳过特殊文件。
- `path` 用 POSIX 分隔符拼接（即使 Windows 也用 `/`），保证跨平台一致。

### 5.6 `workspace.read`

```json
{ "handle": { … }, "path": "drafts/plan.md" }
```

**结果**：`{ "content": "…", "hash": "<sha256 hex>" }`

- 以 `O_NOFOLLOW` 打开（Windows 无该 flag 时退化为打开后校验）。
- 必须是普通文件，且 **≤ 4 MiB** → 否则 `workspace-io-failed`
  （"需要不超过 4 MiB 的普通文件，请使用脚本处理或分片"）。
- `content` 为 UTF-8 文本；非 UTF-8 字节会被替换字符污染——二进制请改用 `assetBytes`。

### 5.7 `workspace.assetBytes`

```json
{ "handle": { … }, "path": "media/cat.png" }
```

**结果**：`{ "bytesBase64": "iVBORw0…", "fileName": "cat.png" }`

- 普通文件，**≤ 64 MiB** → 否则 `workspace-io-failed`（"资产导入需要不超过 64 MiB 的普通文件"）。
- 用于把 workspace 内的资产导入画布媒体库；`fileName` 只取 `basename`，不含目录。

### 5.8 `workspace.mkdir`

```json
{ "handle": { … }, "path": "runs/9a41…/drafts/sub" }
```

**结果**：`null`

- `resolve(path, missing = true)` 后 `mkdir -p`，权限 `0700`。
- 已存在且是目录 → 成功（幂等）；已存在但是文件 → `workspace-path-invalid`。

### 5.9 `workspace.write`

```json
{
  "handle": { … },
  "input": {
    "path": "drafts/plan.md",
    "content": "# Plan\n…",
    "expectedHash": "a3f1…（64 hex）"
  }
}
```

**结果**：`{ "hash": "<sha256 of content hex>" }`

- `expectedHash` 语义（**CAS**）：
  - 字段**省略** → 不做并发检查，直接覆盖；
  - `null` → 要求文件**不存在**（创建语义）；已存在则 `workspace-conflict`；
  - 64 位 hex → 要求当前内容摘要**等于**该值；不等 → `workspace-conflict`
    （"文件已被其他操作修改"）；格式非法 → `workspace-forbidden`
    （`/^[a-f0-9]{64}$/`）。
- 写入必须原子：`<target>.<uuid>.tmp`（`0600`，`wx`）→ `rename` → 失败时清理临时文件。
- 自动创建父目录（`0700`）。
- 返回的 `hash` 是**写入内容**的 sha256，不是文件前状态的。

### 5.10 `workspace.execute`

```json
{
  "handle": { … },
  "input": {
    "operationId": "op-1",
    "command": "node",
    "args": ["scripts/render.mjs"],
    "cwd": "runs/9a41…",
    "shell": false
  }
}
```

**结果**：`WorkspaceExecution`

```json
{
  "executionId": "b7e2…（64 hex）",
  "requestId": "req-9",
  "status": "running",
  "createdAt": "2026-11-21T01:25:31.000Z",
  "updatedAt": "2026-11-21T01:25:31.120Z",
  "exitCode": null,
  "signal": null,
  "cursor": 0
}
```

语义：

1. `check(handle)`（要求 `active`）。
2. 参数校验：`operationId` 非空且 ≤ 256；`command` 非空且无 NUL；`args` 若存在必须为字符串数组
   且每个元素无 NUL；`shell` 若存在必须为布尔 → 否则 `workspace-conflict`
   （"命令或操作身份无效"）。
3. `executionId = sha256(JSON.stringify([leaseKey, operationId]))`；
   `digest = sha256(JSON.stringify({command, args ?? [], cwd ?? "runs/<runKey>", shell ?? false}))`。
4. 已有同 `executionId`：
   - `digest` 相同 → 返回既有执行（**幂等**，不重复启动）；
   - `digest` 不同 → `workspace-conflict`（"同一操作身份对应不同命令"）。
5. `cwd` 走 `resolve()`；缺省为 `runs/<runKey>`。
6. **环境隔离**：只透传 `PATH`、`SystemRoot`、`WINDIR`、`COMSPEC`、`TEMP`、`TMP`、`TMPDIR`、
   `LANG`、`LC_ALL`、`PATHEXT`；其余一律不继承（防止把宿主的 token 泄漏给模型命令）。
7. 平台差异：
   - Unix：`detached` 独立进程组，`shell` 由参数决定；退出后向 `-pgid` 补一次 SIGKILL 回收
     继承管道的孙进程，再用进程组枚举确认排空。
   - Windows：经 Job Object（`KILL_ON_JOB_CLOSE`）托管；`command` 不含路径分隔符时按 `PATH` +
     `PATHEXT` 解析；解析不到直接 `failed` + `runtime-missing`。
8. 输出：stdout / stderr 逐块追加到 `workspace-output/<executionId>.jsonl`，每条
   `{cursor, stream, text}`，`fsync` 后推进内存 cursor。写盘失败 → 停止执行并记录
   `保存执行输出失败：…`，绝不静默丢输出。
9. 返回时 `status` 通常为 `running`；终态在 `query` / `stop` 中观察。

`executionId` 与 `operationId` 的关系：**一个 operationId 在同一租约下最多对应一次真实启动**。
重试同一个 operationId 必须拿到同一个 executionId 与同一份输出。

### 5.11 `workspace.query`

```json
{ "handle": { … }, "input": { "executionId": "b7e2…", "after": 12 } }
```

**结果**：

```json
{
  "execution": { "…": "WorkspaceExecution" },
  "events": [ { "cursor": 13, "stream": "stdout", "text": "done\n" } ]
}
```

- 走 `check(handle, allowTerminal = true)` → 终态回合仍可读历史输出。
- 执行不存在，或 `leaseKey(execution.handle) !== leaseKey(handle)` → `execution-not-found`
  （"执行不存在或无权访问"）——**不区分**"不存在"与"无权"，避免枚举。
- `after` 必须为 ≥ 0 的安全整数 → 否则 `workspace-conflict`（"输出游标非法"）。
- 只返回 `cursor > after` 的事件；单次最多 **128** 条，客户端按最后一条 `cursor` 继续拉。
- 读取时遇到半截 JSON 行**立即停止**（崩溃可能留下不完整末尾），**不得**伪造事件；内核的
  `RolloutLog` 会在下次打开时修复截断尾部。

### 5.12 `workspace.stop`

```json
{ "handle": { … }, "executionId": "b7e2…" }
```

**结果**：`WorkspaceExecution`（停止后的视图）

语义：

1. 先 `query` 一次（复用其存在性与归属校验）。
2. 非活动执行 → 等待已登记的完成 Promise（若有）后返回当前视图（幂等）。
3. daemon 重启后内存中无 tracked child → **直接返回当前视图，绝不对未验证的 PID 发信号**
   （PID 可能已被系统复用，误杀是灾难性的）。
4. 活动且有 tracked child：
   - 置 `cancel-requested` 并持久化（写失败只记录 error，不中断停止流程）；
   - Unix：向 `-pid` 发 SIGKILL（不是 SIGTERM——句柄级执行语义是"立刻停"）；
   - Windows：写 `<executionId>.stop` 控制文件，等 `10 s`，超时再 `child.kill()`，
     Job Object 的 `KILL_ON_JOB_CLOSE` 负责孙进程；
   - 等待完成 Promise 后返回视图。

---

## 6. 迁移状态机

```text
                 ┌──────────────┐
   migrate ─────►│ validating   │
                 └──────┬───────┘
                        ▼
                 ┌──────────────┐   busy() 为真（有 harness / active|unknown 租约 /
                 │ waiting-for- │   活动执行）时停留在这里
                 │    idle      │◄──────────────┐
                 └──────┬───────┘               │
                        ▼                       │
                 ┌──────────────┐               │
                 │   copying    │──cancel──────►│
                 └──────┬───────┘               │
                        ▼                       │
                 ┌──────────────┐               │
                 │  verifying   │──cancel──────►│
                 └──────┬───────┘               │
                        ▼                       │
                 ┌──────────────┐               │
                 │  switching   │  （不可取消）  │
                 └──┬────────┬──┘               │
                    │        │                  │
             成功   ▼        ▼  失败            │
              ┌──────────┐  ┌────────┐          │
              │completed │  │ failed │          │
              └────┬─────┘  └────────┘          │
                   ▼                            │
             cleanupSource（cleanupPending）
```

### 6.1 staging + sha256 原子切根

1. **staging 目录**：`<target>/.woohaa-migrate-<installation>-<sha256(operationId)>`，
   内含 `.woohaa-migration.json`（`{installation, operationId}`，`0600`）。
   - 已存在且归属标记不匹配 → `workspace-conflict`（"目标含归属不明的迁移暂存目录"），
     保留现场，**不删**。
2. **基线清单**：对每个 `directoryKey` 递归 `walk`，文件记 `sha256`，目录记 `"directory"`
   （键形如 `key/sub/`）。任何符号链接或特殊文件 → `workspace-path-invalid`，迁移停止。
3. **复制**：`cp -r --errorOnExist --force=false` 逐 `directoryKey` 复制到 staging。
   每个 key 复制前检查取消信号。
4. **校验**：复制后重新算 staging 与源两份清单，三者（before / copied / after）必须**完全一致**
   → 否则 `workspace-conflict`（"复制校验失败或源文件被外部修改"）。
5. **落盘**：`flushTree(staging)` 对每个文件 `fsync`（Windows 只对文件，不对目录）。
6. **切根**：逐 key：
   - 目标已存在 → `workspace-conflict`（"目标目录在迁移时出现冲突"）；
   - 记录 `{dev, ino}` → **先把 key 推入 `published` 并持久化** → 再 `rename`。
     顺序不能反：崩溃在 rename 与 persist 之间时，恢复逻辑靠 `published` 才知道"这个 key 可能
     已经搬过去了"。
   - `flushDirectory` staging / target / `dirname(target)`（Windows 跳过）。
7. **提交**：`rootPath = target`、`rootRevision++`、`generation++`、`phase = completed`、
   `cleanupPending = true`，持久化。
   - 持久化失败时读回磁盘：若磁盘的 `rootPath` / `rootRevision` 已是新值，说明已提交，继续；
     否则回滚内存并抛错（`phase = switching`）。
8. **清理源**：逐 key 校验源清单仍等于 `before` → 删除源目录；被外部修改则保留并记录
   `"旧副本被外部修改，已保留；当前生效位置仍为新目录"`。

### 6.2 中断恢复（`recoverMigration`）

启动时若存在非终态迁移：

| 磁盘状态 | 恢复动作 |
| --- | --- |
| `rootPath === target` | `phase = completed`，`cleanupPending = true`（切根已完成，只差清理） |
| `phase ∈ {copying, verifying, switching, recovering}` | `rollbackPublished()` → `phase = waiting-for-idle` |
| rollback 失败 | `phase = failed`，记录 error |

`rollbackPublished()` 的安全约束（防止误删用户数据）：

- 只处理 `plan.published` 中的 key；
- 目标必须存在，且 `dev` / `ino` 与记录一致、非符号链接 → 否则 `workspace-conflict`
  （"目标副本归属无法证明"）；
- 目标的当前清单必须等于 `plan.inventory` 的对应子集 → 否则 `workspace-conflict`
  （"未提交的目标副本已被外部修改"）；
- 全部通过才 `rm -rf`，然后清空 `published`。

### 6.3 `protectedPaths`

`migrate` 必须拒绝与以下任一"互相包含"的目标：

1. daemon 的 `stateDir`（运行时状态、SQLite、rollout、日志）；
2. 宿主通过 `canvasWorkspaceProtectedPaths` 显式传入的路径（应用数据目录、用户主目录关键子目录、
   媒体库根等）。

判定用**双向包含**：`inside(protected, target) || inside(target, protected)`。只判单向会漏掉
"把整个应用数据目录搬进 workspace"这种反向嵌套。

### 6.4 `unknown` 阻断迁移与清理

`busy()` 的定义（决定 `waiting-for-idle` 能否推进）：

```text
busy = 任意 harnessRunning（内存计数 > 0）
     ∨ 任意租约 status ∈ {active, unknown}
     ∨ 任意执行 status ∈ {queued, running, cancel-requested, unknown}
```

因此只要存在一个 `unknown` 租约或 `unknown` 执行，迁移会**永久停在 `waiting-for-idle`**，
`clean` 也会保留对应 run。这是刻意的：`unknown` 意味着"可能有进程还在写这个目录"，
此时搬目录或删目录会同时破坏源与目标。

解除方式只有三种（都必须由人/宿主显式决定）：

1. 用户核对任务状态后，通过 `settle { outcome: "terminal" }` 结算；
2. 用户取消本次迁移（`cancelMigration`）；
3. 用户显式 `workspace.cancel` 该租约（会尝试停止执行）。

---

## 7. 非桌面门禁与不可用

| 场景 | 返回 |
| --- | --- |
| 宿主未传 `canvasWorkspaceRoot`（Web / 非桌面） | `-32002` / `workspace-unavailable`，**所有** 19 个方法 |
| 持久状态文件损坏（字段/版本/哈希不符） | `-32002` / `workspace-unavailable`，保留原文件等待恢复 |
| 根目录被删除或 realpath 变化 | `-32002` / `workspace-unavailable` |
| 画布目录被替换为符号链接 | `-32003` / `workspace-path-invalid` |
| daemon 正在停止 | `-32002` / `workspace-unavailable`（`acquire` 显式检查 `stopped`） |

"持久状态损坏"的判定包括：`version !== 1`、`rootPath` 非绝对路径、`rootRevision` / `generation`
非正安全整数、`directories`/`leases`/`executions`/`migrations` 非对象、任一 `directoryKey` 与其
`owner/canvasId` 的哈希不符、任一 handle 无法严格解码或与 key 不符、任一执行/迁移字段越界。
**任一不符就整体拒绝加载**，绝不做"尽力修复"——半信半疑地加载一个损坏账本，会导致删错目录。

---

## 8. 错误码映射

| 字符串码 | 数值 | `workspace.*` 中的典型触发 |
| --- | --- | --- |
| `workspace-unavailable` | -32002 | 非桌面门禁、根不可用、状态损坏、daemon 停止中、harness 未确认退出 |
| `workspace-forbidden` | -32003 | 句柄格式/字段不符、租约不匹配、终态回合被重新授权、参数走私（多余字段） |
| `workspace-conflict` | -32003 | 目录归属冲突、幂等 digest 冲突、CAS 失败、目标已存在、迁移输入冲突 |
| `workspace-stale` | -32007 | `handle.generation` 落后于当前 generation |
| `workspace-migrating` | -32008 | 迁移进行中调用 `acquire` / `clean` |
| `workspace-path-invalid` | -32006 | 越界路径、绝对路径、`..`、NUL、符号链接、`.woohaa*` 前缀、根被链接替换 |
| `workspace-io-failed` | -32009 | 文件超限（4 MiB / 64 MiB）、IO 失败、非普通文件 |
| `execution-not-found` | -32005 | `query` / `stop` 的执行不存在或不属于该租约 |
| `runtime-missing` | -32009 | `execute` 解析不到命令或引擎 |

---

## 9. 安全不变量（不可协商）

1. **路径只在画布根之内**：任何用户可控路径都必须经 `resolve()`；绝对路径、盘符、`..`、NUL、
   `\`、`:`、符号链接、`.woohaa*` 前缀全部拒绝。
2. **句柄即授权**：句柄的每个字段都必须与租约记录逐字段相等；多一个字段就拒绝。
3. **绝对路径不落画布**：`location` 的结果只给本机宿主，绝不写入 Y.Doc / 节点 / 广播数据。
4. **环境不继承**：`execute` 只透传白名单环境变量，绝不继承宿主凭据。
5. **PID 不可信**：daemon 重启后绝不对未验证的 PID 发信号。
6. **释放≠退出**：harness 未确认退出前，租约不能进 `terminal`。
7. **`unknown` 是最安全的状态**：宁可阻断迁移/清理并让用户确认，也不猜一个终态。
8. **不自动重跑**：`execute` 的幂等只在 `digest` 相同时复用；`interrupted` / `unknown` 不会自动
   重新执行。
9. **迁移只信磁盘**：切根成功的唯一证据是磁盘上的 `rootPath`；内存状态与磁盘不一致时以磁盘为准。
10. **删除前先证明归属**：rollback / cleanup 都必须校验 `{dev, ino}` 与清单摘要，证明"这确实是
    我复制的那份"才删。

---

## 10. 合规清单

- [ ] 19 个方法全部实现，且方法名大小写与本文档一致（`cancelMigration`、`assetBytes` 为驼峰）。
- [ ] 参数严格解码：多余字段 → `workspace-forbidden`；长度上限与 NUL 检查齐全。
- [ ] `directoryKey` / `runKey` 均由 sha256 派生，不含用户可控字符。
- [ ] 目录布局含 `AGENTS.md`、`.woohaa3/manifest.json`、`.woohaa3/bin/woohaa3-canvas`
      （Windows 另有 `woohaa3-canvas.cmd`）、`runs/<runKey>/{drafts,media-staging}`、`shared/`。
- [ ] manifest 冻结字段不一致时拒绝写入（`FrozenManifestMismatch`）。
- [ ] harness 占用持久保持：`release` 不因调用方意愿提前进入 `terminal`。
- [ ] `unknown` 租约/执行阻断 `migrate` 与 `clean`，并在 `settings()` 中给出可行动 error。
- [ ] 迁移走 staging + sha256 三份清单校验 + `published` 先持久化再 rename + 落盘 fsync。
- [ ] `protectedPaths` 与 `stateDir` 做双向包含检查。
- [ ] 切根后 `rootRevision` 与 `generation` 同步 +1，旧句柄变 `workspace-stale`。
- [ ] `execute` 环境白名单、`operationId` 幂等 digest、输出 journal 与 128 条分页。
- [ ] 非桌面宿主所有 `workspace.*` 返回 `workspace-unavailable`。
