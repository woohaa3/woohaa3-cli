# Host Bridge 线协议 v1（daemon → 宿主回调）

状态：**正式真源（normative）**。本文档定义 `woohaa3-cli` daemon 在执行回合期间**反向回调宿主**
的本机协议：端点、认证、租约签名、跨宿主重启重建、方法白名单，以及
`woohaa3-cli canvas context|resource|operation` 的转发链路。

正向 RPC（宿主 → daemon）见 [`rpc-v1.md`](./rpc-v1.md)；`workspace.*` 见
[`workspace-v1.md`](./workspace-v1.md)。

---

## 0. 为什么需要反向通道

daemon 里的执行器**没有**宿主的：

- 模型连接配置与凭据（`connection.credential`）；
- 工具授权（`tools.issue` / `tools.revoke`）；
- 画布权威状态（Y.Doc，`canvas.read`）；
- 媒体库（`media.read`）；
- OAuth 访问令牌（`oauth.access-token`）；
- 扩展业务回调（`extension.call`）。

这些资源**不能**下放到 daemon：一旦下放，就会出现"两个权威"、"凭据落盘"、"canvas 状态分裂"。
因此 daemon 在回合期间通过一条**只监听本机、带 token、方法白名单固定**的回调通道向宿主请求，
宿主保留全部权威与秘密。

**核心不变量**：画布权威状态（Y.Doc、`TurnAuthority`、MCP 工具 grant、OAuth 临时令牌）**永不**离开宿主进程；
workspace 目录里只允许出现派生的、非权威的文件。Provider API Key 与服务连接配置已按 [`credentials-v1.md`](./credentials-v1.md) 统一收归 `woohaa3-cli` 加密金库管理，`connection.credential` 仅保留给尚未迁完的历史兼容路径。

---

## 1. 端点

| 平台 | 端点 |
| --- | --- |
| Linux / macOS | `<socketDir>/host-bridge.sock`（通常与 daemon 端点同目录） |
| Windows | `\\.\pipe\woohaa-host-bridge-<workspaceKey>` |

- `socketDir` 由宿主决定（一般等于 daemon 的 `<state>/runtime/`）；`host-bridge.sock` 权限 `0600`。
- Windows 下 `runtimeDir` **不能**由 `dirname(socketPath)` 推导（`\\.\pipe\` 是 IPC 命名空间），
  必须显式提供真实目录（默认 `<tmp>/woohaa-host-bridge`）。
- 同一 workspace 只允许一个 bridge 实例；启动前删除陈旧 socket 文件（仅 Unix）。
- 端点变更（升级导致路径调整）时**重新签发身份**，但 `token` / `key` 尽量保留。

---

## 2. 传输

与正向 RPC 相同的 **JSONL**：一帧一行 JSON + `\n`，容忍 `\r\n`，空行忽略，单帧上限 8 MiB。

**信封是精简版**（不完整实现 JSON-RPC 2.0，刻意如此——bridge 只需 one-shot 回调）：

请求：

```json
{
  "id": 1,
  "token": "…",
  "workspaceKey": "…",
  "method": "extension.call",
  "params": { "leaseId": "hl1.…", "method": "oauth.access-token", "params": {} }
}
```

成功响应：

```json
{ "id": 1, "ok": true, "result": { "…": "…" } }
```

失败响应：

```json
{ "id": 1, "ok": false, "error": "本轮无权调用宿主方法：tools.issue", "code": "host-method-not-allowed" }
```

| 字段 | 说明 |
| --- | --- |
| `id` | 数字；响应原样回传 |
| `ok` | 布尔；`true` 必有 `result`，`false` 必有 `error` |
| `error` | 面向人的消息（可本地化） |
| `code` | **稳定**的领域错误码（见 §6）。缺失表示纯通道/未知错误 |

> 与正向 RPC 的差异：bridge 用 `ok` 布尔而非 `error` 对象，且 `code` 是**顶层字符串**。
> 这是历史包袱，v1 保持稳定；调用方**必须**优先按 `code` 分支，缺失时再退回通道错误。
> 服务端必须把 `code` 跨进程保留——只保留 `message` 会让调用方退化成"目标准备失败"这类
> 无法行动的通用文案。

`params` 必须是对象；非对象按 `{}` 处理（bridge 不做严格参数 schema 校验，由各方法自己校验）。

---

## 3. 认证

### 3.1 通道认证（每个请求）

```text
request.token        === identity.token        （常量时间比较）
request.workspaceKey === options.workspaceKey  （完全相等）
```

不匹配 → `ok: false`，`error: "Host bridge 身份校验失败"`，**不**附带任何业务信息。
与 daemon 侧一致：不区分"token 错"与"workspace 错"，不杀对方进程。

### 3.2 回合授权（`hl1` lease）

`hl1` 是**对回合授权声明（claims）的 HMAC-SHA256 签名**，不是进程内 Map 的随机 id。
它让"新宿主"能在完全不知道旧宿主内存状态的情况下验证并重建授权。

**载荷（claims）**：

```json
{
  "v": 1,
  "turnId": "turn-1",
  "requestId": "req-9",
  "owner": "acct_1",
  "methods": ["oauth.access-token", "oauth.tool-grant"],
  "exp": 1763688331000
}
```

| 字段 | 类型 | 语义 |
| --- | --- | --- |
| `v` | `1` | 载荷版本，必须为 1 |
| `turnId` | string | 回合 id（可能是执行器派生的稳定键，见 §3.3） |
| `requestId` | string | 请求 id，用于回退到同一份持久授权 |
| `owner` | string | 主体 |
| `methods` | string[] | 本轮允许调用的方法白名单；空数组表示"沿用 authority 的 `hostMethods`" |
| `exp` | number | epoch ms；`0` 表示沿用回合边界（由 authority 的 `expiresAt` / `revokedAt` 兜底） |

**编码**：

```text
payload   = base64url(JSON.stringify(claims))
signature = base64url(HMAC-SHA256(key, payload))
leaseId   = "hl1." + payload + "." + signature
```

`key` 为 64 位小写 hex 的随机密钥（两个 UUID 去横线拼接），持久化在 `host-bridge.json`。

**验证顺序**（任一步失败即拒绝，且**在调用处理器之前**）：

1. 按 `.` 切成三段；`version !== "hl1"` 或缺 `payload` / `signature` → `host-lease-malformed-lease`。
2. 用 `key` 重算签名，长度不等或 `timingSafeEqual` 失败 → `host-lease-invalid-signature`。
3. base64url 解码 + JSON 解析失败 → `host-lease-malformed-lease`。
4. `claims.v !== 1`，或 `turnId` / `owner` 非字符串，或 `methods` 非数组 → `host-lease-malformed-lease`。
5. `claims.exp > 0 && claims.exp <= now` → `host-lease-expired-lease`。
6. 查 authority（见 §3.4）：缺失 → `host-turn-authority-missing`；
   `owner` / `requestId` 不一致 → `host-turn-authority-mismatch`；
   `revokedAt` 非空 → `host-turn-authority-revoked`；
   `expiresAt` 已过 → `host-turn-authority-expired`。
7. 方法白名单：`claims.methods`（非空时）与 `authority.hostMethods`（非空时）都必须包含目标方法，
   否则 `host-method-not-allowed`。

### 3.3 两种 turnId

| 来源 | 形式 |
| --- | --- |
| 会话账本（权威） | `turn-…`（宿主生成） |
| 执行器派生 | `sha256([owner, requestId])` 或 `sha256([extensionId, executor, owner, requestId])` |

因为两种都在用，bridge 提供**双查**：

```text
authorityOf(claims) = authorityFor(claims.turnId)
                   ?? authorityByRequest(claims.owner, claims.requestId)
                   ?? null
```

且记账（`byTurn` 映射、`leaseRecorder`）统一使用 `canonicalTurnId(claims)`——即 authority 里的
`turnId`，而不是执行器派生键。这样同一回合的两次回调不会被记成两个回合。

### 3.4 `TurnAuthority`

宿主账本（`agent_conversation_turns`）里的回合授权，bridge 只读取其中的最小只读形状：

```json
{
  "turnId": "turn-1",
  "requestId": "req-9",
  "owner": "acct_1",
  "canvasId": "cv_2",
  "hostMethods": ["canvas.read", "media.read", "tools.issue"],
  "toolScope": ["canvas.read"],
  "configRevision": 7,
  "credentialEpoch": 3,
  "expiresAt": 1763688331000,
  "revokedAt": null
}
```

- `hostMethods` 是**持久**白名单；`claims.methods` 是**本轮**白名单。两者取交集约束。
- `revokedAt` 一旦非空，该回合的所有后续回调永久拒绝（连 `canvas.read` 也不行）。
- 凭据类方法额外受 `credentialEpoch` 约束：epoch 变化意味着连接配置已变，旧回合不得再取凭据。

---

## 4. 跨宿主重启持久化

### 4.1 `host-bridge.json`

```json
{
  "schemaVersion": 1,
  "token": "…",
  "key": "（64 hex）",
  "socketPath": "/…/host-bridge.sock"
}
```

- 位置：`runtimeDir/host-bridge.json`，目录 `0700`、文件 `0600`，原子写
  （`.tmp` → `chmod` → `rename` → `chmod`）。
- 读取时校验：`schemaVersion === 1`、三字段均为字符串、**`socketPath` 与当前端点相同**。
  端点不同则丢弃旧身份、重新签发（但 `token` / `key` 仍尽量复用）。
- 为什么必须持久化：**旧 daemon 仍持有上一宿主进程签发的 `token` 与 `key`**。宿主重启后若换新
  token/key，所有在途回合的 `hl1` 都会验签失败，只能全部判死——这会丢掉本来可以接管的回合。

### 4.2 重建流程

```text
新宿主启动
  │ read host-bridge.json（校验 schemaVersion / socketPath）
  │ 复用 token + key；bind 新端点；chmod 0600
  │ setTurnAuthority(reader)             // 按 turnId 读
  │ setTurnAuthorityByRequest(reader)    // 按 (owner, requestId) 读
  │ setAdoptionHandler(onAdopt)          // 按 turnId 重建处理器
  │ setLeaseRecorder(recorder)           // 记录通道声明的白名单
  ▼
旧 daemon 带旧 leaseId 回调
  │ dispatch: token/workspaceKey 校验通过
  │ extension.call → calls.get(leaseId) 未命中（新进程没有内存闭包）
  │ verifyHostLease → claims 有效
  │ authorityOf(claims) → 命中持久授权
  │ canonicalTurnId → onAdopt(turnId) → 宿主重建该回合处理器
  │ byTurn.get(turnId) → 执行 → 返回结果
```

### 4.3 同宿主快路径 vs 接管慢路径

`extension.call` 的分派是两段式：

1. **同宿主快路径**：`calls.get(leaseId)` 命中 → 说明是本进程签发的闭包，仍**先**校验签名
   （`leaseId` 以 `hl1.` 开头时），防止伪造 id 绕过授权；然后直接执行处理器。
   处理器自己会再做一次权限检查（纵深防御）。
2. **接管慢路径**：未命中 → 完整验签 → 查 authority → `onAdopt(turnId)` → `byTurn` 取重建的
   处理器。`onAdopt` 返回 `false` 或 `byTurn` 无处理器 → `host-lease-adopt-failed`。
   宿主尚未装配 authority / onAdopt → `host-lease-unavailable`（"请稍后重试"，可重试）。

> `host-lease-unavailable` 是**可重试**的时序错误；`host-lease-adopt-failed` 是不可重试的终态错误。
> 调用方必须区别对待，否则会在宿主启动竞态里把可恢复的回合误判为失败。

---

## 5. 方法

### 5.1 方法总览

| 方法 | 需要 lease | 说明 |
| --- | --- | --- |
| `extension.call` | 是（`params.leaseId`） | 通用扩展回调入口，二次分派到白名单方法 |
| `tools.issue` | 是（由 authority 约束） | 签发工具授权 |
| `tools.revoke` | 是 | 撤销工具授权 |
| `tools.authorize` | 是 | 校验/查询工具授权 |
| `canvas.read` | 是 | 读取画布权威快照 |
| `media.read` | 是 | 读取媒体字节 |
| `oauth.access-token` | 是（通常经 `extension.call`） | 取短期 OAuth 访问令牌 |
| `oauth.tool-grant` | 是（通常经 `extension.call`） | 取 MCP 工具 grant token |
| `connection.credential` | 是 | 取模型连接凭据 |
| `connection.native.get` / `connection.native.set` | 是 | 读写原生连接状态（非秘密） |
| `connection.probe` / `connection.status` | 是 | 探测连接可用性 |
| `authoring.read` | 是 | 读取创作侧只读数据（模型/节点描述符） |

**`extension.call` 是唯一的多路入口**：`oauth.*`、`connection.*`、`authoring.read` 等扩展方法
必须经 `extension.call` 二次分派（`params.method` 指定真实方法），因为它们的方法白名单是**按
回合**由扩展声明的，不是 bridge 的固定开关。

### 5.2 `extension.call`

```json
{
  "id": 1, "token": "…", "workspaceKey": "…",
  "method": "extension.call",
  "params": {
    "leaseId": "hl1.…",
    "method": "oauth.access-token",
    "params": { "ownerId": "acct_1" }
  }
}
```

**结果**：被调方法的原始返回值（`string` / `object` / `undefined`）。

失败码：`host-lease-*`、`host-turn-authority-*`、`host-method-not-allowed`、
`host-lease-unavailable`、`host-lease-adopt-failed`、`host-unknown-method`。

### 5.3 `tools.issue`

```json
{ "params": { "workId": "…", "subject": "acct_1", "tool": "bash", "scope": ["…"], "leaseId": "hl1.…" } }
```

**结果**：宿主工具授权对象（由 `ApplicationToolDelegationFacade.issue` 决定形状）。

### 5.4 `tools.revoke`

```json
{ "params": { "workId": "work-1", "subject": "acct_1" } }
```

**结果**：`{ "revoked": true }`（幂等；不存在的 workId 也返回成功）。

### 5.5 `canvas.read`

```json
{ "params": { "subject": "acct_1", "canvasId": "cv_2" } }
```

**结果**：`ServerCanvas`（画布权威快照的**只读投影**）。

- 这是"只读"接口：bridge 不提供 `canvas.write`。任何写操作必须由宿主在 `extension.call` 的
  处理器里显式执行，并沿用宿主自己的权限模型。
- 路径越界、canvas 不属于 subject → 宿主侧拒绝，`code` 由宿主给出。

### 5.6 `media.read`

```json
{ "params": { "storageKey": "media/ab/cd.png", "canvasId": "cv_2" } }
```

**结果**：`{ "bytes": "<base64>", "contentType": "image/png" }`

- `bytes` 一律 base64（JSONL 不能承载裸二进制）。
- `storageKey` 是存储键，不是绝对路径；bridge 不解析文件系统路径，避免把宿主路径语义泄漏进 daemon。

### 5.7 `oauth.*` / `connection.*` / `authoring.read`（经 `extension.call`）

| 方法 | 参数 | 结果 | 约束 |
| --- | --- | --- | --- |
| `oauth.access-token` | `{ ownerId? }` | `string`（短期访问令牌） | 只在回合内存中存在，**零落盘** |
| `oauth.tool-grant` | `{}` | `string \| undefined`（MCP grant） | `noTools` 时为 `undefined` |
| `connection.credential` | `{ connectionId }` | `{ apiKey, baseUrl, model, ... }` | 受 `credentialEpoch` 约束；不得写入 rollout |
| `connection.native.get` | `{ connectionId, key }` | `unknown` | 只读；非秘密 |
| `connection.native.set` | `{ connectionId, key, value }` | `{ ok: true }` | 宿主侧做 schema 校验；不得写秘密 |
| `connection.probe` | `{ connectionId }` | `{ ok, latencyMs?, error? }` | 允许失败，不得抛凭据 |
| `connection.status` | `{ connectionId }` | `{ status, updatedAt }` | 只读 |
| `authoring.read` | `{ canvasId, kind }` | 结构化只读数据 | 只读 |

**凭据纪律**（硬约束）：

- `oauth.access-token` / `oauth.tool-grant` / `connection.credential` 的返回只允许存在于
  回合内存环境变量或 HTTP header 中；
- **禁止**写入 `state.sqlite`、rollout JSONL、`.woohaa3/manifest.json`、`host-bridge.json`、
  日志或错误消息；
- 所有输出事件必须经 `Redactor` 脱敏后再写 rollout；
- 错误消息中不得回显 token 前缀/后缀（连"sk-…abc"都不行）。

---

## 6. 错误码

| 字符串码 | 可重试 | 含义 |
| --- | --- | --- |
| `host-lease-malformed-lease` | 否 | lease 格式/载荷字段非法 |
| `host-lease-invalid-signature` | 否 | 签名无效（可能来自已被替换的执行器实例） |
| `host-lease-expired-lease` | 否 | lease 自身过期 |
| `host-turn-authority-missing` | 否 | 宿主账本无该回合授权（回合已结束或来自旧宿主） |
| `host-turn-authority-mismatch` | 否 | 授权与提交身份不一致 |
| `host-turn-authority-revoked` | 否 | 授权已撤销 |
| `host-turn-authority-expired` | 否 | 授权已过期 |
| `host-method-not-allowed` | 否 | 方法不在白名单 |
| `host-lease-unavailable` | **是** | 宿主尚未准备好 authority / onAdopt（启动竞态） |
| `host-lease-adopt-failed` | 否 | 无法在当前宿主重建处理器 |
| `host-unknown-method` | 否 | 未知方法 |
| `bridge-unauthorized` | 否 | 通道 token / workspaceKey 不匹配 |

规则：新错误码只能追加；`code` 缺失时调用方必须按"通道错误"处理，**不得**假定为业务失败。

---

## 7. `woohaa3-cli canvas` 转发链

### 7.1 链路

```text
模型 / 脚本
   │ 调用 .woohaa3/bin/woohaa3-canvas <group> <action> …
   ▼
wrapper（注入 WOOHAA3_TURN_SOCKET / MANIFEST / OWNER / CANVAS_ID / RUN_KEY / TOOL_SCOPE / GENERATION）
   ▼
woohaa3-cli canvas context|resource|operation
   │ 读 WOOHAA3_TURN_SOCKET（per-turn socket），据此定位 daemon
   ▼
woohaa3-cli daemon
   │ 校验 turn 归属与 tool_scope
   ▼
Host Bridge（host-bridge.sock / \\.\pipe\woohaa-host-bridge-<workspaceKey>）
   ▼
宿主 canvas-service（/internal/v2/agent-canvas/*）
     mcp-service   （/mcp/model-canvas）
     media-service （/internal/v1/media/*）
```

### 7.2 per-turn socket

- daemon 在 `turn.run` 时为本回合生成独立 socket，并通过 `WorkspaceRunSpec.turn_socket` 写入
  manifest 的 `turn_socket` 字段，再由 wrapper 导出为 `WOOHAA3_TURN_SOCKET`。
- 该变量可能为空串（未启用 per-turn socket 时）：此时 `canvas` 子命令必须走离线语义，
  返回 `canvas-offline`，而不是静默连接主 daemon 端点。
- `canvas` **不得**读取 `WOOHAA3_AGENT_RUNTIME_SOCKET` 等宿主环境作为后备——那会绕过回合绑定。

### 7.3 子命令与现阶段的离线语义

| 子命令 | 语义 | 权威归属 |
| --- | --- | --- |
| `canvas context` | 返回本 run 的冻结上下文（manifest 内容） | manifest（只读副本） |
| `canvas resource [path]` | 读写授权范围内的资源 | 宿主 canvas-service |
| `canvas operation <name> [params]` | 执行受控操作 | 宿主 mcp-service / canvas-service |

当前 `direct_canvas` 在**没有可路由的 daemon 转发**时，只读 `WOOHAA3_MANIFEST`（或
`WOOHAA3_CANVAS_MANIFEST`）并返回：

```json
{ "ok": true, "manifest": { "…": "manifest.json 原文" } }
```

或

```json
{ "ok": false, "error": { "code": "canvas_offline", "message": "canvas host manifest is unavailable" } }
```

`invalid_manifest`（manifest 存在但解析失败）与 `canvas_offline`（manifest 不存在）必须区分，
否则用户无法判断"路径错"还是"内容坏"。

### 7.4 转发约束（硬性）

1. **权威状态绝不落入 workspace**：`canvas.read` / `canvas.resource` 的结果只能作为**当次调用的
   返回值**返回给模型；不得写入 `shared/`、`runs/<runKey>/` 或任何 workspace 文件作为"缓存副本"。
   一旦写入，就会产生第二份可被模型修改的"权威"，破坏单一事实来源。
2. **写操作只能走宿主**：`canvas operation` 的写语义由宿主的 `/internal/v2/agent-canvas/*` /
   `/mcp/model-canvas` 执行并做权限校验；daemon 不得直接改 Y.Doc。
3. **tool_scope 是唯一授权**：`canvas` 的每次转发都必须校验 manifest 里冻结的 `tool_scope`；
   "能连上"不等于"被授权"（发现 ≠ 授权）。
4. **不绕过 bridge**：`canvas` 不允许直连宿主 HTTP 端口（`127.0.0.1:<port>`），只能经 daemon →
   bridge。直连会绕过 `hl1` 授权与 `TurnAuthority`。
5. **失败要可行动**：桥不可用 → `host-lease-unavailable`；授权不足 → `host-method-not-allowed`；
   宿主未注册该方法 → `host-unknown-method`。不得统一成"canvas 调用失败"。

---

## 8. 生命周期

| 事件 | 行为 |
| --- | --- |
| 宿主启动 | 读/签发 `host-bridge.json` → 清理陈旧 socket（Unix）→ listen → `chmod 0600` → 装配 reader/onAdopt |
| 宿主热重载 | 只重建 bridge 与 authority 读取器，**token/key 保持不变**，端点重绑 |
| 回合开始 | `registerCall(handler, claims)` → 生成 `hl1` leaseId → 通过 `turn.run.host` 下发给 daemon |
| 回合结束 | `release()`：删 `calls[leaseId]`；若 `byTurn[turnId]` 仍指向同一 handler 也删除 |
| 回合接管 | `onAdopt(turnId)` 重建 handler 并写入 `byTurn` |
| 宿主关闭 | `close()`：清空 `calls` / `byTurn`（内存闭包失效，但持久授权保留）→ 关服务器 → 删 socket |

**注意**：`close()` **不删除** `host-bridge.json`。删除它等于让下一次宿主启动换新 key，
所有在途 daemon 的 `hl1` 立即失效——这是"优雅关闭不应该惩罚在途回合"的直接体现。

---

## 9. 安全不变量

1. 只监听本机（UDS / Named Pipe），**不**监听 TCP，**不**暴露 HTTP。
2. 每个请求都校验 `token` + `workspaceKey`，失败统一文案。
3. `hl1` 必须 HMAC 验签 + 常量时间比较；**先验签，再碰处理器**。
4. 授权检查必须在**调用处理器之前**完成；处理器内部的二次检查是纵深防御，不是替代。
5. 端点 socket 文件 `0600`，身份文件 `0600`，运行时目录 `0700`。
6. `host-bridge.json` 跨重启复用，`close()` 不删。
7. 凭据只在内存与子进程 env / header 中存在，零落盘、零日志、零 rollout。
8. `canvas` 只经 daemon → bridge 转发，不直连宿主端口，不把权威状态写进 workspace。
9. `host-lease-unavailable` 可重试、`host-lease-adopt-failed` 不可重试——不可混淆。

---

## 10. 合规清单

- [ ] Unix 端点 `<socketDir>/host-bridge.sock`（`0600`）；Windows
      `\\.\pipe\woohaa-host-bridge-<workspaceKey>`，且 `runtimeDir` 显式提供。
- [ ] JSONL 帧、8 MiB 上限、空行忽略、`ok`/`error`/`code` 三字段语义。
- [ ] `token` + `workspaceKey` 每请求校验，失败不泄漏信息。
- [ ] `hl1` = `base64url(claims)` + HMAC-SHA256，验证顺序含 `v`/字段/过期/白名单。
- [ ] `TurnAuthority` 双查（by turnId + by (owner, requestId)），记账用 canonicalTurnId。
- [ ] `host-bridge.json`（`schemaVersion: 1`）跨宿主重启复用；`socketPath` 变更才重签。
- [ ] `extension.call` 快路径先验签；慢路径 `onAdopt` 重建后可服务旧 lease。
- [ ] 方法集合覆盖 `extension.call` / `tools.issue` / `tools.revoke` / `canvas.read` /
      `media.read` 与 `oauth.*` / `connection.*` / `authoring.read` 扩展回调。
- [ ] `canvas context|resource|operation` 经 `WOOHAA3_TURN_SOCKET` → daemon → bridge 转发；
      空 socket 时返回 `canvas-offline`。
- [ ] 权威状态（Y.Doc / TurnAuthority / 凭据 / grant）不落入 workspace。
- [ ] 凭据零落盘：不进 SQLite、rollout、manifest、日志、错误消息。
