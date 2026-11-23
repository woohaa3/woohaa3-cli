# `woohaa3-provider-v1` 插件协议 v1

状态：**正式真源（normative）**。本文档定义进程外 provider 插件的**发现规则**、**stdio JSONL
协议**、**artifact ref 契约**与**错误分类**，与
`crates/woohaa3-protocol/src/provider.rs`、`crates/woohaa3-provider-host/src/lib.rs` 对齐。

协议标识常量：`PROVIDER_PROTOCOL_V1 = "woohaa3-provider-v1"`。

传输层帧格式与错误码数值见 [`rpc-v1.md`](./rpc-v1.md)；本文只补充 provider 专属部分。

---

## 0. 定位

provider 插件是**独立进程**，通过 JSON-RPC 2.0 over stdio 向 `woohaa3-cli` 暴露生成能力
（图片 / 视频 / 音频 / 文本等）。它与 Agent 执行链**完全解耦**：

- 插件不做工具调用循环、不接触画布权威状态、不持有宿主凭据；
- CLI 只负责"发现 → 拉起 → 握手 → 提交 → 轮询 → 取消"；
- 一次生成任务的生命周期由 `turn_id` 标识，产物以 `ProviderArtifactRef` 引用。

**所有结构对未知字段宽容**（不使用 `deny_unknown_fields`），以便主仓与插件独立演进小版本。

---

## 1. 插件发现

### 1.1 扫描根

```text
scan_provider_plugins(roots: &[PathBuf]) -> Vec<ProviderPluginDescriptor>
```

- 对每个 root，**只扫直接子目录**（不递归）。
- 跳过：文件名以 `.` 开头的目录、非目录项、没有 `extension.json` 的目录、以及
  `extension.json` 中**没有** `providerPlugin` 字段的目录（普通扩展直接忽略）。
- `extension.json` 解析失败 → 硬错误（`InvalidExtension`），不跳过——静默跳过会让"插件消失"
  变成无声故障。

### 1.2 `extension.json` 中的 `providerPlugin`

```json
{
  "schemaVersion": 1,
  "extensionId": "mock-provider",
  "version": "0.1.0",
  "displayName": "Mock Provider",
  "providerPlugin": {
    "protocol": "woohaa3-provider-v1",
    "runtime": "node",
    "entry": "./provider-plugin.mjs",
    "configPrefix": "providers.mock"
  }
}
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `providerPlugin.protocol` | 是 | 必须等于 `woohaa3-provider-v1`；否则该目录被**跳过**（不是错误） |
| `providerPlugin.runtime` | 是 | `node` \| `native` \| `python`；未知值 → `InvalidProviderPlugin` |
| `providerPlugin.entry` | 是 | 相对扩展目录的入口路径 |
| `providerPlugin.configPrefix` | 否 | 配置键前缀，供宿主设置页分组（缺省空串） |
| `extension.json.id` / `name` | 否 | 插件标识；`id` 优先，其次 `name`，最后退回目录名 |
| `extension.json.version` | 否 | 插件版本；缺省 `0.0.0` |

**注意**：扩展清单顶层字段是 `id` / `name`（不是 `extensionId`），与主仓 extension.json 约定一致。
上面示例里的 `extensionId` 仅作人类可读冗余，解析时不使用。

### 1.3 入口解析与路径安全

```text
extension_dir = canonicalize(child_path)
relative_entry = Path::new(entry)
拒绝：relative_entry.is_absolute()
拒绝：path_escapes_extension(relative_entry)   // 任何 Component::ParentDir 使深度归零、
                                                // 或出现 RootDir / Prefix
candidate = extension_dir.join(relative_entry)
entry     = canonicalize(candidate)            // NotFound → MissingEntry
拒绝：!entry.starts_with(extension_dir)        // canonicalize 后的逃逸（符号链接）
拒绝：!entry.is_file()                         // 目录 / 特殊文件
```

`path_escapes_extension` 用**深度计数**而非字符串匹配：`a/../b` 合法（深度回到 0 再进 `b`），
`../a` 非法，`/a` 非法，`C:\a` 非法。canonicalize 之后的 `starts_with` 检查是第二道闸门，
专门拦"符号链接指向扩展目录之外"。

### 1.4 `revision`（内容摘要）

```text
revision = lower-hex(sha256(entry 文件的全部字节))
```

- 是**文件内容**摘要，不是 mtime 或版本号。
- `provider.reload` 用它判断"是否换了实现"：`entry` 或 `revision` 变化 → 停止并重启该插件进程。
- 这也意味着"原地改一行代码"就会被识别为新版本，不需要改 `version`。

### 1.5 `ProviderPluginDescriptor`

```json
{
  "extension_id": "mock-provider",
  "version": "0.1.0",
  "runtime": "node",
  "entry": "/abs/path/to/extensions/mock-provider/provider-plugin.mjs",
  "config_prefix": "providers.mock",
  "revision": "<64 hex>"
}
```

- 发现结果按 `extension_id` 升序排序，保证 `provider.list` 输出稳定。
- `runtime` 在 wire 上以 `Debug` 形式出现（`Node` / `Native` / `Python`），这是现有实现的既有
  行为；新客户端应做大小写不敏感匹配，不要假定小写。

---

## 2. 进程启动

| `runtime` | 实际命令 | 工作目录 |
| --- | --- | --- |
| `node` | `<node_bin> <entry>` | `entry` 的父目录 |
| `python` | `<python_bin> <entry>` | `entry` 的父目录 |
| `native` | `<entry>`（直接执行） | `entry` 的父目录 |

- `node_bin` 默认 `node`，`python_bin` 默认 `python3`；可用 `with_binaries()` /
  `set_node_bin()` / `set_python_bin()` 覆盖（例如指向 `woohaa3-pkg` 的受管 Node）。
- **stdio 全接管**：`stdin = piped`、`stdout = piped`、`stderr = null`。
  - `stderr` 必须丢弃或重定向，**绝不**与 `stdout` 合并——否则插件的调试输出会污染 JSONL 帧。
- **独立进程组**：启动前 `configure_isolated_group()`，保证停止时能回收整棵树
  （Unix 进程组信号 / Windows Job Object）。
- **懒启动**：进程池按需拉起，首次 RPC 时才 spawn；之后常驻，直到 `reload` / `shutdown_all`
  或该插件发生**非 RPC 错误**（见 §5.3）。

---

## 3. 线协议（stdio JSONL）

### 3.1 帧

- 一帧一行 JSON + `\n`，UTF-8；与 `rpc-v1.md` §1.1 相同。
- 请求用 `woohaa3_protocol::jsonrpc::JsonRpcRequest`；`id` 为 **UUID v4 字符串**
  （CLI 生成，见 `ProviderHost::rpc`）。
- 响应必须是 `JsonRpcResponse`：`id` 必须与请求**完全相等**，否则 `ResponseIdMismatch`。
- 插件**必须**每请求回一帧；不支持通知，不支持 batch。
- 插件写 `stderr` 任意内容都无害（被丢弃），但**不得**写 `stdout` 非 JSON 行。

### 3.2 请求时序（严格串行）

`ProviderHost` 对同一插件**串行**调用：拿 `state` 锁 → 取出进程 → 写一行 → 读一行 → 放回。
因此插件**不需要**实现并发：它按到达顺序逐条处理即可。

```text
CLI                                         插件
 │ ── provider.manifest ──────────────────► │
 │ ◄──────────── ProviderManifest ───────── │
 │ ── provider.submit {config, request} ──► │
 │ ◄──────────── ProviderSubmitResult ───── │
 │ ── provider.status {config, operation,  │
 │                     staging_dir} ─────► │
 │ ◄──────────── ProviderStatusResult ───── │  （可多次轮询）
 │ ── provider.cancel {config, operation} ► │  （可选）
 │ ◄──────────────── any ────────────────── │
```

### 3.3 方法清单

| 方法 | 常量 | 参数 | 结果 |
| --- | --- | --- | --- |
| `provider.manifest` | `METHOD_MANIFEST` | 无 | `ProviderManifest` |
| `provider.submit` | `METHOD_SUBMIT` | `{ config, request }` | `ProviderSubmitResult` |
| `provider.status` | `METHOD_STATUS` | `{ config, operation, staging_dir }` | `ProviderStatusResult` |
| `provider.catalog` | `METHOD_CATALOG` | `{ config }` | 任意（插件自定义） |
| `provider.cancel` | `METHOD_CANCEL` | `{ config, operation }` | 任意（通常 `{cancelled: true}`） |

> `provider.catalog` 与 `provider.cancel` **没有强类型结果**：它们由插件自由定义，CLI 原样透传。
> 这两个方法与 `provider.list` / `provider.reload` / `provider.manifest` / `provider.status`
> 一起构成 daemon 侧的控制面（见 `rpc-v1.md` §5.6）。

---

## 4. 数据结构

### 4.1 `ProviderManifest`

```json
{
  "protocol": "woohaa3-provider-v1",
  "name": "woohaa3-image",
  "version": "0.1.0",
  "description": "FLUX 图像生成",
  "models": [
    {
      "id": "flux",
      "display_name": "FLUX.1",
      "description": "高质量写实",
      "modalities": ["text", "image"],
      "max_context_tokens": 4096
    }
  ],
  "capabilities": ["image-generation", "streaming"],
  "config_schema": { "type": "object", "properties": {} }
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `protocol` | string | 是 | 必须 `woohaa3-provider-v1`，否则 `UnsupportedProviderProtocol` |
| `name` | string | 是 | 稳定标识符；空白 → `MissingProviderIdentity` |
| `version` | string | 是 | semver 字符串；空白 → `MissingProviderIdentity` |
| `description` | string | 否 | 人类可读 |
| `models` | `ProviderModelDesc[]` | 否 | 缺省 `[]` |
| `capabilities` | string[] | 否 | 缺省 `[]`；空数组不序列化 |
| `config_schema` | JSON Schema | 否 | 缺省 `null`（`Value::Null`） |

握手校验：CLI 收到 manifest 后**必须**调用 `validate()`，协议版本或身份不符即视为握手失败，
不进入 `submit`。

### 4.2 `ProviderModelDesc`

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | `submit` 时使用的模型 id |
| `display_name` | string | 是 | 展示名 |
| `description` | string | 否 | — |
| `modalities` | string[] | 否 | 例如 `text` / `image` / `audio` / `video` |
| `max_context_tokens` | u64 | 否 | 缺省不出现 |

### 4.3 `ProviderSubmitRequest`

```json
{
  "model": "flux",
  "kind": "generation",
  "input": { "prompt": "一只猫", "width": 1024, "height": 1024 },
  "session_id": "sess-1",
  "turn_id": "turn-1",
  "idempotency_key": "req-9:0"
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `model` | string | 是 | 目标模型 id |
| `kind` | `TurnKind` | 是 | `agent` \| `generation` |
| `input` | any | 是 | 结构化输入（prompt 及自定义字段），协议**不解释**其业务含义 |
| `session_id` | string | 否 | 请求方 session |
| `turn_id` | string | 否 | 请求方 turn id；插件应尽量沿用 |
| `idempotency_key` | string | 否 | 幂等键，供插件去重 |

`input` 是**不透明**的：CLI 不校验、不改写、不注入。插件自行定义 schema，并通过
`manifest.config_schema` 向宿主声明配置形状（配置与 input 是两回事：配置决定"用哪个账号/端点"，
input 决定"这次生成什么"）。

### 4.4 `ProviderSubmitResult`

```json
{ "turn_id": "turn-1", "status": "queued" }
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `turn_id` | string | 插件分配的 turn id（请求带 `turn_id` 时通常沿用） |
| `status` | `TurnStatus` | 受理后的初始状态，通常 `queued` |

### 4.5 `ProviderStatusResult`

```json
{
  "turn_id": "turn-1",
  "status": "materializing",
  "artifacts": [
    { "path": "out/cat.png", "media_type": "image/png", "size": 204800, "checksum": "sha256:9f2c…" }
  ],
  "error": null,
  "message": "正在写盘"
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `turn_id` | string | 是 | — |
| `status` | `TurnStatus` | 是 | `queued` / `running` / `materializing` / `succeeded` / `failed` / `cancelled` / `unknown` |
| `artifacts` | `ProviderArtifactRef[]` | 否 | 已物化/可见的产物；空数组不序列化 |
| `error` | string | 否 | `status == failed` 时的失败原因 |
| `message` | string | 否 | 人类可读进度 |

`TurnStatus` 的关键语义（与 `execution.rs` 一致）：

- 序列化为小写 snake_case；**未知字符串降级为 `unknown`**，不会让整条状态解码失败。
- 终态：`succeeded` / `failed` / `cancelled`。
- 活动：`queued` / `running` / `materializing`。
- `unknown` 既非终态也非活动：表示"插件报了一个我们不认识的状态"，轮询方必须继续观察，
  **不得**当作成功或失败结案。

---

## 5. Artifact ref 契约

### 5.1 `ProviderArtifactRef`

```json
{
  "path": "out/cat.png",
  "media_type": "image/png",
  "size": 204800,
  "checksum": "sha256:9f2c1a…（64 hex）"
}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `path` | string | **相对于插件工作目录 / 产物根**的路径；不得是绝对路径 |
| `media_type` | string | MIME 类型，例如 `image/png` |
| `size` | u64 | 字节数 |
| `checksum` | string | 内容校验和，**约定**形如 `sha256:<hex>` |

### 5.2 解析规则

1. `path` 按插件 `entry` 所在目录（`current_dir`）解析为绝对路径；
2. 解析结果必须落在**本次 `staging_dir`** 之内（`provider.status` 的 `staging_dir` 参数由 CLI 给出）；
3. 越界（`..`、绝对路径、符号链接逃逸）→ CLI 拒绝该 artifact，该回合按 `failed` 结算；
4. `size` 与真实文件大小不一致 → 拒绝；
5. `checksum` 以 `sha256:` 前缀时，CLI 必须重算并比对；不带前缀时按"插件自定义算法"处理，
   但**不得**跳过大小校验。

### 5.3 staging 语义

- CLI 为每个回合准备独立的 `staging_dir`（位于 `<state>/media-staging/<turnId>/`），
  通过 `provider.status` 的 `staging_dir` 传给插件。
- 插件把产物写进 staging；**只有** `status == succeeded` 且 artifact 校验通过的产物才会被
  CLI 移动/发布到最终存储。
- 回合失败或被取消时，staging 目录整体丢弃。**绝不**发布校验失败的产物。
- 插件**不得**把产物写到 staging 之外的任何位置（包括自己的扩展目录、用户主目录）。
  CLI 只信任 staging 之内的文件。

---

## 6. 错误分类

### 6.1 `ProviderHostError`（CLI 侧）

| 变体 | 触发 | 是否终止插件进程 |
| --- | --- | --- |
| `ReadExtension` | 读目录/文件 IO 失败 | — （发现阶段） |
| `InvalidExtension` | `extension.json` 不是合法 JSON | — （发现阶段） |
| `MissingExtensionId` | `id`/`name` 解析后为空 | — （发现阶段） |
| `InvalidProviderPlugin` | `runtime` 未知 | — （发现阶段） |
| `PathTraversal` | 入口绝对路径 / `..` / canonicalize 后逃逸 | — （发现阶段） |
| `MissingEntry` | 入口文件不存在 | — （发现阶段） |
| `EntryNotFile` | 入口不是普通文件 | — （发现阶段） |
| `HashEntry` | 入口无法读取做摘要 | — （发现阶段） |
| `UnknownProvider` | 请求了未发现的插件 id | 否 |
| `ProcessExited` | 插件在回包前退出 | **是**（下次重新 spawn） |
| `ResponseIdMismatch` | 响应 id 与请求不符 | **是** |
| `InvalidResponse` | 响应不是合法 `JsonRpcResponse` | **是** |
| `Rpc { code, message }` | 插件**主动**返回 JSON-RPC error | **否**（进程仍健康） |
| `Io` | 读写 stdin/stdout 失败 | **是** |
| `Protocol` | wire 编解码失败 | **是** |
| `Json` | 结果反序列化失败 | **是** |
| `Process` | 进程组信号/回收失败 | **是** |

**关键区分**：`Rpc` 是**业务拒绝**（插件在正常工作，只是拒绝这次请求），进程**保留**；
其余错误都视为**通道损坏**，进程被 `stop_process()` 回收后下次重新 spawn。

这条规则决定了"插件报一次参数错误"不会导致进程池抖动；而"插件写坏了一行 JSON"会立刻被隔离。

### 6.2 插件应返回的 JSON-RPC 错误码

| 场景 | 建议 `code` | 建议 `message` |
| --- | --- | --- |
| 请求参数不合法 | `-32602` | 明确指出哪个字段 |
| 未知方法 | `-32601` | — |
| 模型不存在 | `-32005` | 可用模型列表 |
| 配置缺失/无效 | `-32002` | 缺哪个配置项 |
| 上游限流/配额 | `-32004` | 建议重试时间 |
| 上游鉴权失败 | `-32001` | **不得**回显密钥 |
| 上游 5xx | `-32009` | 上游状态码 |
| 生成失败（内容策略等） | `-32011` | 可供用户行动的原因 |

插件自定义错误码允许落在 `-32099..=-32000` 区间；`RpcErrorCode` 是透明 newtype，
未知数值可无损往返，CLI 不会因为不认识的码而失败。

### 6.3 错误传播到上层

CLI 把 `ProviderHostError` 映射成 `rpc-v1.md` §6.2 的字符串码：

| ProviderHostError | 字符串码 | 数值 |
| --- | --- | --- |
| `UnknownProvider` | `provider-unknown` | -32005 |
| `ProcessExited` / `Io` | `provider-exited` | -32009 |
| `InvalidResponse` / `ResponseIdMismatch` / `Protocol` | `provider-protocol` | -32603 |
| `Rpc { code, .. }` | 原样透传插件的 `code` | 原值 |
| 发现阶段错误 | `provider-invalid-extension` | -32003 |

发现阶段错误必须在 `provider.list` / `provider.reload` 时**立即暴露**，而不是等第一次 `submit`
才失败：安装坏了要马上告诉用户"这个扩展装坏了"，而不是让用户在生成时才看到超时。

---

## 7. 生命周期

| 事件 | 行为 |
| --- | --- |
| `provider.list` | 重新扫描 roots，返回 descriptor 列表（不 spawn） |
| `provider.reload` | 重新扫描；`entry` 或 `revision` 变化的插件：停止旧进程 → 用新 descriptor 替换 |
| 首次 RPC | 懒 spawn；`current_dir = entry.parent()` |
| 成功 RPC | 进程放回池中复用 |
| `Rpc` 错误 | 进程放回池中（业务错误不重启） |
| 其他错误 | `stop_process()`：先 `terminate_process_group(pgid, 250ms)` → 再 `wait()` |
| `shutdown_all` | 并发停止所有池中进程（daemon `daemon.stop` / `shutdown` 时调用） |

`reload` 的替换是**全量快照**：新扫描结果替换整个 descriptor 表；新表里不存在的插件，
其进程会被停止并移除。这保证"删掉扩展目录"不会留下孤儿进程。

---

## 8. 安全不变量

1. **入口不逃逸**：绝对路径、`..` 越界、canonicalize 后逃逸、非普通文件一律拒绝。
2. **revision 即身份**：内容摘要变化必须重启，不得复用旧进程跑新代码。
3. **stdout 纯净**：插件只能在 stdout 写单行 JSON；`stderr` 被丢弃，不能用于通信。
4. **一请求一响应**：严格串行，`id` 必须回传一致。
5. **产物只在 staging**：artifact 路径必须落在 `staging_dir` 内，校验失败即整回合失败。
6. **未知状态不结案**：`TurnStatus::Unknown` 既非成功也非失败，轮询方必须继续观察。
7. **业务错误不重启进程**：只有通道损坏才回收进程，避免进程池抖动。
8. **不传凭据进 artifact**：`checksum` / `path` / `message` 中不得出现 API key 或 bearer token。

---

## 9. 最小合规清单

- [ ] `extension.json` 含 `providerPlugin{protocol, runtime, entry, configPrefix}`，
      `protocol` 严格为 `woohaa3-provider-v1`。
- [ ] 发现只扫直接子目录，跳过 `.*` 目录与无 `providerPlugin` 的扩展；按 `extension_id` 排序。
- [ ] 入口路径做绝对路径 / `..` / canonicalize 逃逸 / 普通文件四重校验。
- [ ] `revision = sha256(entry 字节)` 小写 hex，用于 `reload` 判定。
- [ ] stdio：`stdin`/`stdout` piped、`stderr` null、独立进程组、`current_dir = entry.parent()`。
- [ ] 实现 `provider.manifest`（含 `validate()` 握手）、`provider.submit`、`provider.status`；
      可选 `provider.catalog` / `provider.cancel`。
- [ ] 每请求回一帧，`id` 原样回传；不支持通知与 batch。
- [ ] manifest 的 `protocol` / `name` / `version` 缺失或错误时握手失败。
- [ ] `TurnStatus` 未知值降级为 `unknown`，不破坏整条 status 解码。
- [ ] artifact ref 四字段齐全，`path` 相对、`checksum` 建议 `sha256:<hex>`，
      解析后必须落在 `staging_dir` 内并校验 `size`。
- [ ] 错误区分 `Rpc`（保留进程）与通道错误（回收进程），并把 `code` 透传给上层。
- [ ] `reload` 全量替换 descriptor 表，删除扩展目录后不留孤儿进程。

---

## 10. v1.1 生产化扩展（向后兼容）

1. **清单 ID 兼容**：`extension.json` 支持 `extensionId`（主仓规范）与 `id` / `name`，优先取 `extensionId`。
2. **按插件细粒度并发与超时**：每个 `extension_id` 拥有独立进程互斥锁，单个慢插件不阻塞其他插件；所有 stdio RPC 调用强制超时（握手 15s、目录 30s、提交 60s、轮询 30s），超时后终止进程组并回收。
3. **stderr 脱敏采集**：插件 `stderr` 由后台任务持续排空并经 `Redactor` 脱敏后保留最近环形诊断行，避免管道阻塞或泄露密钥。
4. **统一凭据注入**：当 `provider.submit` / `provider.catalog` / `provider.status` / `provider.cancel` 携带 `credentialId`（或按 `extensionId` / `providerId` 匹配）时，daemon 从 [`credentials-v1.md`](./credentials-v1.md) 加密金库解封 `apiKey` 与 `baseUrl`，通过每次请求的受控内存参数（`params.credential`）注入插件进程；所有日志与错误返回均经脱敏器过滤。
5. **长任务持久化（`provider_jobs`）**：`provider.submit` 返回进行中任务（含 `upstreamOperation` / `external_job_id`）时由 `woohaa3-kernel` 持久化；daemon 重启后收到 `provider.status` 可自动恢复任务上下文并继续轮询插件。
