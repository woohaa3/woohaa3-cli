# `credentials-v1` — `woohaa3-cli` 统一加密凭据与 Provider 配置协议

状态：**正式真源（normative）**。本文档定义 `woohaa3-cli` 统一凭据金库（`woohaa3-secrets`）的数据模型、加密约束、JSON-RPC 2.0 方法（`credentials.*`）以及独立命令行入口（`woohaa3-cli provider ...`）。

相关文档：[`rpc-v1.md`](./rpc-v1.md)、[`provider-v1.md`](./provider-v1.md)、[`terminal-v1.md`](./terminal-v1.md)。

---

## 1. 核心不变量

1. **单一权威**：所有站点 Provider（`tokenhub`、`runninghub`、`cephalon`、`litellm`、`ark`、`bailian`、`deepseek`、`fal`、`grsai`、`replicate`、`sdpppx` 等）与个人自定义 API 连接的端点、元信息与 API 凭据统一落盘于 `<stateDir>/credentials.sqlite`（目录 `0700`，文件 `0600`）。
2. **只进不出（Write-Only Secret）**：
   - `credentials.list`、`credentials.get`、`credentials.save`、`credentials.delete`、`credentials.test`、`credentials.importLegacy` **绝不**在响应、错误消息或日志中返回明文 `apiKey`；
   - 响应只允许携带 `credentialConfigured: boolean`、`keyFingerprint: string | null`（SHA-256 前 16 位 hex，带 salt 域前缀，非可逆）与 `maskedKey: string | null`（例如 `sk-****1234`）。
3. **AEAD 静态加密**：
   - 密钥密文使用 **AES-256-GCM**（随机 96-bit nonce），AAD 绑定 `(id, credential_epoch)`，防止密文在不同记录间替换。
   - 主密钥解析顺序：
     1. 环境变量 `WOOHAA3_SECRET_MASTER_KEY`（32 字节 hex 或 base64，或任意非空口令经 SHA-256 域分离派生）；
     2. 平台系统钥匙串（macOS Keychain / Windows Credential Manager / Linux Secret Service）；
     3. 无钥匙串的本机/无头环境回退到 `<stateDir>/master.key`（首次随机生成 32 字节，`0600` 权限）。
4. **内部直解封**：`terminal.create` 与 `provider.submit` / `provider.catalog` 只需传入 `credentialId`（或 `serviceConnectionId` / `providerId`），由 `woohaa3-cli` daemon 在进程内存中解封并仅经子进程隔离环境变量或内存参数传递，绝不写入配置文件或 rollout。

---

## 2. 数据结构：`CredentialRecordView`（公开视图，零明文）

```json
{
  "id": "provider:tokenhub",
  "scope": "site",
  "kind": "api",
  "providerId": "tokenhub",
  "name": "TokenHub",
  "endpoints": [
    { "protocol": "provider:tokenhub", "baseUrl": "https://tokenhub.tencentmaas.com" },
    { "protocol": "chat-completions", "baseUrl": "https://tokenhub.tencentmaas.com/v1" }
  ],
  "defaultModel": "deepseek-v4.1-flash",
  "enabled": true,
  "credentialConfigured": true,
  "keyFingerprint": "9a8b7c6d5e4f3a2b",
  "maskedKey": "sk-****89ab",
  "configRevision": 3,
  "credentialEpoch": 2,
  "metadata": {},
  "createdAt": "2026-11-22T09:00:00Z",
  "updatedAt": "2026-11-22T09:10:00Z"
}
```

---

## 3. JSON-RPC 2.0 方法

所有方法经 `rpc-v1` 顶层 `token` + `workspaceKey` 鉴权。

### 3.1 `credentials.list`
- 请求：`{ "scope"?: "site" | "personal", "providerId"?: string, "includeDisabled"?: boolean }`
- 响应：`{ "credentials": CredentialRecordView[] }`

### 3.2 `credentials.get`
- 请求：`{ "id": string }` 或 `{ "providerId": string, "scope"?: "site" | "personal" }`
- 响应：`{ "credential": CredentialRecordView | null }`

### 3.3 `credentials.save`
- 请求：
  ```json
  {
    "id": "provider:tokenhub",
    "scope": "site",
    "kind": "api",
    "providerId": "tokenhub",
    "name": "TokenHub",
    "endpoints": [{ "protocol": "chat-completions", "baseUrl": "https://tokenhub.tencentmaas.com/v1" }],
    "defaultModel": "deepseek-v4.1-flash",
    "enabled": true,
    "apiKey": "sk-...",
    "clearApiKey": false,
    "metadata": {}
  }
  ```
- 语义：
  - `apiKey` 为非空字符串时：加密覆写密文、`credentialEpoch += 1`、刷新 `keyFingerprint` 与 `maskedKey`；
  - `apiKey` 省略或为 `null` 且 `clearApiKey !== true`：保留现有密文与 `credentialEpoch`（允许只改端点/名称/启停而不重填密钥）；
  - `clearApiKey: true`：清空密文并递增 `credentialEpoch`。
- 响应：`{ "credential": CredentialRecordView }`

### 3.4 `credentials.delete`
- 请求：`{ "id": string }`
- 语义：立即清空 `ciphertext_blob` / `nonce_blob` 并标记删除。
- 响应：`{ "deleted": boolean }`

### 3.5 `credentials.test`
- 请求：`{ "id": string, "protocol"?: string, "baseUrl"?: string }`
- 语义：在 daemon 内部解封密钥并对目标协议端点做轻量探测（如 `GET /models` 或对应 `provider.catalog`），返回可用性状态与脱敏诊断，绝不回传密钥。
- 响应：`{ "ok": boolean, "status"?: number, "modelCount"?: number, "message": string }`

### 3.6 `credentials.importLegacy`
- 请求：
  ```json
  {
    "sourceId": "legacy-host-settings-v1",
    "sourceHash": "<sha256>",
    "overwriteExisting": false,
    "entries": [
      {
        "id": "provider:tokenhub",
        "scope": "site",
        "providerId": "tokenhub",
        "name": "TokenHub",
        "endpoints": [{ "protocol": "chat-completions", "baseUrl": "https://tokenhub.tencentmaas.com/v1" }],
        "apiKey": "sk-..."
      }
    ]
  }
  ```
- 语义：幂等批量导入历史宿主凭据；默认 `overwriteExisting: false` 时若目标 `id` 在金库中已存在非空密钥则跳过，绝不覆盖用户新修改的值。
- 响应：`{ "imported": number, "skipped": number, "alreadyMigrated": boolean }`

---

## 4. 独立命令行入口

`woohaa3-cli provider` 子命令直接操作本地金库（存活 daemon 持有锁时自动转发到 daemon RPC）：

- `woohaa3-cli provider list [--json]`
- `woohaa3-cli provider set --id <id> --name <name> [--provider-id <pid>] [--base-url <url>] [--protocol <proto>] [--api-key-env <ENV> | --api-key-stdin]`
- `woohaa3-cli provider test <id>`
- `woohaa3-cli provider remove <id>`
