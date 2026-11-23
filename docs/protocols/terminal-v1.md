# `terminal-v1` — 嵌入式 Herdr 终端协议规范

本协议定义 `woohaa3-cli` daemon 通过内嵌 `herdr-core`（`ghostty-vt` PTY holder）向本机宿主与前端暴露的持久化交互式终端 JSON-RPC 2.0 方法与流式附着契约。

## 1. 通用约束

- 所有方法均走现有 `rpc-v1` 的 JSON-RPC 2.0 over JSONL（Unix Domain Socket / Windows Named Pipe），顶层必须携带 `token` 与 `workspaceKey`。
- 所有终端会话按 `workspaceKey` 隔离，禁止跨 workspace 访问。
- 传入的 `apiKey` / `mcpBearerToken` 仅在内存中通过进程环境变量传递，**绝不写入磁盘配置或日志**；事件与错误消息经脱敏器过滤。

## 2. 目录工具标识（`toolId`）

| `toolId` | 说明 | 默认安装管理 | 默认协议适配（API 模式） |
| --- | --- | --- | --- |
| `codex` | OpenAI Codex CLI（TUI） | `woohaa3-pkg` | `openai-responses`（优先） |
| `claude` | Anthropic Claude Code CLI（TUI） | `woohaa3-pkg` | `anthropic-messages`（优先） |
| `agy` | Antigravity CLI（TUI） | 本机探测 / 官方安装 | 本机订阅 |
| `opencode` | OpenCode CLI（TUI） | `woohaa3-pkg` | `chat-completions`（优先）/ 多协议 |
| `codebuddy` | CodeBuddy CLI（TUI） | 本机探测 | 本机订阅 |
| `dsh-tui` | DeepSeek Harness TUI（`dsh --profile dsh-tui`） | `woohaa3-pkg` / 本机探测 | `chat-completions` / DSH |
| `custom` | 用户自定义任意命令行 | 用户自备 | 本机自定义 |

## 3. JSON-RPC 2.0 方法

### 3.1 `terminal.create`
创建并启动一个持久化 Herdr PTY 会话。

请求 `params`：
```json
{
  "toolId": "codex",
  "title": "Codex",
  "cwd": "/path/to/workspace",
  "cols": 100,
  "rows": 32,
  "command": ["codex"],
  "canvasId": "canvas-123",
  "nodeId": "node-456",
  "initialPrompt": "请把灯罩改成磨砂金属",
  "submitInitialPrompt": true,
  "mcp": {
    "name": "woohaa3-canvas",
    "url": "http://127.0.0.1:5180/api/mcp",
    "bearerToken": "<ephemeral-secret>"
  },
  "providerInjection": {
    "credentialId": "provider:tokenhub",
    "serviceConnectionId": "src-1",
    "wireApi": "chat-completions",
    "baseUrl": "https://tokenhub.tencentmaas.com/v1",
    "apiKey": "<optional-legacy-ephemeral-secret>",
    "model": "deepseek-v4.1-flash"
  },
  "enableOsc7501Hook": true
}
```
- `command` 可选：目录内工具缺省由 `terminal_launcher` 解析（优先 `woohaa3-pkg` 已锁定版本，其次本机探测路径）；`toolId === "custom"` 时 `command` 必填且非空。
- `cwd` 可选：优先使用显式传入的画布工作目录；省略时按 `canvasId` 自动创建并使用 `<stateDir>/canvas-workspaces/<canvasId>`（无 `canvasId` 时使用 `<stateDir>/workspaces/default`），**绝不回退到 daemon 进程所在的代码仓工作目录**。
- `initialPrompt` / `submitInitialPrompt` 可选：当工具支持原生交互式首轮提示词参数（`agy --prompt-interactive`、`opencode --prompt`、`dsh-tui -- <prompt>`、`codex` / `claude` / `codebuddy` 位置参数）且 `submitInitialPrompt !== false` 时直接通过启动参数传入，避免 TUI 启动初期丢弃原始 stdin；其余工具或仅预填场景由 daemon 等待 PTY 首次渲染就绪后以 bracketed paste + 分离 `\r` 安全注入。
- `providerInjection` 可选：优先通过 `credentialId`（或 `serviceConnectionId`）由 daemon 直接从 `woohaa3-secrets` 金库解封 `apiKey`（若未传 `baseUrl` 同步从金库端点按 `wireApi` 解析）；仅在过渡兼容场景下接受调用方传入 `apiKey`。启动时由 `terminal_launcher` 创建受控临时隔离目录，将 `apiKey` 经环境变量注入进程，退出时清理，不改用户全局配置。

响应 `result`：`AgentTerminalSessionView`
```json
{
  "sessionId": "term-abc123",
  "toolId": "codex",
  "title": "Codex",
  "state": "live",
  "status": {
    "state": "idle",
    "kind": null,
    "title": "",
    "msg": "",
    "updatedAt": "2026-11-21T10:00:00.000Z"
  },
  "cols": 100,
  "rows": 32,
  "pid": 12345,
  "exitCode": null,
  "canvasId": "canvas-123",
  "serviceConnectionId": "src-1",
  "createdAt": "2026-11-21T10:00:00.000Z"
}
```

### 3.2 `terminal.list`
列出当前 workspace 下所有终端会话（默认包含 `live`，`includeFinished: true` 时包含已结束会话）。

请求 `params`：`{ "includeFinished"?: boolean }`
响应 `result`：`{ "sessions": AgentTerminalSessionView[] }`

### 3.3 `terminal.get`
获取单个终端会话快照及最近屏幕纯文本摘要。

请求 `params`：`{ "sessionId": string, "screenLines"?: number }`
响应 `result`：`{ "session": AgentTerminalSessionView, "screenText"?: string }`

### 3.4 `terminal.poll`（流式轮询 / 长轮询附着）
用于本机宿主 WebSocket 桥持续拉取某个终端的增量输出、首帧重绘与 OSC 7501 状态变化（适配现有 JSON-RPC 2.0 over JSONL 单请求-单响应传输，无需破坏既有 framing）：

请求 `params`：
```json
{
  "sessionId": "term-abc123",
  "cursor": 0,
  "includeFirstPaint": true,
  "waitMs": 5000
}
```
响应 `result`：
```json
{
  "sessionId": "term-abc123",
  "firstPaintBase64": "<base64 ANSI bytes when includeFirstPaint=true>",
  "chunks": [
    { "seq": 1, "dataBase64": "<base64 raw PTY bytes>" }
  ],
  "nextCursor": 1,
  "state": "live",
  "status": { "state": "working", "kind": null, "title": "", "msg": "" },
  "exitCode": null
}
```
- `includeFirstPaint: true` 时返回 `ghostty-vt` 生成的完整首帧重绘字节流（含当前光标、颜色、屏幕内容与当前 OSC 7501 状态的同步快照），并把 `nextCursor` 对齐到该快照时刻。
- 若无新输出且终端仍在运行，服务端最多挂起 `waitMs`（上限 `15000` ms），期间一有新字节、状态变更或退出立即返回。

### 3.5 `terminal.input`
向终端写入原始字节（键盘输入、粘贴文本、控制序列）。

请求 `params`：`{ "sessionId": string, "dataBase64"?: string, "text"?: string }`
响应 `result`：`{ "ok": true }`

### 3.6 `terminal.resize`
同步前端视口尺寸至 PTY 与 `ghostty-vt`。

请求 `params`：`{ "sessionId": string, "cols": number, "rows": number }`（范围 `cols: 20..500`, `rows: 5..200`）
响应 `result`：`{ "ok": true, "cols": number, "rows": number }`

### 3.7 `terminal.interrupt` / `terminal.kill`
- `terminal.interrupt`：`{ "sessionId": string }` → 发送 `Ctrl+C` / 中断信号。
- `terminal.kill`：`{ "sessionId": string }` → 终止进程并清理该会话的临时隔离目录（含临时配置与 OSC 7501 钩子文件）。

### 3.8 `terminal.sendContext`
将画布选中节点/参考图/文本上下文安全粘贴并可选回车送入终端。

请求 `params`：
```json
{
  "sessionId": "term-abc123",
  "text": "[画布选区] ...",
  "submit": false
}
```
响应 `result`：`{ "ok": true }`

### 3.9 `pkg.catalogProbe`（目录与本机登录态聚合探测）
扩展 `pkg.*` 命名空间，一次返回目录内所有工具（`codex` / `claude` / `agy` / `opencode` / `codebuddy` / `dsh-tui`）的：
- 本机可执行文件探测结果（`source: "managed" | "local" | "none"`、`binaryPath`、`version`）；
- 本机订阅登录态探测（`authDetected: boolean`，只检查认证文件是否存在且非空，**绝不读取或回传 token 明文**）；
- 是否支持经 `woohaa3-pkg` 一键锁定安装（`installable: boolean`、`installState`、`progress`）。

## 4. 本机宿主 WebSocket 帧协议（`/api/agent-terminals/:sessionId/ws`）

客户端 → 宿主（JSON 文本帧）：
- `{ "type": "input", "dataBase64": "..." }` 或 `{ "type": "input", "text": "..." }`
- `{ "type": "resize", "cols": 100, "rows": 32 }`
- `{ "type": "interrupt" }`
- `{ "type": "ping" }`

宿主 → 客户端（JSON 文本帧）：
- `{ "type": "first-paint", "dataBase64": "...", "session": AgentTerminalSessionView }`
- `{ "type": "output", "seq": 1, "dataBase64": "..." }`
- `{ "type": "status", "status": AgentTerminalStatus }`
- `{ "type": "exit", "exitCode": 0 }`
- `{ "type": "error", "code": "...", "message": "..." }`
- `{ "type": "pong" }`
