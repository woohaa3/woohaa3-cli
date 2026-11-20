//! 外部 CLI 引擎适配层。
//!
//! 本 crate 冻结四路引擎（Codex / Claude / `dsh` / OpenCode）共用的请求、取消信号、
//! 脱敏与隔离目录契约。各引擎模块只负责把 [`EngineRunRequest`] 翻译成一次隔离子进程，
//! 并把输出投影为 [`woohaa3_protocol::NormalizedTurnEvent`]。
//!
//! 子进程必须通过 [`woohaa3_proc::spawn_isolated`] 启动，并立刻经
//! [`EngineRunHooks::on_spawn`] 把 [`woohaa3_proc::ProcessIdentity`] 交回上层，供
//! `turn.cancel` 调用 [`woohaa3_proc::terminate_process_group`] 强杀整组。

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use woohaa3_protocol::{EngineKind, NormalizedTurnEvent, WireApi};

pub mod claude;
pub mod codex;
pub mod dsh;
pub mod home;
pub mod local_servers;
pub mod oauth;
pub mod opencode;
pub mod redact;
pub mod remote_http;
pub mod sdk_bridge;

pub use home::IsolatedEngineHome;
pub use redact::{Redactor, SecretString, validate_base_url};

/// 引擎适配层错误。
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// base URL 为空、无法解析、含 userinfo，或 scheme / host 不在允许范围内。
    #[error("非法 base URL: {0}")]
    InvalidBaseUrl(String),

    /// 请求字段或隔离路径不满足契约。
    #[error("非法引擎配置: {0}")]
    InvalidConfig(String),

    /// 调用方传入的引擎或 Node 二进制不存在。
    #[error("找不到引擎二进制 `{0}`")]
    BinaryNotFound(String),

    /// 隔离目录或私有文件读写失败。
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// 引擎输出无法投影为协议事件。
    #[error("引擎协议错误: {0}")]
    Protocol(String),

    /// 子进程非零退出或被信号杀死。
    #[error("引擎进程失败{}: {message}", format_exit_code(*.code))]
    ProcessFailed {
        /// 进程退出码；被信号杀死时可能为空。
        code: Option<i32>,
        /// 已脱敏的失败说明。
        message: String,
    },

    /// 上层在启动前或运行中取消了本次 turn。
    #[error("引擎运行已取消")]
    Cancelled,

    /// 当前引擎桩或能力尚未实现。
    #[error("不支持的引擎操作: {0}")]
    Unsupported(String),
}

fn format_exit_code(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("（退出码 {code}）"),
        None => String::new(),
    }
}

/// 宿主透传给引擎子进程的 MCP 端点。
///
/// `bearer_token` 使用 [`SecretString`]，Debug 不会打印明文，也不能被 serde 序列化。
#[derive(Debug, Clone)]
pub struct EngineMcpConfig {
    /// MCP server 名称。
    pub name: String,
    /// MCP server URL。
    pub url: String,
    /// 可选 bearer token。
    pub bearer_token: Option<SecretString>,
}

/// 一次引擎 turn 的已解析输入。
///
/// 二进制路径由上层 `woohaa3-pkg` 或 `--engine-bin` / `PATH` 解析后传入。
/// `dsh` 的 [`Self::binary_path`] 指向 `entry.mjs`，Node 与 `NODE_PATH` 分别由
/// [`Self::node_bin`] 与 [`Self::native_node_path`] 给出。
#[derive(Debug, Clone)]
pub struct EngineRunRequest {
    /// 本次 turn id，同时用作隔离目录名。
    pub turn_id: String,
    /// 会话 id。
    pub session_id: String,
    /// 目标引擎。
    pub engine: EngineKind,
    /// 上游 base URL。分发前会经 [`validate_base_url`] 校验。
    pub base_url: String,
    /// 上游 API key。只允许通过 [`SecretString::expose`] 取出。
    pub api_key: SecretString,
    /// 模型名。不能为空。
    pub model: String,
    /// 上游 wire API。
    pub wire_api: WireApi,
    /// 可选推理强度。
    pub reasoning_effort: Option<String>,
    /// 可选 MCP 端点。
    pub mcp: Option<EngineMcpConfig>,
    /// 用户提示词。不能为空。
    pub prompt: String,
    /// 引擎可执行文件；`dsh` 时为 `entry.mjs`。
    pub binary_path: PathBuf,
    /// `dsh` 使用的 Node 路径。
    pub node_bin: Option<PathBuf>,
    /// `dsh` 注入的 `NODE_PATH`。
    pub native_node_path: Option<PathBuf>,
    /// CLI 状态目录。隔离 home 创建在其下的 `engine-homes/`。
    pub state_dir: PathBuf,
    /// 子进程 cwd，即画布根 `<workspace_root>/<owner>/<canvas_id>`。
    pub workspace_dir: PathBuf,
    /// `.woohaa3/bin`，置顶注入子进程 `PATH`。
    pub workspace_bin_dir: PathBuf,
    /// `WOOHAA3_WORKSPACE_ROOT`、`WOOHAA3_MANIFEST` 等非敏感环境变量。
    pub workspace_env: Vec<(String, String)>,
}

/// 引擎进程结束后交回上层的摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineRunOutcome {
    /// 最终助手文本；引擎没有产出时为空。
    pub final_text: Option<String>,
    /// 引擎原生会话 id，供下一轮复用。
    pub native_session_id: Option<String>,
    /// 子进程退出码。
    pub exit_code: Option<i32>,
}

/// 流式事件回调。引擎应先经 [`Redactor::redact_event`] 再调用。
pub type EventCallback = Arc<dyn Fn(NormalizedTurnEvent) + Send + Sync>;

/// 子进程一旦经 [`woohaa3_proc::spawn_isolated`] 启动，立刻把身份交回上层。
pub type SpawnCallback = Arc<dyn Fn(woohaa3_proc::ProcessIdentity) + Send + Sync>;

/// 协作式取消信号。无额外依赖：原子标记 + [`tokio::sync::Notify`]。
///
/// [`CancelSignal::cancelled`] 会先登记 waiter 再复查标记，因此不会错过
/// “检查之后、等待之前”发出的 [`CancelSignal::cancel`]。
#[derive(Clone, Debug)]
pub struct CancelSignal {
    cancelled: Arc<AtomicBool>,
    notify: Arc<tokio::sync::Notify>,
}

impl CancelSignal {
    /// 创建一个尚未取消的信号。
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    /// 标记取消并唤醒所有等待者。重复调用是幂等的。
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    /// 是否已经取消。
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    /// 等到取消发生。若调用时已经取消，future 立即就绪。
    pub fn cancelled(&self) -> impl std::future::Future<Output = ()> + Send + '_ {
        let cancelled = Arc::clone(&self.cancelled);
        let notify = Arc::clone(&self.notify);
        async move {
            loop {
                if cancelled.load(Ordering::SeqCst) {
                    return;
                }
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cancelled.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        }
    }
}

impl Default for CancelSignal {
    fn default() -> Self {
        Self::new()
    }
}

/// 一次引擎运行的回调与取消信号。
#[derive(Clone)]
pub struct EngineRunHooks {
    /// 每条已投影事件的回调。
    pub on_event: EventCallback,
    /// 子进程启动后的身份回调。取消路径依赖它，生产调用方应提供。
    pub on_spawn: Option<SpawnCallback>,
    /// 协作式取消信号。
    pub cancel: CancelSignal,
}

impl EngineRunHooks {
    /// 发出一条事件。
    pub fn emit(&self, event: NormalizedTurnEvent) {
        (self.on_event)(event);
    }

    /// 报告刚启动的隔离子进程。
    pub fn spawned(&self, identity: woohaa3_proc::ProcessIdentity) {
        if let Some(callback) = &self.on_spawn {
            callback(identity);
        }
    }
}

impl std::fmt::Debug for EngineRunHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineRunHooks")
            .field("on_event", &"<callback>")
            .field("on_spawn", &self.on_spawn.as_ref().map(|_| "<callback>"))
            .field("cancel", &self.cancel)
            .finish()
    }
}

/// 把 workspace bin 与可选额外目录置顶到当前 `PATH` 前面。
///
/// 顺序为 `bin_dir`、`extra_dir`（若与 `bin_dir` 不同）、然后是现有 `PATH`。
pub fn prepend_path(bin_dir: &Path, extra_dir: Option<&Path>) -> String {
    let mut paths = Vec::new();
    if !bin_dir.as_os_str().is_empty() {
        paths.push(bin_dir.to_path_buf());
    }
    if let Some(extra) = extra_dir
        && !extra.as_os_str().is_empty()
        && extra != bin_dir
    {
        paths.push(extra.to_path_buf());
    }
    if let Some(existing) = std::env::var_os("PATH") {
        paths.extend(std::env::split_paths(&existing));
    }
    std::env::join_paths(&paths)
        .map(|joined| joined.to_string_lossy().into_owned())
        .unwrap_or_else(|_| {
            paths
                .iter()
                .map(|path| path.to_string_lossy())
                .collect::<Vec<_>>()
                .join(":")
        })
}

/// 用请求中的 API key 与 MCP bearer token 构造脱敏器。
pub fn build_redactor(req: &EngineRunRequest) -> Redactor {
    let mut secrets = vec![req.api_key.expose().to_owned()];
    if let Some(token) = req.mcp.as_ref().and_then(|mcp| mcp.bearer_token.as_ref()) {
        secrets.push(token.expose().to_owned());
    }
    Redactor::new(secrets)
}

/// 校验请求并按 [`EngineKind`] 分发到对应引擎。
///
/// 分发前会创建 [`IsolatedEngineHome`]；函数返回时 home 被 drop，隔离目录一并删除。
pub async fn run_engine(
    mut req: EngineRunRequest,
    hooks: EngineRunHooks,
) -> Result<EngineRunOutcome, EngineError> {
    req.base_url = validate_base_url(&req.base_url)?;
    if req.model.trim().is_empty() {
        return Err(EngineError::InvalidConfig("model 不能为空".to_owned()));
    }
    if req.prompt.trim().is_empty() {
        return Err(EngineError::InvalidConfig("prompt 不能为空".to_owned()));
    }
    if hooks.cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    let home = IsolatedEngineHome::create(&req.state_dir, &req.turn_id)?;
    let redactor = build_redactor(&req);
    match req.engine {
        EngineKind::Codex => codex::run(&req, &home, &redactor, &hooks).await,
        EngineKind::Claude => claude::run(&req, &home, &redactor, &hooks).await,
        EngineKind::Dsh => dsh::run(&req, &home, &redactor, &hooks).await,
        EngineKind::Opencode => opencode::run(&req, &home, &redactor, &hooks).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(dir: &Path) -> EngineRunRequest {
        EngineRunRequest {
            turn_id: "turn-1".to_owned(),
            session_id: "session-1".to_owned(),
            engine: EngineKind::Codex,
            base_url: "https://example.test/v1".to_owned(),
            api_key: SecretString::new("sk-test-secret-do-not-leak"),
            model: "gpt-test".to_owned(),
            wire_api: WireApi::Responses,
            reasoning_effort: None,
            mcp: Some(EngineMcpConfig {
                name: "canvas".to_owned(),
                url: "https://mcp.example.test".to_owned(),
                bearer_token: Some(SecretString::new("bearer-test-secret-do-not-leak")),
            }),
            prompt: "hello".to_owned(),
            binary_path: dir.join("codex"),
            node_bin: None,
            native_node_path: None,
            state_dir: dir.to_path_buf(),
            workspace_dir: dir.join("canvas"),
            workspace_bin_dir: dir.join("canvas").join(".woohaa3").join("bin"),
            workspace_env: vec![(
                "WOOHAA3_WORKSPACE_ROOT".to_owned(),
                dir.join("canvas").display().to_string(),
            )],
        }
    }

    #[test]
    fn request_debug_never_prints_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let req = sample_request(dir.path());
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("sk-test-secret-do-not-leak"));
        assert!(!rendered.contains("bearer-test-secret-do-not-leak"));
        assert!(rendered.contains("[REDACTED]"));
    }

    #[test]
    fn prepend_path_puts_bin_dir_and_extra_dir_first() {
        let joined = prepend_path(
            Path::new("/workspace/.woohaa3/bin"),
            Some(Path::new("/opt/node/bin")),
        );
        let mut parts = std::env::split_paths(&joined);
        assert_eq!(
            parts.next().unwrap(),
            PathBuf::from("/workspace/.woohaa3/bin")
        );
        assert_eq!(parts.next().unwrap(), PathBuf::from("/opt/node/bin"));
    }

    #[test]
    fn build_redactor_masks_api_key_and_bearer_token() {
        let dir = tempfile::tempdir().unwrap();
        let req = sample_request(dir.path());
        let redactor = build_redactor(&req);
        let masked = redactor.redact("sk-test-secret-do-not-leak bearer-test-secret-do-not-leak");
        assert!(!masked.contains("sk-test-secret"));
        assert!(!masked.contains("bearer-test-secret"));
        assert_eq!(masked, "***REDACTED*** ***REDACTED***");
    }

    #[tokio::test]
    async fn cancel_signal_wakes_waiters_without_missing_a_race() {
        let signal = CancelSignal::new();
        assert!(!signal.is_cancelled());
        signal.cancel();
        assert!(signal.is_cancelled());
        signal.cancelled().await;

        let pending = CancelSignal::new();
        let waiter = pending.clone();
        let handle = tokio::spawn(async move {
            waiter.cancelled().await;
        });
        tokio::task::yield_now().await;
        pending.cancel();
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn run_engine_validates_before_dispatch_and_cleans_home() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = EngineRunHooks {
            on_event: Arc::new(|_| {}),
            on_spawn: None,
            cancel: CancelSignal::new(),
        };

        let mut missing_model = sample_request(dir.path());
        missing_model.model.clear();
        let err = run_engine(missing_model, hooks.clone()).await.unwrap_err();
        assert!(matches!(err, EngineError::InvalidConfig(_)));

        let mut bad_url = sample_request(dir.path());
        bad_url.base_url = "http://example.test".to_owned();
        let err = run_engine(bad_url, hooks.clone()).await.unwrap_err();
        assert!(matches!(err, EngineError::InvalidBaseUrl(_)));
        assert!(!dir.path().join("engine-homes").exists());

        let mut cancelled = sample_request(dir.path());
        cancelled.engine = EngineKind::Opencode;
        let cancel_hooks = EngineRunHooks {
            cancel: CancelSignal::new(),
            ..hooks.clone()
        };
        cancel_hooks.cancel.cancel();
        let err = run_engine(cancelled, cancel_hooks).await.unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));

        let err = run_engine(sample_request(dir.path()), hooks)
            .await
            .unwrap_err();
        assert!(matches!(err, EngineError::BinaryNotFound(_)));
        assert!(
            !dir.path().join("engine-homes").join("turn-1").exists(),
            "分发结束后隔离目录应已被 Drop 删除"
        );
    }
}
