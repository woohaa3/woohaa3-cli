//! OAuth-agent 原生执行路径。
//!
//! 负责与宿主环境（`OAuthBridgeProvider`）动态交互，获取 OAuth `access_token` 与
//! 短期受控 `tool_grant`，以零落盘、完全隔离的临时 `CODEX_HOME` 运行 Codex 引擎，
//! 并在回合结束、取消或失败时安全吊销授权并回收资源。

use std::path::PathBuf;
use std::sync::Arc;

use woohaa3_protocol::{EngineKind, NormalizedTurnEvent, WireApi};

use crate::home::IsolatedEngineHome;
use crate::redact::{Redactor, SecretString, validate_base_url};
use crate::{
    CancelSignal, EngineError, EngineMcpConfig, EngineRunHooks, EngineRunOutcome, EngineRunRequest,
};

/// 引擎执行结果摘要（等价于 [`EngineRunOutcome`]）。
pub type EngineOutput = EngineRunOutcome;

/// 宿主 OAuth access token 及元数据。
///
/// 凭据 `access_token` 被封装在 [`SecretString`] 中，内存严格受保护，
/// `Debug` 格式化时自动脱敏为 `[REDACTED]`。
#[derive(Clone)]
pub struct OAuthAccessToken {
    /// OAuth access token，内存严格保护。
    pub access_token: SecretString,
    /// 上游 base URL（分发前经 [`validate_base_url`] 校验）。
    pub base_url: String,
    /// 目标模型名。
    pub model: String,
    /// 上游 wire API 协议类型。
    pub wire_api: WireApi,
    /// 可选关联账户 ID。
    pub account_id: Option<String>,
    /// 可选过期时间戳（毫秒 Unix epoch）。
    pub expires_at_ms: Option<u64>,
}

impl std::fmt::Debug for OAuthAccessToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthAccessToken")
            .field("access_token", &"[REDACTED]")
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("wire_api", &self.wire_api)
            .field("account_id", &self.account_id)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// 受控 MCP 服务规格及短期授权。
///
/// `bearer_token` 被封装在 [`SecretString`] 中，`Debug` 格式化时自动脱敏。
#[derive(Clone)]
pub struct McpServerSpec {
    /// MCP 服务名称。
    pub name: String,
    /// MCP 服务端点 URL。
    pub url: String,
    /// 受控 bearer 令牌。
    pub bearer_token: SecretString,
    /// 授权 grant ID，供回合结束时吊销。若未显式指定则默认使用 lease_id。
    pub grant_id: Option<String>,
}

impl McpServerSpec {
    /// 构造新的受控 MCP 服务规格。
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        bearer_token: SecretString,
    ) -> Self {
        Self {
            name: name.into(),
            url: url.into(),
            bearer_token,
            grant_id: None,
        }
    }

    /// 设置可选 grant ID。
    pub fn with_grant_id(mut self, grant_id: impl Into<String>) -> Self {
        self.grant_id = Some(grant_id.into());
        self
    }
}

impl std::fmt::Debug for McpServerSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServerSpec")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("bearer_token", &"[REDACTED]")
            .field("grant_id", &self.grant_id)
            .finish()
    }
}

/// 宿主 OAuth 桥接提供者异步契约。
///
/// 不反向依赖 `woohaa3-cli`，允许上层注入真实的 Host Bridge 或 Mock 实现。
pub trait OAuthBridgeProvider: Send + Sync {
    /// 动态获取 OAuth access token 及元数据（对应 Host Bridge `oauth.access-token`）。
    fn fetch_access_token(
        &self,
        lease_id: &str,
        connection_id: &str,
        credential_epoch: Option<u64>,
    ) -> impl std::future::Future<Output = Result<OAuthAccessToken, EngineError>> + Send;

    /// 动态获取受控 MCP tool grant（对应 Host Bridge `oauth.tool-grant`）。
    fn fetch_tool_grant(
        &self,
        lease_id: &str,
        connection_id: &str,
        scope: &[String],
    ) -> impl std::future::Future<Output = Result<Option<McpServerSpec>, EngineError>> + Send;

    /// 尽力吊销 tool grant（回合完成、取消或失败时调用）。
    fn revoke_tool_grant(
        &self,
        lease_id: &str,
        grant_id: &str,
    ) -> impl std::future::Future<Output = Result<(), EngineError>> + Send;
}

/// 一次 OAuth 驱动的执行回合请求。
///
/// 严格脱敏：`Debug` 格式化永不打印 `prompt` 明文或环境变量值。
#[derive(Clone)]
pub struct OAuthTurnRequest {
    /// 本次回合 ID（同时用于临时隔离 home 目录名）。
    pub turn_id: String,
    /// 宿主租约 ID。
    pub lease_id: String,
    /// 连接会话 ID。
    pub connection_id: String,
    /// 凭据版本纪元（用于检测缓存失效）。
    pub credential_epoch: Option<u64>,
    /// 用户提示词。
    pub prompt: String,
    /// Codex 可执行文件路径。
    pub engine_bin: PathBuf,
    /// 画布/工作区根目录。
    pub workspace_root: PathBuf,
    /// 状态根目录（隔离 home 创建在其下的 `engine-homes/<turn_id>`）。
    pub state_dir: PathBuf,
    /// 申请的工具作用域。
    pub tool_scope: Vec<String>,
    /// 可选推理努力度。
    pub reasoning_effort: Option<String>,
    /// 可选模型名覆盖（优先于 access token 中带有的 model）。
    pub model_override: Option<String>,
    /// 可选 base URL 覆盖（优先于 access token 中带有的 base_url）。
    pub base_url_override: Option<String>,
    /// 透传非敏感环境变量。
    pub env_passthrough: Vec<(String, String)>,
}

impl std::fmt::Debug for OAuthTurnRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let env_keys: Vec<&str> = self
            .env_passthrough
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        f.debug_struct("OAuthTurnRequest")
            .field("turn_id", &self.turn_id)
            .field("lease_id", &self.lease_id)
            .field("connection_id", &self.connection_id)
            .field("credential_epoch", &self.credential_epoch)
            .field("prompt", &"[REDACTED]")
            .field("engine_bin", &self.engine_bin)
            .field("workspace_root", &self.workspace_root)
            .field("state_dir", &self.state_dir)
            .field("tool_scope", &self.tool_scope)
            .field("reasoning_effort", &self.reasoning_effort)
            .field("model_override", &self.model_override)
            .field("base_url_override", &self.base_url_override)
            .field("env_passthrough_keys", &env_keys)
            .finish()
    }
}

/// 执行一次由 OAuth 凭据驱动的原生 Codex turn。
///
/// 安全保证：
/// 1. 动态从 `provider` 获取 `access_token` 与短期 `tool_grant`；
/// 2. 凭据仅以 [`SecretString`] 驻留内存并通过子进程环境变量注入，**绝不写入 config.toml 或任何磁盘文件**；
/// 3. 输出事件与文本经由 [`Redactor`] 全量脱敏；
/// 4. 无论成功、取消还是异常，回合结束均自动清理隔离 `engine-homes` 并吊销 `tool-grant`。
pub async fn run_oauth_turn<P, F>(
    provider: &P,
    req: OAuthTurnRequest,
    cancel: CancelSignal,
    on_event: F,
) -> Result<EngineOutput, EngineError>
where
    P: OAuthBridgeProvider + ?Sized,
    F: Fn(NormalizedTurnEvent) + Send + Sync + 'static,
{
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    // 1. 获取 access_token
    let token = provider
        .fetch_access_token(&req.lease_id, &req.connection_id, req.credential_epoch)
        .await?;

    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    // 2. 获取短期 tool_grant
    let tool_grant = provider
        .fetch_tool_grant(&req.lease_id, &req.connection_id, &req.tool_scope)
        .await?;

    // 3. 运行核心回合逻辑
    let execution_result =
        run_oauth_turn_inner(&req, token, &tool_grant, cancel, on_event).await;

    // 4. 无论成功、失败或取消，尽力吊销 tool grant
    if let Some(grant) = &tool_grant {
        let grant_id = grant.grant_id.as_deref().unwrap_or(req.lease_id.as_str());
        if let Err(err) = provider.revoke_tool_grant(&req.lease_id, grant_id).await {
            tracing::warn!(
                error = %err,
                lease_id = %req.lease_id,
                grant_id = %grant_id,
                "吊销 tool-grant 失败（尽力而为）"
            );
        }
    }

    execution_result
}

async fn run_oauth_turn_inner<F>(
    req: &OAuthTurnRequest,
    token: OAuthAccessToken,
    tool_grant: &Option<McpServerSpec>,
    cancel: CancelSignal,
    on_event: F,
) -> Result<EngineOutput, EngineError>
where
    F: Fn(NormalizedTurnEvent) + Send + Sync + 'static,
{
    if cancel.is_cancelled() {
        return Err(EngineError::Cancelled);
    }

    // 解析并校验 base_url 与 overrides
    let base_url_str = match &req.base_url_override {
        Some(url) if !url.trim().is_empty() => url.as_str(),
        _ => token.base_url.as_str(),
    };
    let base_url = validate_base_url(base_url_str)?;

    let model = match &req.model_override {
        Some(m) if !m.trim().is_empty() => m.clone(),
        _ => token.model.clone(),
    };
    if model.trim().is_empty() {
        return Err(EngineError::InvalidConfig("model 不能为空".to_owned()));
    }
    if req.prompt.trim().is_empty() {
        return Err(EngineError::InvalidConfig("prompt 不能为空".to_owned()));
    }

    // 汇总敏感凭据，构建 Redactor 进行严格脱敏
    let mut secrets = vec![token.access_token.expose().to_owned()];
    if let Some(grant) = tool_grant {
        secrets.push(grant.bearer_token.expose().to_owned());
    }
    let redactor = Redactor::new(secrets);

    // MCP 配置映射（仅在授予 tool_grant 时启用）
    let mcp = tool_grant.as_ref().map(|grant| EngineMcpConfig {
        name: grant.name.clone(),
        url: grant.url.clone(),
        bearer_token: Some(grant.bearer_token.clone()),
    });

    let workspace_bin_dir = req.workspace_root.join(".woohaa3").join("bin");

    let engine_req = EngineRunRequest {
        turn_id: req.turn_id.clone(),
        session_id: req.connection_id.clone(),
        engine: EngineKind::Codex,
        base_url,
        api_key: token.access_token,
        model,
        wire_api: token.wire_api,
        reasoning_effort: req.reasoning_effort.clone(),
        mcp,
        prompt: req.prompt.clone(),
        binary_path: req.engine_bin.clone(),
        node_bin: None,
        native_node_path: None,
        state_dir: req.state_dir.clone(),
        workspace_dir: req.workspace_root.clone(),
        workspace_bin_dir,
        workspace_env: req.env_passthrough.clone(),
    };

    let redactor_for_event = redactor.clone();
    let hooks = EngineRunHooks {
        on_event: Arc::new(move |event| {
            on_event(redactor_for_event.redact_event(event));
        }),
        on_spawn: None,
        cancel,
    };

    // 创建隔离 home 目录，执行 Codex 引擎。离开作用域时 home 自动被 drop 清理。
    let home = IsolatedEngineHome::create(&engine_req.state_dir, &engine_req.turn_id)?;
    crate::codex::run(&engine_req, &home, &redactor, &hooks).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct MockOAuthBridge {
        access_token_calls: Mutex<Vec<(String, String, Option<u64>)>>,
        tool_grant_calls: Mutex<Vec<(String, String, Vec<String>)>>,
        revoke_calls: Mutex<Vec<(String, String)>>,
        token_to_return: Mutex<Option<OAuthAccessToken>>,
        grant_to_return: Mutex<Option<Option<McpServerSpec>>>,
        revoke_error: Mutex<Option<String>>,
    }

    impl MockOAuthBridge {
        fn new() -> Self {
            Self::default()
        }

        fn set_token(&self, token: OAuthAccessToken) {
            *self.token_to_return.lock().unwrap() = Some(token);
        }

        fn set_grant(&self, grant: Option<McpServerSpec>) {
            *self.grant_to_return.lock().unwrap() = Some(grant);
        }
    }

    impl OAuthBridgeProvider for MockOAuthBridge {
        async fn fetch_access_token(
            &self,
            lease_id: &str,
            connection_id: &str,
            credential_epoch: Option<u64>,
        ) -> Result<OAuthAccessToken, EngineError> {
            self.access_token_calls.lock().unwrap().push((
                lease_id.to_owned(),
                connection_id.to_owned(),
                credential_epoch,
            ));
            self.token_to_return
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| EngineError::InvalidConfig("mock token not configured".to_owned()))
        }

        async fn fetch_tool_grant(
            &self,
            lease_id: &str,
            connection_id: &str,
            scope: &[String],
        ) -> Result<Option<McpServerSpec>, EngineError> {
            self.tool_grant_calls.lock().unwrap().push((
                lease_id.to_owned(),
                connection_id.to_owned(),
                scope.to_vec(),
            ));
            self.grant_to_return
                .lock()
                .unwrap()
                .clone()
                .ok_or_else(|| EngineError::InvalidConfig("mock grant not configured".to_owned()))
        }

        async fn revoke_tool_grant(
            &self,
            lease_id: &str,
            grant_id: &str,
        ) -> Result<(), EngineError> {
            self.revoke_calls
                .lock()
                .unwrap()
                .push((lease_id.to_owned(), grant_id.to_owned()));
            if let Some(err) = self.revoke_error.lock().unwrap().clone() {
                return Err(EngineError::InvalidConfig(err));
            }
            Ok(())
        }
    }

    fn write_script(path: &std::path::Path, body: &str) {
        fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn scan_directory_for_secrets(root: &std::path::Path, secrets: &[&str]) -> Vec<(PathBuf, String)> {
        let mut leaks = Vec::new();
        if !root.exists() {
            return leaks;
        }
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(_) => continue,
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    if let Ok(content) = fs::read(&path) {
                        for &secret in secrets {
                            if content
                                .windows(secret.len())
                                .any(|window| window == secret.as_bytes())
                            {
                                leaks.push((path.clone(), secret.to_owned()));
                            }
                        }
                    }
                }
            }
        }
        leaks
    }

    #[tokio::test]
    async fn test_oauth_turn_success_and_zero_disk_leak() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_dir = dir.path().join("workspace");
        let probe_dir = dir.path().join("probe");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();
        fs::create_dir_all(&probe_dir).unwrap();

        let access_secret = "sk-oauth-access-token-12345678";
        let bearer_secret = "mcp-bearer-grant-secret-87654321";

        let fake_codex = dir.path().join("fake-codex");
        write_script(
            &fake_codex,
            r#"#!/bin/sh
set -eu
printf '%s\n' "$OPENAI_API_KEY" > "$WOOHAA3_PROBE_DIR/api_key"
printf '%s\n' "$WOOHAA3_CODEX_MCP_BEARER" > "$WOOHAA3_PROBE_DIR/bearer"
printf '%s\n' "$CODEX_HOME" > "$WOOHAA3_PROBE_DIR/codex_home"

# 检查当前运行时 CODEX_HOME 内的 config.toml，验证不含任何密钥明文
if [ -f "$CODEX_HOME/config.toml" ]; then
    cp "$CODEX_HOME/config.toml" "$WOOHAA3_PROBE_DIR/copied_config.toml"
fi

# 输出事件流：包含涉密字符串，检验 Redactor
cat <<EOF
{"type":"thread.started","thread_id":"thr_oauth_123"}
{"type":"item.started","item":{"type":"command_execution","id":"cmd_1","command":"echo sk-oauth-access-token-12345678"}}
{"type":"item.completed","item":{"type":"command_execution","id":"cmd_1","command":"echo","status":"completed","aggregated_output":"ok"}}
{"type":"item.completed","item":{"type":"agent_message","id":"msg_1","text":"Result with sk-oauth-access-token-12345678 and mcp-bearer-grant-secret-87654321"}}
plain line with sk-oauth-access-token-12345678
EOF
"#,
        );

        let bridge = MockOAuthBridge::new();
        bridge.set_token(OAuthAccessToken {
            access_token: SecretString::new(access_secret),
            base_url: "https://api.example.test/v1".to_owned(),
            model: "gpt-oauth-model".to_owned(),
            wire_api: WireApi::Responses,
            account_id: Some("acc-123".to_owned()),
            expires_at_ms: Some(1800000000000),
        });
        bridge.set_grant(Some(
            McpServerSpec::new(
                "oauth_tools",
                "https://mcp.example.test",
                SecretString::new(bearer_secret),
            )
            .with_grant_id("grant-xyz-789"),
        ));

        let req = OAuthTurnRequest {
            turn_id: "turn-oauth-test".to_owned(),
            lease_id: "lease-001".to_owned(),
            connection_id: "conn-001".to_owned(),
            credential_epoch: Some(42),
            prompt: "do oauth generation".to_owned(),
            engine_bin: fake_codex,
            workspace_root: workspace_dir.clone(),
            state_dir: state_dir.clone(),
            tool_scope: vec!["tool:canvas".to_owned()],
            reasoning_effort: Some("medium".to_owned()),
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![(
                "WOOHAA3_PROBE_DIR".to_owned(),
                probe_dir.display().to_string(),
            )],
        };

        let events = Arc::new(Mutex::new(Vec::new()));
        let events_clone = Arc::clone(&events);
        let cancel = CancelSignal::new();

        let outcome = run_oauth_turn(
            &bridge,
            req,
            cancel,
            move |evt| events_clone.lock().unwrap().push(evt),
        )
        .await
        .unwrap();

        // 1. 验证 provider 调用参数
        assert_eq!(
            bridge.access_token_calls.lock().unwrap().as_slice(),
            &[("lease-001".to_owned(), "conn-001".to_owned(), Some(42))]
        );
        assert_eq!(
            bridge.tool_grant_calls.lock().unwrap().as_slice(),
            &[("lease-001".to_owned(), "conn-001".to_owned(), vec!["tool:canvas".to_owned()])]
        );
        // 验证回合成功后 revoke_tool_grant 被正确调用
        assert_eq!(
            bridge.revoke_calls.lock().unwrap().as_slice(),
            &[("lease-001".to_owned(), "grant-xyz-789".to_owned())]
        );

        // 2. 验证子进程环境变量正确注入了 access_token 与 bearer_token
        let probe_api_key = fs::read_to_string(probe_dir.join("api_key")).unwrap();
        let probe_bearer = fs::read_to_string(probe_dir.join("bearer")).unwrap();
        assert_eq!(probe_api_key.trim(), access_secret);
        assert_eq!(probe_bearer.trim(), bearer_secret);

        // 3. 验证 config.toml 中绝不包含任何 secret 明文
        let copied_config = fs::read_to_string(probe_dir.join("copied_config.toml")).unwrap();
        assert!(!copied_config.contains(access_secret));
        assert!(!copied_config.contains(bearer_secret));
        assert!(copied_config.contains("env_key = \"OPENAI_API_KEY\""));
        assert!(copied_config.contains("bearer_token_env_var = \"WOOHAA3_CODEX_MCP_BEARER\""));

        // 4. 验证整个 state 与 workspace 目录零落盘！临时 home 已彻底清除
        let leaks = scan_directory_for_secrets(&state_dir, &[access_secret, bearer_secret]);
        assert!(leaks.is_empty(), "state_dir 中发现密钥落盘泄漏: {leaks:?}");
        let ws_leaks = scan_directory_for_secrets(&workspace_dir, &[access_secret, bearer_secret]);
        assert!(ws_leaks.is_empty(), "workspace 中发现密钥落盘泄漏: {ws_leaks:?}");
        assert!(
            !state_dir.join("engine-homes").join("turn-oauth-test").exists(),
            "隔离引擎 home 目录必须已完全清除"
        );

        // 5. 验证事件流和最终文本严格脱敏
        assert_eq!(outcome.native_session_id.as_deref(), Some("thr_oauth_123"));
        let final_text = outcome.final_text.unwrap();
        assert!(!final_text.contains(access_secret));
        assert!(!final_text.contains(bearer_secret));
        assert!(final_text.contains("***REDACTED***"));

        let rendered_events = format!("{:?}", events.lock().unwrap());
        assert!(!rendered_events.contains(access_secret));
        assert!(!rendered_events.contains(bearer_secret));
        assert!(rendered_events.contains("***REDACTED***"));
    }

    #[tokio::test]
    async fn test_oauth_turn_failure_revokes_grant_and_cleans_home() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_dir = dir.path().join("workspace");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();

        let access_secret = "sk-oauth-access-token-fail";
        let bearer_secret = "mcp-bearer-grant-fail";

        let fake_codex = dir.path().join("fake-codex-fail");
        write_script(
            &fake_codex,
            r#"#!/bin/sh
echo '{"type":"turn.failed","message":"codex failed with sk-oauth-access-token-fail"}'
echo 'stderr error mcp-bearer-grant-fail' >&2
exit 5
"#,
        );

        let bridge = MockOAuthBridge::new();
        bridge.set_token(OAuthAccessToken {
            access_token: SecretString::new(access_secret),
            base_url: "https://api.example.test/v1".to_owned(),
            model: "gpt-fail-model".to_owned(),
            wire_api: WireApi::Responses,
            account_id: None,
            expires_at_ms: None,
        });
        bridge.set_grant(Some(
            McpServerSpec::new(
                "oauth_tools",
                "https://mcp.example.test",
                SecretString::new(bearer_secret),
            )
            .with_grant_id("grant-fail-123"),
        ));

        let req = OAuthTurnRequest {
            turn_id: "turn-oauth-fail".to_owned(),
            lease_id: "lease-fail".to_owned(),
            connection_id: "conn-fail".to_owned(),
            credential_epoch: None,
            prompt: "do failing task".to_owned(),
            engine_bin: fake_codex,
            workspace_root: workspace_dir,
            state_dir: state_dir.clone(),
            tool_scope: vec![],
            reasoning_effort: None,
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![],
        };

        let err = run_oauth_turn(&bridge, req, CancelSignal::new(), |_| {})
            .await
            .unwrap_err();

        // 验证失败时错误消息脱敏
        match err {
            EngineError::ProcessFailed { code, message } => {
                assert_eq!(code, Some(5));
                assert!(!message.contains(access_secret));
                assert!(message.contains("***REDACTED***"));
            }
            other => panic!("预期 ProcessFailed，实际为: {other:?}"),
        }

        // 验证失败时 revoke_tool_grant 依然被调用
        assert_eq!(
            bridge.revoke_calls.lock().unwrap().as_slice(),
            &[("lease-fail".to_owned(), "grant-fail-123".to_owned())]
        );

        // 验证隔离 home 已清除
        assert!(
            !state_dir.join("engine-homes").join("turn-oauth-fail").exists(),
            "失败后临时 home 必须已被清除"
        );
    }

    #[tokio::test]
    async fn test_oauth_turn_cancel_kills_process_revokes_grant_and_cleans_home() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_dir = dir.path().join("workspace");
        let probe_dir = dir.path().join("probe");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();
        fs::create_dir_all(&probe_dir).unwrap();

        let fake_codex = dir.path().join("fake-codex-block");
        write_script(
            &fake_codex,
            r#"#!/bin/sh
echo "$$" > "$WOOHAA3_PROBE_DIR/pid"
sleep 30
"#,
        );

        let bridge = MockOAuthBridge::new();
        bridge.set_token(OAuthAccessToken {
            access_token: SecretString::new("sk-oauth-token-block"),
            base_url: "https://api.example.test/v1".to_owned(),
            model: "gpt-block-model".to_owned(),
            wire_api: WireApi::Responses,
            account_id: None,
            expires_at_ms: None,
        });
        bridge.set_grant(Some(
            McpServerSpec::new(
                "oauth_tools",
                "https://mcp.example.test",
                SecretString::new("mcp-bearer-block"),
            )
            .with_grant_id("grant-block-999"),
        ));

        let req = OAuthTurnRequest {
            turn_id: "turn-oauth-cancel".to_owned(),
            lease_id: "lease-cancel".to_owned(),
            connection_id: "conn-cancel".to_owned(),
            credential_epoch: None,
            prompt: "do long task".to_owned(),
            engine_bin: fake_codex,
            workspace_root: workspace_dir,
            state_dir: state_dir.clone(),
            tool_scope: vec![],
            reasoning_effort: None,
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![(
                "WOOHAA3_PROBE_DIR".to_owned(),
                probe_dir.display().to_string(),
            )],
        };

        let cancel = CancelSignal::new();
        let cancel_trigger = cancel.clone();

        let turn_fut = run_oauth_turn(&bridge, req, cancel, |_| {});
        tokio::pin!(turn_fut);

        let started = std::time::Instant::now();
        let result = loop {
            tokio::select! {
                res = &mut turn_fut => break res,
                _ = tokio::time::sleep(Duration::from_millis(50)) => {
                    if probe_dir.join("pid").is_file() || started.elapsed() > Duration::from_secs(2) {
                        cancel_trigger.cancel();
                    }
                }
            }
        };

        assert!(matches!(result, Err(EngineError::Cancelled)));

        // 确认子进程已被杀掉
        let pid_str = fs::read_to_string(probe_dir.join("pid")).unwrap();
        let pid: u32 = pid_str.trim().parse().unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            !woohaa3_proc::process_alive(pid),
            "取消后阻塞子进程应已被终结"
        );

        // 验证取消时 revoke_tool_grant 依然被调用
        assert_eq!(
            bridge.revoke_calls.lock().unwrap().as_slice(),
            &[("lease-cancel".to_owned(), "grant-block-999".to_owned())]
        );

        // 验证隔离 home 已清除
        assert!(
            !state_dir.join("engine-homes").join("turn-oauth-cancel").exists(),
            "取消后临时 home 必须已被清除"
        );
    }

    #[test]
    fn test_oauth_turn_debug_strict_redaction() {
        let req = OAuthTurnRequest {
            turn_id: "turn-debug-check".to_owned(),
            lease_id: "lease-debug".to_owned(),
            connection_id: "conn-debug".to_owned(),
            credential_epoch: Some(10),
            prompt: "highly sensitive user prompt 12345".to_owned(),
            engine_bin: PathBuf::from("/bin/codex"),
            workspace_root: PathBuf::from("/workspace"),
            state_dir: PathBuf::from("/state"),
            tool_scope: vec!["scope:read".to_owned()],
            reasoning_effort: None,
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![
                ("MY_SECRET_KEY".to_owned(), "super-secret-value-never-log".to_owned()),
            ],
        };

        let rendered = format!("{req:?}");
        assert!(!rendered.contains("highly sensitive user prompt"));
        assert!(!rendered.contains("super-secret-value-never-log"));
        assert!(rendered.contains("[REDACTED]"));
        assert!(rendered.contains("MY_SECRET_KEY"));

        let token = OAuthAccessToken {
            access_token: SecretString::new("secret-token-xyz"),
            base_url: "https://example.test".to_owned(),
            model: "test-model".to_owned(),
            wire_api: WireApi::Responses,
            account_id: Some("acc-1".to_owned()),
            expires_at_ms: None,
        };
        let token_rendered = format!("{token:?}");
        assert!(!token_rendered.contains("secret-token-xyz"));
        assert!(token_rendered.contains("[REDACTED]"));

        let grant = McpServerSpec::new(
            "mcp-srv",
            "https://mcp.test",
            SecretString::new("secret-bearer-mcp"),
        );
        let grant_rendered = format!("{grant:?}");
        assert!(!grant_rendered.contains("secret-bearer-mcp"));
        assert!(grant_rendered.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn test_oauth_turn_pre_cancelled() {
        let bridge = MockOAuthBridge::new();
        let cancel = CancelSignal::new();
        cancel.cancel();

        let req = OAuthTurnRequest {
            turn_id: "turn-precancel".to_owned(),
            lease_id: "lease-pc".to_owned(),
            connection_id: "conn-pc".to_owned(),
            credential_epoch: None,
            prompt: "cancelled".to_owned(),
            engine_bin: PathBuf::from("/bin/codex"),
            workspace_root: PathBuf::from("/workspace"),
            state_dir: PathBuf::from("/state"),
            tool_scope: vec![],
            reasoning_effort: None,
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![],
        };

        let err = run_oauth_turn(&bridge, req, cancel, |_| {}).await.unwrap_err();
        assert!(matches!(err, EngineError::Cancelled));
        assert!(bridge.access_token_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_oauth_turn_without_tools_and_overrides() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_dir = dir.path().join("workspace");
        let probe_dir = dir.path().join("probe");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();
        fs::create_dir_all(&probe_dir).unwrap();

        let fake_codex = dir.path().join("fake-codex-no-tools");
        write_script(
            &fake_codex,
            r#"#!/bin/sh
set -eu
printf '%s\n' "$*" > "$WOOHAA3_PROBE_DIR/args"
if [ -f "$CODEX_HOME/config.toml" ]; then
    cp "$CODEX_HOME/config.toml" "$WOOHAA3_PROBE_DIR/config.toml"
fi
cat <<EOF
{"type":"thread.started","thread_id":"thr_no_tools"}
{"type":"item.completed","item":{"type":"agent_message","id":"msg_ok","text":"All good without tools"}}
EOF
"#,
        );

        let bridge = MockOAuthBridge::new();
        bridge.set_token(OAuthAccessToken {
            access_token: SecretString::new("sk-test-token-no-tools"),
            base_url: "https://default-api.example.test/v1".to_owned(),
            model: "default-model".to_owned(),
            wire_api: WireApi::Chat,
            account_id: None,
            expires_at_ms: None,
        });
        bridge.set_grant(None); // 纯对话，无工具面

        let req = OAuthTurnRequest {
            turn_id: "turn-no-tools".to_owned(),
            lease_id: "lease-nt".to_owned(),
            connection_id: "conn-nt".to_owned(),
            credential_epoch: None,
            prompt: "chat only".to_owned(),
            engine_bin: fake_codex,
            workspace_root: workspace_dir,
            state_dir: state_dir.clone(),
            tool_scope: vec![],
            reasoning_effort: None,
            model_override: Some("overridden-model".to_owned()),
            base_url_override: Some("https://override-api.example.test/v1".to_owned()),
            env_passthrough: vec![(
                "WOOHAA3_PROBE_DIR".to_owned(),
                probe_dir.display().to_string(),
            )],
        };

        let outcome = run_oauth_turn(&bridge, req, CancelSignal::new(), |_| {})
            .await
            .unwrap();

        assert_eq!(outcome.native_session_id.as_deref(), Some("thr_no_tools"));
        assert!(bridge.revoke_calls.lock().unwrap().is_empty(), "无工具时不应调用 revoke");

        let args = fs::read_to_string(probe_dir.join("args")).unwrap();
        assert!(args.contains("overridden-model"), "model_override 应已生效");

        let config = fs::read_to_string(probe_dir.join("config.toml")).unwrap();
        assert!(config.contains("https://override-api.example.test/v1"), "base_url_override 应已生效");
        assert!(config.contains("wire_api = \"chat\""));
        assert!(!config.contains("mcp_servers"), "无工具时不应配置 MCP server");
        assert!(
            !state_dir.join("engine-homes").join("turn-no-tools").exists(),
            "临时 home 应已清除"
        );
    }

    #[tokio::test]
    async fn test_oauth_turn_revoke_failure_is_resilient() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let workspace_dir = dir.path().join("workspace");
        fs::create_dir_all(&state_dir).unwrap();
        fs::create_dir_all(&workspace_dir).unwrap();

        let fake_codex = dir.path().join("fake-codex-resilient");
        write_script(
            &fake_codex,
            r#"#!/bin/sh
cat <<EOF
{"type":"item.completed","item":{"type":"agent_message","id":"msg_ok","text":"Done"}}
EOF
"#,
        );

        let bridge = MockOAuthBridge::new();
        bridge.set_token(OAuthAccessToken {
            access_token: SecretString::new("sk-test-token-resilient"),
            base_url: "https://api.example.test/v1".to_owned(),
            model: "model".to_owned(),
            wire_api: WireApi::Responses,
            account_id: None,
            expires_at_ms: None,
        });
        bridge.set_grant(Some(
            McpServerSpec::new(
                "oauth_tools",
                "https://mcp.example.test",
                SecretString::new("bearer"),
            )
            .with_grant_id("grant-resilient"),
        ));
        // 模拟 revoke 远端失败
        *bridge.revoke_error.lock().unwrap() = Some("network timeout during revoke".to_owned());

        let req = OAuthTurnRequest {
            turn_id: "turn-resilient".to_owned(),
            lease_id: "lease-res".to_owned(),
            connection_id: "conn-res".to_owned(),
            credential_epoch: None,
            prompt: "do task".to_owned(),
            engine_bin: fake_codex,
            workspace_root: workspace_dir,
            state_dir,
            tool_scope: vec![],
            reasoning_effort: None,
            model_override: None,
            base_url_override: None,
            env_passthrough: vec![],
        };

        // 即使 revoke 失败，执行结果也必须正常返回（尽力而为，不破坏已经成功的回合）
        let outcome = run_oauth_turn(&bridge, req, CancelSignal::new(), |_| {})
            .await
            .unwrap();
        assert_eq!(outcome.final_text.as_deref(), Some("Done"));
        assert_eq!(
            bridge.revoke_calls.lock().unwrap().as_slice(),
            &[("lease-res".to_owned(), "grant-resilient".to_owned())]
        );
    }
}
