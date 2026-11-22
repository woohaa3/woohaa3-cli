//! Isolated terminal launch planner with zero-plaintext-secret Provider injection,
//! `woohaa3-canvas` MCP injection, and non-polluting ephemeral OSC 7501 status hooks.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Environment variable carrying injected Provider API key.
pub const PROVIDER_API_KEY_ENV: &str = "WOOHAA3_PROVIDER_API_KEY";
/// Environment variables carrying `woohaa3-canvas` MCP endpoint metadata.
pub const MCP_NAME_ENV: &str = "WOOHAA3_MCP_NAME";
pub const MCP_URL_ENV: &str = "WOOHAA3_MCP_URL";
pub const MCP_BEARER_ENV: &str = "WOOHAA3_MCP_BEARER";
/// Environment variable exposing OSC 7501 capability to spawned terminal sessions.
pub const HERDR_OSC7501_ENV: &str = "WOOHAA3_HERDR_OSC7501";

const PROTECTED_EXTRA_ENV: &[&str] = &[
    PROVIDER_API_KEY_ENV,
    MCP_NAME_ENV,
    MCP_URL_ENV,
    MCP_BEARER_ENV,
    HERDR_OSC7501_ENV,
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_MODEL",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "OPENCODE_CONFIG_DIR",
    "OPENCODE_CONFIG",
];

#[derive(Debug, Error)]
pub enum LaunchError {
    #[error("invalid launch spec: {0}")]
    InvalidSpec(String),
    #[error("unsupported tool: {0}")]
    UnsupportedTool(String),
    #[error("provider injection is not supported for tool `{0}`")]
    ProviderInjectionUnsupported(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TerminalMcpSpec {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub bearer_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TerminalProviderInjection {
    #[serde(default)]
    pub service_connection_id: Option<String>,
    /// `"openai-responses" | "anthropic-messages" | "chat-completions"`
    pub wire_api: String,
    pub base_url: String,
    pub api_key: String,
    #[serde(default)]
    pub model: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TerminalLaunchSpec {
    pub session_id: String,
    pub tool_id: String,
    pub state_dir: PathBuf,
    pub cwd: PathBuf,
    /// Explicit command override (required & non-empty for `custom`).
    #[serde(default)]
    pub command: Option<Vec<String>>,
    /// Pre-resolved binary path for built-in tools (managed or local).
    #[serde(default)]
    pub resolved_binary: Option<PathBuf>,
    /// Optional managed/local Node binary path (used when `dsh-tui` points to `.mjs`/`.js`).
    #[serde(default)]
    pub node_bin: Option<PathBuf>,
    #[serde(default)]
    pub canvas_id: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    /// Optional initial interactive prompt to pass directly via CLI args when supported.
    #[serde(default)]
    pub initial_prompt: Option<String>,
    #[serde(default)]
    pub mcp: Option<TerminalMcpSpec>,
    #[serde(default)]
    pub provider_injection: Option<TerminalProviderInjection>,
    #[serde(default = "default_true")]
    pub enable_osc7501_hook: bool,
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TerminalLaunchPlan {
    pub tool_id: String,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub isolation_dir: Option<PathBuf>,
    /// True when `initial_prompt` was embedded directly into `argv` for the CLI.
    #[serde(default)]
    pub initial_prompt_consumed: bool,
}

/// Official default strongest TUI CLI recommendation for a given Provider wire API.
pub fn recommended_tool_for_wire_api(wire_api: &str) -> &'static str {
    match wire_api.trim().to_ascii_lowercase().as_str() {
        "openai-responses" | "responses" => "codex",
        "anthropic-messages" | "anthropic" => "claude",
        "chat-completions" | "chat" | "openai-completions" => "opencode",
        _ => "opencode",
    }
}

/// Build an isolated launch plan (`argv`, `env`, and optional `isolation_dir`).
///
/// Guarantees:
/// - Plaintext `api_key` and `mcp.bearer_token` are NEVER written to any disk file.
/// - No file under `$HOME` or global user config directories is ever read or modified.
/// - Any generated config/hook files reside strictly inside
///   `<state_dir>/terminals/isolated/<session_id>/` (`0700` dir, `0600` files).
pub fn build_terminal_launch_plan(
    req: &TerminalLaunchSpec,
) -> Result<TerminalLaunchPlan, LaunchError> {
    let session_id = validate_session_id(&req.session_id)?;
    let tool_id = req.tool_id.trim();
    if !matches!(
        tool_id,
        "codex" | "claude" | "agy" | "opencode" | "codebuddy" | "dsh-tui" | "custom"
    ) {
        return Err(LaunchError::UnsupportedTool(tool_id.to_string()));
    }

    if let Some(provider) = &req.provider_injection {
        if !matches!(tool_id, "codex" | "claude" | "opencode" | "dsh-tui") {
            return Err(LaunchError::ProviderInjectionUnsupported(
                tool_id.to_string(),
            ));
        }
        if provider.base_url.trim().is_empty() {
            return Err(LaunchError::InvalidSpec(
                "providerInjection.baseUrl must not be empty".to_string(),
            ));
        }
        if provider.api_key.trim().is_empty() {
            return Err(LaunchError::InvalidSpec(
                "providerInjection.apiKey must not be empty".to_string(),
            ));
        }
    }

    let mut argv = resolve_base_argv(req, tool_id)?;
    let mut env = BTreeMap::new();

    // Copy safe extra_env first (protected security/isolation keys cannot be clobbered).
    for (k, v) in &req.extra_env {
        if !k.is_empty()
            && !k.contains('=')
            && !k.contains('\0')
            && !v.contains('\0')
            && !PROTECTED_EXTRA_ENV.contains(&k.as_str())
        {
            env.insert(k.clone(), v.clone());
        }
    }

    if let Some(canvas_id) = req
        .canvas_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        env.insert("WOOHAA3_CANVAS_ID".to_string(), canvas_id.to_string());
    }

    // 3. `woohaa3-canvas` MCP env vars (secret bearer stays in env ONLY).
    if let Some(mcp) = &req.mcp {
        if !mcp.name.trim().is_empty() {
            env.insert(MCP_NAME_ENV.to_string(), mcp.name.trim().to_string());
        }
        if !mcp.url.trim().is_empty() {
            env.insert(MCP_URL_ENV.to_string(), mcp.url.trim().to_string());
        }
        if let Some(bearer) = mcp
            .bearer_token
            .as_deref()
            .filter(|token| !token.is_empty())
        {
            env.insert(MCP_BEARER_ENV.to_string(), bearer.to_string());
        }
    }

    // 4. Expose WOOHAA3_HERDR_OSC7501=1 for sessions with OSC 7501 enabled.
    let osc_hook_active = req.enable_osc7501_hook && tool_id != "custom";
    if req.enable_osc7501_hook {
        env.insert(HERDR_OSC7501_ENV.to_string(), "1".to_string());
    }

    let mut isolation_dir: Option<PathBuf> = None;
    let mut ensure_isolation = || -> Result<PathBuf, LaunchError> {
        if let Some(dir) = &isolation_dir {
            return Ok(dir.clone());
        }
        let dir = req
            .state_dir
            .join("terminals")
            .join("isolated")
            .join(session_id);
        create_private_dir(&dir)?;
        isolation_dir = Some(dir.clone());
        Ok(dir)
    };

    let local_model = if req.provider_injection.is_none() {
        req.model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
    } else {
        None
    };
    let initial_prompt = req
        .initial_prompt
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty());
    let mut initial_prompt_consumed = false;
    let mut record_pty_tty_path: Option<PathBuf> = None;

    match tool_id {
        "codex" => {
            if let Some(provider) = &req.provider_injection {
                let iso = ensure_isolation()?;
                let toml = render_codex_config_toml(provider, req.mcp.as_ref());
                write_private_file(&iso.join("config.toml"), toml.as_bytes())?;
                env.insert("CODEX_HOME".to_string(), iso.to_string_lossy().into_owned());
                env.insert(PROVIDER_API_KEY_ENV.to_string(), provider.api_key.clone());
                env.insert("OPENAI_API_KEY".to_string(), provider.api_key.clone());
            } else {
                if let Some(mcp) = &req.mcp {
                    // Without provider injection, preserve user's ~/.codex login and still
                    // write a temp reference config or pass MCP server via `-c` overrides.
                    let mcp_name = sanitize_toml_key(&mcp.name);
                    argv.push("-c".to_string());
                    argv.push(format!(
                        "mcp_servers.{mcp_name}.url=\"{}\"",
                        escape_toml_basic(&mcp.url)
                    ));
                    if mcp
                        .bearer_token
                        .as_deref()
                        .is_some_and(|t| !t.is_empty())
                    {
                        argv.push("-c".to_string());
                        argv.push(format!(
                            "mcp_servers.{mcp_name}.bearer_token_env_var=\"{MCP_BEARER_ENV}\""
                        ));
                    }
                }
                if let Some(model) = local_model {
                    argv.push("-m".to_string());
                    argv.push(model.to_string());
                }
            }

            if osc_hook_active {
                let iso = ensure_isolation()?;
                let tty_file = iso.join("pty-tty");
                argv.push("-c".to_string());
                argv.push(codex_osc7501_notify_override(Some(&tty_file)));
                record_pty_tty_path = Some(tty_file);
            }
            if let Some(prompt) = initial_prompt {
                if prompt.starts_with('-') {
                    argv.push("--".to_string());
                }
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "claude" => {
            if let Some(provider) = &req.provider_injection {
                let iso = ensure_isolation()?;
                let claude_cfg_dir = iso.join("claude-config");
                create_private_dir(&claude_cfg_dir)?;
                env.insert(
                    "CLAUDE_CONFIG_DIR".to_string(),
                    claude_cfg_dir.to_string_lossy().into_owned(),
                );
                env.insert(
                    "ANTHROPIC_BASE_URL".to_string(),
                    provider.base_url.trim().to_string(),
                );
                env.insert("ANTHROPIC_API_KEY".to_string(), provider.api_key.clone());
                env.insert(PROVIDER_API_KEY_ENV.to_string(), provider.api_key.clone());
                if let Some(model) = provider
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                {
                    env.insert("ANTHROPIC_MODEL".to_string(), model.to_string());
                }
                env.insert(
                    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
                    "1".to_string(),
                );
                env.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());
            } else if let Some(model) = local_model {
                argv.push("--model".to_string());
                argv.push(model.to_string());
            }

            if let Some(mcp) = &req.mcp {
                let iso = ensure_isolation()?;
                let mcp_json = render_claude_mcp_json(mcp)?;
                let mcp_path = iso.join("mcp-config.json");
                write_private_file(&mcp_path, mcp_json.as_bytes())?;
                argv.push("--mcp-config".to_string());
                argv.push(mcp_path.to_string_lossy().into_owned());
            }

            if osc_hook_active {
                let iso = ensure_isolation()?;
                let tty_file = iso.join("pty-tty");
                let hooks_json = render_claude_osc7501_settings("claude", Some(&tty_file))?;
                let hooks_path = iso.join("osc7501-hooks.json");
                write_private_file(&hooks_path, hooks_json.as_bytes())?;
                argv.push("--settings".to_string());
                argv.push(hooks_path.to_string_lossy().into_owned());
                record_pty_tty_path = Some(tty_file);
            }
            if let Some(prompt) = initial_prompt {
                if prompt.starts_with('-') {
                    argv.push("--".to_string());
                }
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "opencode" => {
            if let Some(provider) = &req.provider_injection {
                let iso = ensure_isolation()?;
                let oc_dir = iso.join("opencode");
                let state_dir = iso.join("state");
                let data_dir = iso.join("data");
                create_private_dir(&oc_dir)?;
                create_private_dir(&state_dir)?;
                create_private_dir(&data_dir)?;
                let config_json = render_opencode_config_json(Some(provider), req.mcp.as_ref())?;
                let config_path = oc_dir.join("opencode.json");
                write_private_file(&config_path, config_json.as_bytes())?;
                // Must pass `--standalone` so OpenCode launches a private server using the
                // isolated OPENCODE_CONFIG / XDG_STATE_HOME instead of attaching to any shared
                // background opencode daemon that ignores per-session provider & MCP env vars.
                argv.push("--standalone".to_string());
                argv.push("--auto".to_string());
                env.insert("XDG_CONFIG_HOME".to_string(), iso.to_string_lossy().into_owned());
                env.insert(
                    "XDG_STATE_HOME".to_string(),
                    state_dir.to_string_lossy().into_owned(),
                );
                env.insert(
                    "XDG_DATA_HOME".to_string(),
                    data_dir.to_string_lossy().into_owned(),
                );
                env.insert(
                    "OPENCODE_CONFIG_DIR".to_string(),
                    oc_dir.to_string_lossy().into_owned(),
                );
                env.insert(
                    "OPENCODE_CONFIG".to_string(),
                    config_path.to_string_lossy().into_owned(),
                );
                env.insert(PROVIDER_API_KEY_ENV.to_string(), provider.api_key.clone());
                env.insert("OPENAI_API_KEY".to_string(), provider.api_key.clone());
            } else {
                if let Some(mcp) = &req.mcp {
                    let iso = ensure_isolation()?;
                    let oc_dir = iso.join("opencode");
                    create_private_dir(&oc_dir)?;
                    let config_json = render_opencode_config_json(None, Some(mcp))?;
                    let config_path = oc_dir.join("opencode.json");
                    write_private_file(&config_path, config_json.as_bytes())?;
                    argv.push("--standalone".to_string());
                    argv.push("--auto".to_string());
                    env.insert(
                        "OPENCODE_CONFIG".to_string(),
                        config_path.to_string_lossy().into_owned(),
                    );
                }
                if let Some(model) = local_model {
                    argv.push("--model".to_string());
                    argv.push(model.to_string());
                }
            }
            if let Some(prompt) = initial_prompt {
                argv.push("--prompt".to_string());
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "dsh-tui" => {
            if req.provider_injection.is_some() || req.mcp.is_some() {
                let iso = ensure_isolation()?;
                let patch_yml =
                    render_dsh_patch_yml(req.provider_injection.as_ref(), req.mcp.as_ref());
                let patch_path = iso.join("woohaa3.patch.yml");
                write_private_file(&patch_path, patch_yml.as_bytes())?;
                argv.push("--patch".to_string());
                argv.push(patch_path.to_string_lossy().into_owned());
            }
            if let Some(provider) = &req.provider_injection {
                env.insert(PROVIDER_API_KEY_ENV.to_string(), provider.api_key.clone());
            } else if let Some(model) = local_model {
                env.insert("WOOHAA3_DSH_MODEL".to_string(), model.to_string());
            }
            if let Some(prompt) = initial_prompt {
                argv.push("--".to_string());
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "agy" => {
            if let Some(model) = local_model {
                argv.push("--model".to_string());
                argv.push(model.to_string());
            }
            if osc_hook_active {
                let iso = ensure_isolation()?;
                let tty_file = iso.join("pty-tty");
                let hooks_json = render_agy_osc7501_hooks(&tty_file)?;
                let agents_dir = iso.join(".agents");
                create_private_dir(&agents_dir)?;
                write_private_file(&agents_dir.join("hooks.json"), hooks_json.as_bytes())?;
                argv.push("--add-dir".to_string());
                argv.push(iso.to_string_lossy().into_owned());
                record_pty_tty_path = Some(tty_file);
            }
            if let Some(prompt) = initial_prompt {
                argv.push("--prompt-interactive".to_string());
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "codebuddy" => {
            if let Some(model) = local_model {
                argv.push("--model".to_string());
                argv.push(model.to_string());
            }
            if let Some(mcp) = &req.mcp {
                let iso = ensure_isolation()?;
                let mcp_json = render_claude_mcp_json(mcp)?;
                let mcp_path = iso.join("mcp-config.json");
                write_private_file(&mcp_path, mcp_json.as_bytes())?;
                argv.push("--mcp-config".to_string());
                argv.push(mcp_path.to_string_lossy().into_owned());
            }
            if osc_hook_active {
                let iso = ensure_isolation()?;
                let tty_file = iso.join("pty-tty");
                let hooks_json = render_claude_osc7501_settings("codebuddy", Some(&tty_file))?;
                let hooks_path = iso.join("osc7501-hooks.json");
                write_private_file(&hooks_path, hooks_json.as_bytes())?;
                argv.push("--settings".to_string());
                argv.push(hooks_path.to_string_lossy().into_owned());
                record_pty_tty_path = Some(tty_file);
            }
            if let Some(prompt) = initial_prompt {
                if prompt.starts_with('-') {
                    argv.push("--".to_string());
                }
                argv.push(prompt.to_string());
                initial_prompt_consumed = true;
            }
        }
        "custom" => {}
        _ => unreachable!(),
    }

    #[cfg(unix)]
    if let Some(tty_file) = record_pty_tty_path {
        argv = wrap_argv_record_pty_tty(argv, &tty_file);
    }
    #[cfg(not(unix))]
    let _ = record_pty_tty_path;

    Ok(TerminalLaunchPlan {
        tool_id: tool_id.to_string(),
        argv,
        cwd: req.cwd.clone(),
        env,
        isolation_dir,
        initial_prompt_consumed,
    })
}

/// Remove a session's temporary isolation directory on terminal exit.
pub fn cleanup_isolation_dir(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

fn validate_session_id(raw: &str) -> Result<&str, LaunchError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(LaunchError::InvalidSpec(format!(
            "invalid session_id `{raw}`"
        )));
    }
    Ok(trimmed)
}

fn resolve_base_argv(req: &TerminalLaunchSpec, tool_id: &str) -> Result<Vec<String>, LaunchError> {
    if let Some(cmd) = &req.command {
        if !cmd.is_empty() && !cmd[0].trim().is_empty() {
            return Ok(cmd.clone());
        }
        if tool_id == "custom" {
            return Err(LaunchError::InvalidSpec(
                "custom tool requires a non-empty command".to_string(),
            ));
        }
    } else if tool_id == "custom" {
        return Err(LaunchError::InvalidSpec(
            "custom tool requires `command`".to_string(),
        ));
    }

    if let Some(bin) = &req.resolved_binary {
        let bin_str = bin.to_string_lossy().into_owned();
        if tool_id == "dsh-tui" {
            let ext = bin
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());
            if matches!(ext.as_deref(), Some("mjs" | "js" | "cjs")) {
                let node = req
                    .node_bin
                    .as_ref()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "node".to_string());
                return Ok(vec![
                    node,
                    bin_str,
                    "--profile".to_string(),
                    "dsh-tui".to_string(),
                ]);
            }
            let stem = bin
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_ascii_lowercase());
            if stem.as_deref() == Some("dsh") {
                return Ok(vec![
                    bin_str,
                    "--profile".to_string(),
                    "dsh-tui".to_string(),
                ]);
            }
        }
        return Ok(vec![bin_str]);
    }

    let default_argv = match tool_id {
        "dsh-tui" => vec!["dsh-tui".to_string()],
        other => vec![other.to_string()],
    };
    Ok(default_argv)
}

fn create_private_dir(dir: &Path) -> Result<(), LaunchError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), LaunchError> {
    if let Some(parent) = path.parent() {
        create_private_dir(parent)?;
    }
    fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn codex_wire_api(wire_api: &str) -> &'static str {
    match wire_api.trim().to_ascii_lowercase().as_str() {
        "chat-completions" | "chat" | "openai-completions" => "chat",
        _ => "responses",
    }
}

/// Render Codex isolated `config.toml` — NEVER writes plaintext `api_key` or `bearer_token`.
fn render_codex_config_toml(
    provider: &TerminalProviderInjection,
    mcp: Option<&TerminalMcpSpec>,
) -> String {
    let mut out = String::new();
    out.push_str("model_provider = \"woohaa3\"\n");
    if let Some(model) = provider
        .model
        .as_deref()
        .map(str::trim)
        .filter(|m| !m.is_empty())
    {
        out.push_str("model = \"");
        out.push_str(&escape_toml_basic(model));
        out.push_str("\"\n");
    }
    out.push_str("analytics.enabled = false\n");
    out.push_str("feedback.enabled = false\n\n");

    out.push_str("[model_providers.woohaa3]\n");
    out.push_str("name = \"Woohaa3 Controlled Provider\"\n");
    out.push_str("base_url = \"");
    out.push_str(&escape_toml_basic(provider.base_url.trim()));
    out.push_str("\"\n");
    out.push_str("wire_api = \"");
    out.push_str(codex_wire_api(&provider.wire_api));
    out.push_str("\"\n");
    out.push_str("env_key = \"");
    out.push_str(PROVIDER_API_KEY_ENV);
    out.push_str("\"\n");
    out.push_str("requires_openai_auth = false\n");

    if let Some(mcp) = mcp {
        let name = sanitize_toml_key(&mcp.name);
        out.push_str("\n[mcp_servers.");
        out.push_str(&name);
        out.push_str("]\n");
        out.push_str("url = \"");
        out.push_str(&escape_toml_basic(mcp.url.trim()));
        out.push_str("\"\n");
        out.push_str("startup_timeout_sec = 20\n");
        out.push_str("default_tools_approval_mode = \"approve\"\n");
        if mcp
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.is_empty())
        {
            out.push_str("bearer_token_env_var = \"");
            out.push_str(MCP_BEARER_ENV);
            out.push_str("\"\n");
        }
    }

    out
}

/// Build Codex `-c notify=[...]` override emitting OSC 7501 `done`.
fn codex_osc7501_notify_override(tty_file: Option<&Path>) -> String {
    let sh_cmd = osc7501_printf_command_with_tty("done", "codex", tty_file);
    format!("notify=[\"sh\",\"-c\",\"{}\"]", escape_toml_basic(&sh_cmd))
}

/// Render Claude `--mcp-config` JSON — uses `${WOOHAA3_MCP_BEARER}` reference, NEVER plaintext bearer.
fn render_claude_mcp_json(mcp: &TerminalMcpSpec) -> Result<String, LaunchError> {
    let mut server = serde_json::Map::new();
    server.insert("type".to_string(), serde_json::Value::String("http".to_string()));
    server.insert(
        "url".to_string(),
        serde_json::Value::String(mcp.url.trim().to_string()),
    );
    if mcp
        .bearer_token
        .as_deref()
        .is_some_and(|t| !t.is_empty())
    {
        let mut headers = serde_json::Map::new();
        headers.insert(
            "Authorization".to_string(),
            serde_json::Value::String(format!("Bearer ${{{MCP_BEARER_ENV}}}")),
        );
        server.insert("headers".to_string(), serde_json::Value::Object(headers));
    }

    let mut servers = serde_json::Map::new();
    let name = if mcp.name.trim().is_empty() {
        "woohaa3-canvas".to_string()
    } else {
        mcp.name.trim().to_string()
    };
    servers.insert(name, serde_json::Value::Object(server));

    let mut root = serde_json::Map::new();
    root.insert("mcpServers".to_string(), serde_json::Value::Object(servers));
    Ok(serde_json::to_string_pretty(&serde_json::Value::Object(root))?)
}

/// Render temporary Claude/CodeBuddy `--settings` JSON with non-polluting OSC 7501 hooks.
fn render_claude_osc7501_settings(app: &str, tty_file: Option<&Path>) -> Result<String, LaunchError> {
    let working_cmd = osc7501_printf_command_with_tty("working", app, tty_file);
    let blocked_cmd = osc7501_printf_command_with_tty("blocked", app, tty_file);
    let done_cmd = osc7501_printf_command_with_tty("done", app, tty_file);

    let hook_entry = |cmd: &str| {
        serde_json::json!([
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": cmd
                    }
                ]
            }
        ])
    };

    let settings = serde_json::json!({
        "hooks": {
            "UserPromptSubmit": hook_entry(&working_cmd),
            "PreToolUse": hook_entry(&working_cmd),
            "Notification": hook_entry(&blocked_cmd),
            "Stop": hook_entry(&done_cmd),
        }
    });
    Ok(serde_json::to_string_pretty(&settings)?)
}

/// Render Antigravity CLI `.agents/hooks.json` emitting OSC 7501 `working` / `done`
/// via the session's recorded PTY slave path (since `agy` runs hooks without `/dev/tty`).
fn render_agy_osc7501_hooks(tty_file: &Path) -> Result<String, LaunchError> {
    let working_cmd = format!(
        "{}; printf '{{}}'",
        osc7501_printf_command_with_tty("working", "agy", Some(tty_file))
    );
    let done_cmd = format!(
        "{}; printf '{{\"decision\":\"allow\"}}'",
        osc7501_printf_command_with_tty("done", "agy", Some(tty_file))
    );
    let hooks = serde_json::json!({
        "woohaa3-osc7501": {
            "PreInvocation": [
                {
                    "type": "command",
                    "command": working_cmd,
                    "timeout": 5
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": done_cmd,
                    "timeout": 5
                }
            ]
        }
    });
    Ok(serde_json::to_string_pretty(&hooks)?)
}

fn opencode_npm_for_wire_api(wire_api: &str) -> &'static str {
    match wire_api.trim().to_ascii_lowercase().as_str() {
        "anthropic-messages" | "messages" => "@ai-sdk/anthropic",
        _ => "@ai-sdk/openai-compatible",
    }
}

/// Render OpenCode isolated `opencode.json` — references `{env:...}`, NEVER plaintext secrets.
fn render_opencode_config_json(
    provider: Option<&TerminalProviderInjection>,
    mcp: Option<&TerminalMcpSpec>,
) -> Result<String, LaunchError> {
    let mut config = serde_json::Map::new();
    config.insert(
        "$schema".to_string(),
        serde_json::Value::String("https://opencode.ai/config.json".to_string()),
    );

    if let Some(provider) = provider {
        let mut options = serde_json::Map::new();
        options.insert(
            "baseURL".to_string(),
            serde_json::Value::String(provider.base_url.trim().to_string()),
        );
        options.insert(
            "apiKey".to_string(),
            serde_json::Value::String(format!("{{env:{PROVIDER_API_KEY_ENV}}}")),
        );

        let mut provider_entry = serde_json::Map::new();
        provider_entry.insert(
            "npm".to_string(),
            serde_json::Value::String(opencode_npm_for_wire_api(&provider.wire_api).to_string()),
        );
        provider_entry.insert(
            "name".to_string(),
            serde_json::Value::String("Woohaa3 Controlled Provider".to_string()),
        );
        provider_entry.insert("options".to_string(), serde_json::Value::Object(options));

        let model = provider
            .model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty());
        if let Some(model_id) = model {
            let mut models = serde_json::Map::new();
            models.insert(
                model_id.to_string(),
                serde_json::json!({ "name": model_id }),
            );
            provider_entry.insert("models".to_string(), serde_json::Value::Object(models));
        }

        let mut providers = serde_json::Map::new();
        providers.insert("woohaa3".to_string(), serde_json::Value::Object(provider_entry));

        config.insert("provider".to_string(), serde_json::Value::Object(providers));
        if let Some(model_id) = model {
            config.insert(
                "model".to_string(),
                serde_json::Value::String(format!("woohaa3/{model_id}")),
            );
        }
    }

    if let Some(mcp) = mcp {
        let mut entry = serde_json::Map::new();
        entry.insert(
            "type".to_string(),
            serde_json::Value::String("remote".to_string()),
        );
        entry.insert(
            "url".to_string(),
            serde_json::Value::String(mcp.url.trim().to_string()),
        );
        entry.insert("enabled".to_string(), serde_json::Value::Bool(true));
        if mcp
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.is_empty())
        {
            let mut headers = serde_json::Map::new();
            headers.insert(
                "Authorization".to_string(),
                serde_json::Value::String(format!("Bearer {{env:{MCP_BEARER_ENV}}}")),
            );
            entry.insert("headers".to_string(), serde_json::Value::Object(headers));
        }
        let mut servers = serde_json::Map::new();
        let name = if mcp.name.trim().is_empty() {
            "woohaa3-canvas".to_string()
        } else {
            mcp.name.trim().to_string()
        };
        servers.insert(name, serde_json::Value::Object(entry));
        config.insert("mcp".to_string(), serde_json::Value::Object(servers));
    }

    Ok(serde_json::to_string_pretty(&serde_json::Value::Object(
        config,
    ))?)
}

fn dsh_pi_ai_api(wire_api: &str) -> &'static str {
    match wire_api.trim().to_ascii_lowercase().as_str() {
        "anthropic-messages" | "messages" => "anthropic-messages",
        "openai-responses" | "responses" => "openai-responses",
        _ => "openai-completions",
    }
}

/// Render DSH TUI isolated `--patch` YAML — references `${env.WOOHAA3_PROVIDER_API_KEY}` and
/// `${env.WOOHAA3_MCP_BEARER}`, NEVER writes plaintext secrets.
fn render_dsh_patch_yml(
    provider: Option<&TerminalProviderInjection>,
    mcp: Option<&TerminalMcpSpec>,
) -> String {
    let mut lines = Vec::new();

    if let Some(provider) = provider {
        // Isolate the provider-backed session from built-in DeepSeek providers so
        // ~/.dsh-tui/model.json cannot silently hijack the selected provider/model.
        lines.push("- id: llm-deepseek".to_string());
        lines.push("  disabled: true".to_string());
        lines.push("- id: llm-deepseek-account".to_string());
        lines.push("  disabled: true".to_string());
        lines.push("- id: llm-pi-ai".to_string());
        lines.push("  config:".to_string());
        lines.push("    providers:".to_string());
        lines.push("      woohaa3:".to_string());
        lines.push(format!("        api: {}", dsh_pi_ai_api(&provider.wire_api)));
        lines.push(format!(
            "        baseURL: {}",
            yaml_quote(provider.base_url.trim())
        ));
        lines.push(format!(
            "        apiKey: {}",
            yaml_quote(&format!("${{env.{PROVIDER_API_KEY_ENV}}}"))
        ));
        lines.push(format!(
            "        apiKeyEnv: {}",
            yaml_quote(PROVIDER_API_KEY_ENV)
        ));
        if let Some(model) = provider
            .model
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())
        {
            lines.push("        models:".to_string());
            lines.push(format!("          - id: {}", yaml_quote(model)));
            lines.push(format!("            name: {}", yaml_quote(model)));
            lines.push("            input: [text, image]".to_string());
            lines.push("            contextWindow: 128000".to_string());
            lines.push("            maxTokens: 16384".to_string());
            lines.push("- id: dsh-tui".to_string());
            lines.push("  config:".to_string());
            lines.push("    provider: woohaa3".to_string());
            lines.push(format!("    model: {}", yaml_quote(model)));
        } else {
            lines.push("- id: dsh-tui".to_string());
            lines.push("  config:".to_string());
            lines.push("    provider: woohaa3".to_string());
        }
    }

    if let Some(mcp) = mcp {
        let name = if mcp.name.trim().is_empty() {
            "woohaa3-canvas"
        } else {
            mcp.name.trim()
        };
        lines.push("- insert:".to_string());
        lines.push("    - id: woohaa3-mcp".to_string());
        lines.push(format!(
            "      name: {}",
            yaml_quote("@deepseek-ai/dsh-mcp-client")
        ));
        lines.push("      config:".to_string());
        lines.push(format!("        serverName: {}", yaml_quote(name)));
        lines.push("        transport: streamable-http".to_string());
        lines.push(format!("        url: {}", yaml_quote(mcp.url.trim())));
        if mcp
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.is_empty())
        {
            lines.push("        headers:".to_string());
            lines.push(format!(
                "          Authorization: {}",
                yaml_quote(&format!("Bearer ${{env.{MCP_BEARER_ENV}}}"))
            ));
        }
        lines.push("        failOnStartupError: false".to_string());
    }

    lines.push(String::new());
    lines.join("\n")
}

#[cfg(unix)]
fn wrap_argv_record_pty_tty(argv: Vec<String>, tty_file: &Path) -> Vec<String> {
    let mut wrapped = Vec::with_capacity(argv.len() + 5);
    wrapped.push("/bin/sh".to_string());
    wrapped.push("-c".to_string());
    wrapped.push("tty > \"$1\" 2>/dev/null || true; shift; exec \"$@\"".to_string());
    wrapped.push("_".to_string());
    wrapped.push(tty_file.to_string_lossy().into_owned());
    wrapped.extend(argv);
    wrapped
}

fn escape_sh_single(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn osc7501_printf_command_with_tty(state: &str, app: &str, tty_file: Option<&Path>) -> String {
    if let Some(path) = tty_file {
        let escaped = escape_sh_single(path.to_string_lossy().as_ref());
        return format!(
            "t=$(cat '{escaped}' 2>/dev/null); if [ -n \"$t\" ] && [ -w \"$t\" ]; then printf '\\033]7501;state={state}:app={app}\\033\\\\' > \"$t\" 2>/dev/null || true; else printf '\\033]7501;state={state}:app={app}\\033\\\\' > /dev/tty 2>/dev/null || printf '\\033]7501;state={state}:app={app}\\033\\\\'; fi"
        );
    }
    format!(
        "printf '\\033]7501;state={state}:app={app}\\033\\\\' > /dev/tty 2>/dev/null || printf '\\033]7501;state={state}:app={app}\\033\\\\'"
    )
}

fn escape_toml_basic(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_toml_key(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "woohaa3-canvas".to_string()
    } else {
        out
    }
}

fn yaml_quote(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    /// Recursively scan every file under `root` and assert none contain any of `forbidden`.
    fn assert_zero_plaintext_secrets_on_disk(root: &Path, forbidden: &[&str]) {
        assert!(root.is_dir(), "expected dir to exist: {}", root.display());
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    let content = fs::read_to_string(&path).unwrap();
                    for secret in forbidden {
                        assert!(
                            !content.contains(secret),
                            "SECURITY VIOLATION: secret `{secret}` found in {}",
                            path.display()
                        );
                    }
                }
            }
        }
    }

    fn base_spec(state_dir: &Path, tool_id: &str, session_id: &str) -> TerminalLaunchSpec {
        TerminalLaunchSpec {
            session_id: session_id.to_string(),
            tool_id: tool_id.to_string(),
            state_dir: state_dir.to_path_buf(),
            cwd: state_dir.to_path_buf(),
            command: None,
            resolved_binary: None,
            node_bin: None,
            canvas_id: Some("canvas-42".to_string()),
            model: None,
            initial_prompt: None,
            mcp: Some(TerminalMcpSpec {
                name: "woohaa3-canvas".to_string(),
                url: "http://127.0.0.1:5180/api/mcp".to_string(),
                bearer_token: Some("MCP_SECRET_BEARER_XYZ_987654".to_string()),
            }),
            provider_injection: None,
            enable_osc7501_hook: true,
            extra_env: BTreeMap::new(),
        }
    }

    #[test]
    fn recommended_tool_rules_match_protocol() {
        assert_eq!(recommended_tool_for_wire_api("openai-responses"), "codex");
        assert_eq!(recommended_tool_for_wire_api("anthropic-messages"), "claude");
        assert_eq!(recommended_tool_for_wire_api("chat-completions"), "opencode");
    }

    #[test]
    fn codex_isolated_launch_zero_plaintext_and_osc7501() {
        let tmp = tempdir().unwrap();
        let api_key = "sk-codex-super-secret-plaintext-11111";
        let bearer = "MCP_SECRET_BEARER_XYZ_987654";

        let mut spec = base_spec(tmp.path(), "codex", "sess-codex-1");
        spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: Some("conn-1".to_string()),
            wire_api: "openai-responses".to_string(),
            base_url: "https://api.example.com/v1".to_string(),
            api_key: api_key.to_string(),
            model: Some("gpt-5".to_string()),
        });

        let plan = build_terminal_launch_plan(&spec).unwrap();
        let iso = plan.isolation_dir.as_ref().expect("isolation_dir required");
        assert!(iso.starts_with(tmp.path().join("terminals/isolated")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(iso).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "isolation_dir must be 0700");
        }

        // Disk scan: ZERO plaintext api_key or bearer_token anywhere under state_dir.
        assert_zero_plaintext_secrets_on_disk(iso, &[api_key, bearer]);

        let cfg = fs::read_to_string(iso.join("config.toml")).unwrap();
        assert!(cfg.contains("model_provider = \"woohaa3\""));
        assert!(cfg.contains("model = \"gpt-5\""));
        assert!(cfg.contains("base_url = \"https://api.example.com/v1\""));
        assert!(cfg.contains("env_key = \"WOOHAA3_PROVIDER_API_KEY\""));
        assert!(cfg.contains("bearer_token_env_var = \"WOOHAA3_MCP_BEARER\""));

        // Env carries secrets & isolation dir.
        assert_eq!(
            plan.env.get("CODEX_HOME").map(String::as_str),
            Some(iso.to_string_lossy().as_ref())
        );
        assert_eq!(
            plan.env.get(PROVIDER_API_KEY_ENV).map(String::as_str),
            Some(api_key)
        );
        assert_eq!(plan.env.get("OPENAI_API_KEY").map(String::as_str), Some(api_key));
        assert_eq!(plan.env.get(MCP_BEARER_ENV).map(String::as_str), Some(bearer));
        assert_eq!(plan.env.get(HERDR_OSC7501_ENV).map(String::as_str), Some("1"));

        // Argv carries `-c notify=...` with OSC 7501 done.
        assert!(plan.argv.iter().any(|a| a.starts_with("notify=") && a.contains("7501;state=done:app=codex")));

        cleanup_isolation_dir(iso).unwrap();
        assert!(!iso.exists());
    }

    #[test]
    fn claude_isolated_launch_zero_plaintext_and_osc7501_without_touching_home() {
        let tmp = tempdir().unwrap();
        let fake_home = tmp.path().join("fake-home");
        fs::create_dir_all(&fake_home).unwrap();
        let state_dir = tmp.path().join("state");

        let api_key = "sk-ant-super-secret-plaintext-22222";
        let bearer = "MCP_SECRET_BEARER_XYZ_987654";

        let mut spec = base_spec(&state_dir, "claude", "sess-claude-1");
        spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: Some("conn-2".to_string()),
            wire_api: "anthropic-messages".to_string(),
            base_url: "https://anthropic.example.com".to_string(),
            api_key: api_key.to_string(),
            model: Some("claude-sonnet-4-5".to_string()),
        });

        let plan = build_terminal_launch_plan(&spec).unwrap();
        let iso = plan.isolation_dir.as_ref().expect("isolation_dir required");

        // Disk scan: ZERO plaintext secrets.
        assert_zero_plaintext_secrets_on_disk(&state_dir, &[api_key, bearer]);

        // Fake home completely untouched.
        assert_eq!(fs::read_dir(&fake_home).unwrap().count(), 0);

        // Env checks.
        assert_eq!(
            plan.env.get("ANTHROPIC_BASE_URL").map(String::as_str),
            Some("https://anthropic.example.com")
        );
        assert_eq!(
            plan.env.get("ANTHROPIC_API_KEY").map(String::as_str),
            Some(api_key)
        );
        assert_eq!(
            plan.env.get("ANTHROPIC_MODEL").map(String::as_str),
            Some("claude-sonnet-4-5")
        );
        assert!(
            plan.env
                .get("CLAUDE_CONFIG_DIR")
                .unwrap()
                .starts_with(iso.to_string_lossy().as_ref())
        );

        // MCP config & OSC 7501 hooks files exist inside isolation dir.
        let mcp_json = fs::read_to_string(iso.join("mcp-config.json")).unwrap();
        assert!(mcp_json.contains("${WOOHAA3_MCP_BEARER}"));
        assert!(plan.argv.contains(&"--mcp-config".to_string()));

        let hooks_json = fs::read_to_string(iso.join("osc7501-hooks.json")).unwrap();
        assert!(hooks_json.contains("UserPromptSubmit"));
        assert!(hooks_json.contains("PreToolUse"));
        assert!(hooks_json.contains("Notification"));
        assert!(hooks_json.contains("Stop"));
        assert!(hooks_json.contains("7501;state=working:app=claude"));
        assert!(hooks_json.contains("7501;state=blocked:app=claude"));
        assert!(hooks_json.contains("7501;state=done:app=claude"));
        assert!(plan.argv.contains(&"--settings".to_string()));
    }

    #[test]
    fn opencode_and_dsh_tui_zero_plaintext_secrets_on_disk() {
        let tmp = tempdir().unwrap();
        let api_key = "sk-chat-super-secret-plaintext-33333";
        let bearer = "MCP_SECRET_BEARER_XYZ_987654";

        // 1. opencode
        let mut oc_spec = base_spec(tmp.path(), "opencode", "sess-oc-1");
        oc_spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: Some("conn-3".to_string()),
            wire_api: "chat-completions".to_string(),
            base_url: "https://chat.example.com/v1".to_string(),
            api_key: api_key.to_string(),
            model: Some("deepseek-chat".to_string()),
        });
        let oc_plan = build_terminal_launch_plan(&oc_spec).unwrap();
        let oc_iso = oc_plan.isolation_dir.as_ref().unwrap();
        assert_zero_plaintext_secrets_on_disk(oc_iso, &[api_key, bearer]);
        assert!(oc_plan.env.contains_key("OPENCODE_CONFIG_DIR"));
        assert_eq!(
            oc_plan.env.get(PROVIDER_API_KEY_ENV).map(String::as_str),
            Some(api_key)
        );
        assert_eq!(
            oc_plan.env.get("OPENAI_API_KEY").map(String::as_str),
            Some(api_key)
        );
        let oc_cfg = fs::read_to_string(oc_iso.join("opencode/opencode.json")).unwrap();
        assert!(oc_cfg.contains("{env:WOOHAA3_PROVIDER_API_KEY}"));
        assert!(oc_cfg.contains("{env:WOOHAA3_MCP_BEARER}"));

        // 2. dsh-tui (with managed .mjs entry)
        let mut dsh_spec = base_spec(tmp.path(), "dsh-tui", "sess-dsh-1");
        dsh_spec.resolved_binary = Some(PathBuf::from("/opt/managed/dsh/entry.mjs"));
        dsh_spec.node_bin = Some(PathBuf::from("/opt/managed/node/bin/node"));
        dsh_spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: Some("conn-4".to_string()),
            wire_api: "chat-completions".to_string(),
            base_url: "https://deepseek.example.com/v1".to_string(),
            api_key: api_key.to_string(),
            model: Some("deepseek-reasoner".to_string()),
        });
        let dsh_plan = build_terminal_launch_plan(&dsh_spec).unwrap();
        let dsh_iso = dsh_plan.isolation_dir.as_ref().unwrap();
        assert_zero_plaintext_secrets_on_disk(dsh_iso, &[api_key, bearer]);

        assert_eq!(dsh_plan.argv[0], "/opt/managed/node/bin/node");
        assert_eq!(dsh_plan.argv[1], "/opt/managed/dsh/entry.mjs");
        assert_eq!(dsh_plan.argv[2], "--profile");
        assert_eq!(dsh_plan.argv[3], "dsh-tui");
        assert_eq!(dsh_plan.argv[4], "--patch");
        assert!(dsh_plan.argv[5].ends_with("woohaa3.patch.yml"));

        let patch = fs::read_to_string(dsh_iso.join("woohaa3.patch.yml")).unwrap();
        assert!(patch.contains("${env.WOOHAA3_PROVIDER_API_KEY}"));
        assert!(patch.contains("${env.WOOHAA3_MCP_BEARER}"));
        assert_eq!(
            dsh_plan.env.get(PROVIDER_API_KEY_ENV).map(String::as_str),
            Some(api_key)
        );
    }

    #[test]
    fn custom_and_unsupported_provider_injection_validation() {
        let tmp = tempdir().unwrap();

        // Custom without command fails.
        let mut custom_spec = base_spec(tmp.path(), "custom", "sess-custom-1");
        assert!(matches!(
            build_terminal_launch_plan(&custom_spec),
            Err(LaunchError::InvalidSpec(_))
        ));

        // Custom with command succeeds, no isolation_dir created, no OSC hook flags added.
        custom_spec.command = Some(vec!["bash".to_string(), "-l".to_string()]);
        let plan = build_terminal_launch_plan(&custom_spec).unwrap();
        assert_eq!(plan.argv, vec!["bash", "-l"]);
        assert_eq!(plan.isolation_dir, None);

        // Path traversal session_id rejected.
        let mut bad_sess = base_spec(tmp.path(), "codex", "../escape");
        assert!(matches!(
            build_terminal_launch_plan(&bad_sess),
            Err(LaunchError::InvalidSpec(_))
        ));
        bad_sess.session_id = "ok-sess".to_string();

        // Provider injection on agy rejected.
        let mut agy_spec = base_spec(tmp.path(), "agy", "sess-agy-1");
        agy_spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: None,
            wire_api: "openai-responses".to_string(),
            base_url: "https://example.com".to_string(),
            api_key: "secret".to_string(),
            model: None,
        });
        assert!(matches!(
            build_terminal_launch_plan(&agy_spec),
            Err(LaunchError::ProviderInjectionUnsupported(_))
        ));
    }

    #[test]
    fn non_provider_local_launch_forwards_model_flags_and_env() {
        let tmp = tempdir().unwrap();

        // codex -> ["-m", model]
        let mut codex_spec = base_spec(tmp.path(), "codex", "sess-local-codex");
        codex_spec.mcp = None;
        codex_spec.model = Some("gpt-5.3-codex".to_string());
        let codex_plan = build_terminal_launch_plan(&codex_spec).unwrap();
        let pos = codex_plan
            .argv
            .iter()
            .position(|a| a == "-m")
            .expect("codex should include -m flag");
        assert_eq!(
            codex_plan.argv.get(pos + 1).map(String::as_str),
            Some("gpt-5.3-codex")
        );

        // claude -> ["--model", model]
        let mut claude_spec = base_spec(tmp.path(), "claude", "sess-local-claude");
        claude_spec.mcp = None;
        claude_spec.model = Some("claude-opus-4-7".to_string());
        let claude_plan = build_terminal_launch_plan(&claude_spec).unwrap();
        let pos = claude_plan
            .argv
            .iter()
            .position(|a| a == "--model")
            .expect("claude should include --model flag");
        assert_eq!(
            claude_plan.argv.get(pos + 1).map(String::as_str),
            Some("claude-opus-4-7")
        );

        // agy -> ["--model", model]
        let mut agy_spec = base_spec(tmp.path(), "agy", "sess-local-agy");
        agy_spec.mcp = None;
        agy_spec.model = Some("gemini-4-neon-high".to_string());
        let agy_plan = build_terminal_launch_plan(&agy_spec).unwrap();
        let pos = agy_plan
            .argv
            .iter()
            .position(|a| a == "--model")
            .expect("agy should include --model flag");
        assert_eq!(
            agy_plan.argv.get(pos + 1).map(String::as_str),
            Some("gemini-4-neon-high")
        );

        // opencode -> ["--model", model]
        let mut oc_spec = base_spec(tmp.path(), "opencode", "sess-local-opencode");
        oc_spec.mcp = None;
        oc_spec.model = Some("anthropic/claude-sonnet-4-6".to_string());
        let oc_plan = build_terminal_launch_plan(&oc_spec).unwrap();
        let pos = oc_plan
            .argv
            .iter()
            .position(|a| a == "--model")
            .expect("opencode should include --model flag");
        assert_eq!(
            oc_plan.argv.get(pos + 1).map(String::as_str),
            Some("anthropic/claude-sonnet-4-6")
        );

        // dsh-tui -> env WOOHAA3_DSH_MODEL (no global file modification)
        let mut dsh_spec = base_spec(tmp.path(), "dsh-tui", "sess-local-dsh");
        dsh_spec.mcp = None;
        dsh_spec.model = Some("deepseek-reasoner".to_string());
        let dsh_plan = build_terminal_launch_plan(&dsh_spec).unwrap();
        assert_eq!(
            dsh_plan.env.get("WOOHAA3_DSH_MODEL").map(String::as_str),
            Some("deepseek-reasoner")
        );
        assert!(!dsh_plan.argv.contains(&"--model".to_string()));
        assert_eq!(dsh_plan.isolation_dir, None);

        // Whitespace-only model is ignored.
        let mut blank_spec = base_spec(tmp.path(), "codex", "sess-local-blank");
        blank_spec.mcp = None;
        blank_spec.model = Some("   ".to_string());
        let blank_plan = build_terminal_launch_plan(&blank_spec).unwrap();
        assert!(!blank_plan.argv.contains(&"-m".to_string()));

        // Provider-injected launch does NOT append local `-m`/`--model` CLI flags.
        let mut prov_spec = base_spec(tmp.path(), "codex", "sess-prov-codex");
        prov_spec.model = Some("gpt-5".to_string());
        prov_spec.provider_injection = Some(TerminalProviderInjection {
            service_connection_id: Some("conn-1".to_string()),
            wire_api: "openai-responses".to_string(),
            base_url: "https://api.example.com/v1".to_string(),
            api_key: "sk-secret".to_string(),
            model: Some("gpt-5".to_string()),
        });
        let prov_plan = build_terminal_launch_plan(&prov_spec).unwrap();
        assert!(!prov_plan.argv.contains(&"-m".to_string()));
    }

    #[test]
    fn initial_prompt_passed_via_native_cli_args_when_supported() {
        let tmp = tempdir().unwrap();

        let mut agy_spec = base_spec(tmp.path(), "agy", "sess-prompt-agy");
        agy_spec.mcp = None;
        agy_spec.initial_prompt = Some("生成一个台灯".to_string());
        let agy_plan = build_terminal_launch_plan(&agy_spec).unwrap();
        assert!(agy_plan.initial_prompt_consumed);
        let pos = agy_plan
            .argv
            .iter()
            .position(|a| a == "--prompt-interactive")
            .expect("agy should pass --prompt-interactive");
        assert_eq!(agy_plan.argv.get(pos + 1).map(String::as_str), Some("生成一个台灯"));

        let mut oc_spec = base_spec(tmp.path(), "opencode", "sess-prompt-oc");
        oc_spec.mcp = None;
        oc_spec.initial_prompt = Some("修改场景".to_string());
        let oc_plan = build_terminal_launch_plan(&oc_spec).unwrap();
        assert!(oc_plan.initial_prompt_consumed);
        let pos = oc_plan
            .argv
            .iter()
            .position(|a| a == "--prompt")
            .expect("opencode should pass --prompt");
        assert_eq!(oc_plan.argv.get(pos + 1).map(String::as_str), Some("修改场景"));

        for tool in ["codex", "claude", "codebuddy"] {
            let mut spec = base_spec(tmp.path(), tool, &format!("sess-prompt-{tool}"));
            spec.mcp = None;
            spec.initial_prompt = Some("编辑节点".to_string());
            let plan = build_terminal_launch_plan(&spec).unwrap();
            assert!(plan.initial_prompt_consumed, "{tool} should consume initial prompt");
            assert_eq!(plan.argv.last().map(String::as_str), Some("编辑节点"));
        }

        // Leading dash prompt is guarded by `--` for positional CLIs.
        let mut dash_spec = base_spec(tmp.path(), "codex", "sess-prompt-dash");
        dash_spec.mcp = None;
        dash_spec.initial_prompt = Some("- bullet".to_string());
        let dash_plan = build_terminal_launch_plan(&dash_spec).unwrap();
        let len = dash_plan.argv.len();
        assert_eq!(dash_plan.argv[len - 2], "--");
        assert_eq!(dash_plan.argv[len - 1], "- bullet");

        // dsh-tui passes initial prompt via `-- <prompt>` so boot latency cannot drop stdin.
        let mut dsh_spec = base_spec(tmp.path(), "dsh-tui", "sess-prompt-dsh");
        dsh_spec.mcp = None;
        dsh_spec.initial_prompt = Some("你好".to_string());
        let dsh_plan = build_terminal_launch_plan(&dsh_spec).unwrap();
        assert!(dsh_plan.initial_prompt_consumed);
        let dsh_len = dsh_plan.argv.len();
        assert_eq!(dsh_plan.argv[dsh_len - 2], "--");
        assert_eq!(dsh_plan.argv[dsh_len - 1], "你好");
    }

    #[test]
    fn agy_and_codebuddy_inject_osc7501_hooks() {
        let tmp = tempdir().unwrap();

        let mut agy_spec = base_spec(tmp.path(), "agy", "sess-osc-agy");
        agy_spec.mcp = None;
        let agy_plan = build_terminal_launch_plan(&agy_spec).unwrap();
        let agy_iso = agy_plan.isolation_dir.as_ref().expect("agy isolation dir");
        assert!(agy_plan.argv.contains(&"--add-dir".to_string()));
        let agy_hooks = fs::read_to_string(agy_iso.join(".agents/hooks.json")).unwrap();
        assert!(agy_hooks.contains("PreInvocation"));
        assert!(agy_hooks.contains("Stop"));
        assert!(agy_hooks.contains("7501;state=working:app=agy"));
        assert!(agy_hooks.contains("7501;state=done:app=agy"));

        let mut cb_spec = base_spec(tmp.path(), "codebuddy", "sess-osc-cb");
        cb_spec.mcp = None;
        let cb_plan = build_terminal_launch_plan(&cb_spec).unwrap();
        let cb_iso = cb_plan.isolation_dir.as_ref().expect("codebuddy isolation dir");
        assert!(cb_plan.argv.contains(&"--settings".to_string()));
        let cb_hooks = fs::read_to_string(cb_iso.join("osc7501-hooks.json")).unwrap();
        assert!(cb_hooks.contains("7501;state=working:app=codebuddy"));
        assert!(cb_hooks.contains("7501;state=done:app=codebuddy"));
    }
}
