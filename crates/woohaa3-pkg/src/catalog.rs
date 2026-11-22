//! Built-in 6-tool local CLI & authentication state catalog probing.
//!
//! Supported catalog tools (in fixed order):
//! `codex`, `claude`, `agy`, `opencode`, `codebuddy`, `dsh-tui`.
//!
//! Security invariant: authentication probing ONLY checks file metadata
//! existence and non-zero size (`fs::metadata`), or env var non-emptiness.
//! It NEVER opens, reads, logs, or returns secret file contents or env values.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::PackageManager;

/// Fixed order of the 6 built-in catalog tools (aligned with `BUILTIN_AGENT_CATALOG_TOOL_IDS`).
pub const BUILTIN_CATALOG_TOOL_IDS: &[&str] = &[
    "codex",
    "claude",
    "agy",
    "opencode",
    "codebuddy",
    "dsh-tui",
];

/// Map a catalog `toolId` to its `woohaa3-pkg` managed engine id, if installable.
pub fn managed_engine_id(tool_id: &str) -> Option<&'static str> {
    match tool_id {
        "codex" => Some("codex"),
        "claude" => Some("claude"),
        "opencode" => Some("opencode"),
        "dsh-tui" => Some("dsh"),
        _ => None,
    }
}

/// Optional install-state overlay (e.g., from inflight `PkgRpcController` tasks).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CatalogInstallStatus {
    /// `"idle" | "installing" | "installed" | "failed"`
    pub install_state: String,
    pub install_progress: Option<u32>,
    pub install_error: Option<String>,
}

/// Probed catalog view for a single tool, aligned with `AgentCatalogEntry` (camelCase JSON).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CatalogToolProbe {
    pub tool_id: String,
    pub label: String,
    pub installable: bool,
    /// `"managed" | "local" | "none"`
    pub binary_source: String,
    pub binary_path: Option<String>,
    pub version: Option<String>,
    pub auth_detected: bool,
    pub supports_provider_injection: bool,
    /// `"idle" | "installing" | "installed" | "failed"`
    pub install_state: String,
    pub install_progress: Option<u32>,
    pub install_error: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub default_model: Option<String>,
}

/// Isolated probe context so probing can be unit-tested deterministically without mutating process env.
#[derive(Debug, Clone)]
pub struct CatalogProbeContext {
    pub home_dir: Option<PathBuf>,
    pub path_dirs: Vec<PathBuf>,
    pub env_vars: HashMap<String, String>,
    pub include_system_dirs: bool,
    pub probe_versions: bool,
}

impl CatalogProbeContext {
    /// Capture current process environment (`HOME`/`USERPROFILE`, `PATH`, and relevant env var presence).
    pub fn from_process_env() -> Self {
        let home_dir = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let path_dirs = std::env::var_os("PATH")
            .map(|p| {
                std::env::split_paths(&p)
                    .filter(|d| !d.as_os_str().is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let mut env_vars = HashMap::new();
        for key in [
            "CODEX_HOME",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "DEEPSEEK_API_KEY",
        ] {
            if let Ok(val) = std::env::var(key) {
                if !val.trim().is_empty() {
                    // For secret env vars, only record presence marker; for CODEX_HOME keep path.
                    if key == "CODEX_HOME" {
                        env_vars.insert(key.to_string(), val);
                    } else {
                        env_vars.insert(key.to_string(), "1".to_string());
                    }
                }
            }
        }

        Self {
            home_dir,
            path_dirs,
            env_vars,
            include_system_dirs: true,
            probe_versions: true,
        }
    }

    fn has_non_empty_env(&self, key: &str) -> bool {
        self.env_vars
            .get(key)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    }

    fn env_path(&self, key: &str) -> Option<PathBuf> {
        self.env_vars
            .get(key)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    }
}

struct ToolMetadata {
    tool_id: &'static str,
    label: &'static str,
    installable: bool,
    supports_provider_injection: bool,
    managed_engine: Option<&'static str>,
}

const TOOL_METADATA: &[ToolMetadata] = &[
    ToolMetadata {
        tool_id: "codex",
        label: "Codex",
        installable: true,
        supports_provider_injection: true,
        managed_engine: Some("codex"),
    },
    ToolMetadata {
        tool_id: "claude",
        label: "Claude Code",
        installable: true,
        supports_provider_injection: true,
        managed_engine: Some("claude"),
    },
    ToolMetadata {
        tool_id: "agy",
        label: "Antigravity",
        installable: false,
        supports_provider_injection: false,
        managed_engine: None,
    },
    ToolMetadata {
        tool_id: "opencode",
        label: "OpenCode",
        installable: true,
        supports_provider_injection: true,
        managed_engine: Some("opencode"),
    },
    ToolMetadata {
        tool_id: "codebuddy",
        label: "CodeBuddy",
        installable: false,
        supports_provider_injection: false,
        managed_engine: None,
    },
    ToolMetadata {
        tool_id: "dsh-tui",
        label: "DSH TUI",
        installable: true,
        supports_provider_injection: true,
        managed_engine: Some("dsh"),
    },
];

/// Probe all 6 built-in catalog tools using the current process environment.
pub fn probe_agent_catalog(
    manager: Option<&PackageManager>,
    install_overrides: &HashMap<String, CatalogInstallStatus>,
) -> Vec<CatalogToolProbe> {
    let ctx = CatalogProbeContext::from_process_env();
    probe_agent_catalog_with_context(manager, install_overrides, &ctx)
}

/// Probe all 6 built-in catalog tools using an explicit `CatalogProbeContext`.
pub fn probe_agent_catalog_with_context(
    manager: Option<&PackageManager>,
    install_overrides: &HashMap<String, CatalogInstallStatus>,
    ctx: &CatalogProbeContext,
) -> Vec<CatalogToolProbe> {
    TOOL_METADATA
        .iter()
        .map(|meta| probe_single_tool(meta, manager, install_overrides, ctx))
        .collect()
}

/// Probe a single built-in catalog tool by `tool_id`.
pub fn probe_catalog_tool_with_context(
    tool_id: &str,
    manager: Option<&PackageManager>,
    install_overrides: &HashMap<String, CatalogInstallStatus>,
    ctx: &CatalogProbeContext,
) -> Option<CatalogToolProbe> {
    let meta = TOOL_METADATA.iter().find(|m| m.tool_id == tool_id)?;
    Some(probe_single_tool(meta, manager, install_overrides, ctx))
}

fn probe_single_tool(
    meta: &ToolMetadata,
    manager: Option<&PackageManager>,
    install_overrides: &HashMap<String, CatalogInstallStatus>,
    ctx: &CatalogProbeContext,
) -> CatalogToolProbe {
    let (binary_source, binary_path, version) = probe_binary(meta, manager, ctx);
    let auth_detected = detect_auth(meta.tool_id, ctx);
    let (models, default_model) = probe_tool_models(meta.tool_id, ctx);

    let override_status = install_overrides.get(meta.tool_id).or_else(|| {
        meta.managed_engine
            .and_then(|engine_id| install_overrides.get(engine_id))
    });

    let (install_state, install_progress, install_error) = if let Some(ov) = override_status {
        (
            ov.install_state.clone(),
            ov.install_progress,
            ov.install_error.clone(),
        )
    } else if binary_source != "none" {
        ("installed".to_string(), None, None)
    } else {
        ("idle".to_string(), None, None)
    };

    CatalogToolProbe {
        tool_id: meta.tool_id.to_string(),
        label: meta.label.to_string(),
        installable: meta.installable,
        binary_source,
        binary_path,
        version,
        auth_detected,
        supports_provider_injection: meta.supports_provider_injection,
        install_state,
        install_progress,
        install_error,
        models,
        default_model,
    }
}

fn probe_binary(
    meta: &ToolMetadata,
    manager: Option<&PackageManager>,
    ctx: &CatalogProbeContext,
) -> (String, Option<String>, Option<String>) {
    // 1. Check managed woohaa3-pkg installation first.
    if let (Some(pkg_mgr), Some(engine_id)) = (manager, meta.managed_engine) {
        if let Ok(record) = pkg_mgr.verify_engine(engine_id) {
            let entry_path = PathBuf::from(&record.entry);
            if entry_path.is_file() {
                return (
                    "managed".to_string(),
                    Some(record.entry),
                    Some(record.version),
                );
            }
        }
    }

    // 2. Check local PATH and tool-specific locations.
    let found = match meta.tool_id {
        "codex" => find_local_binary("codex", &[], ctx),
        "claude" => find_local_binary("claude", &[], ctx),
        "agy" => {
            let mut extra = Vec::new();
            if let Some(home) = &ctx.home_dir {
                extra.push(home.join(".local/bin/agy"));
            }
            find_local_binary("agy", &extra, ctx)
        }
        "opencode" => {
            let mut extra = Vec::new();
            if let Some(home) = &ctx.home_dir {
                extra.push(home.join(".opencode/bin/opencode"));
            }
            find_local_binary("opencode", &extra, ctx)
        }
        "codebuddy" => find_local_binary("codebuddy", &[], ctx),
        "dsh-tui" => {
            if let Some(found) = find_local_binary("dsh-tui", &[], ctx) {
                Some(found)
            } else {
                // Fall back to `dsh` when `~/.dsh/profiles/dsh-tui` exists.
                let profile_exists = ctx
                    .home_dir
                    .as_ref()
                    .map(|h| h.join(".dsh/profiles/dsh-tui").is_dir())
                    .unwrap_or(false);
                if profile_exists {
                    find_local_binary("dsh", &[], ctx)
                } else {
                    None
                }
            }
        }
        _ => None,
    };

    if let Some(path) = found {
        let version = if ctx.probe_versions {
            probe_binary_version(&path)
        } else {
            None
        };
        return (
            "local".to_string(),
            Some(path.to_string_lossy().into_owned()),
            version,
        );
    }

    ("none".to_string(), None, None)
}

fn candidate_names(base: &str) -> Vec<String> {
    let mut names = vec![base.to_string()];
    if cfg!(windows) {
        names.push(format!("{base}.exe"));
        names.push(format!("{base}.cmd"));
        names.push(format!("{base}.bat"));
    }
    names
}

fn find_local_binary(
    name: &str,
    extra_paths: &[PathBuf],
    ctx: &CatalogProbeContext,
) -> Option<PathBuf> {
    let names = candidate_names(name);
    let mut search_dirs: Vec<PathBuf> = Vec::new();

    for dir in &ctx.path_dirs {
        if !search_dirs.contains(dir) {
            search_dirs.push(dir.clone());
        }
    }

    if let Some(home) = &ctx.home_dir {
        for dir in [
            home.join(".local/bin"),
            home.join(".cargo/bin"),
            home.join(".npm-global/bin"),
            home.join("bin"),
            home.join(".volta/bin"),
            home.join(".nvm/current/bin"),
            home.join(".asdf/shims"),
            home.join(".fnm/current/bin"),
        ] {
            if dir.is_dir() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    if ctx.include_system_dirs {
        #[cfg(unix)]
        for dir in [
            PathBuf::from("/usr/local/bin"),
            PathBuf::from("/opt/homebrew/bin"),
            PathBuf::from("/usr/bin"),
            PathBuf::from("/bin"),
        ] {
            if dir.is_dir() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    for dir in &search_dirs {
        for bin_name in &names {
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }

    for extra in extra_paths {
        if is_executable_file(extra) {
            return Some(extra.clone());
        }
        if cfg!(windows) {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = extra.with_extension(ext);
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }

    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn probe_binary_version(path: &Path) -> Option<String> {
    let mut child = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return None,
        }
    }

    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

/// Detect whether local authentication state exists for a tool.
///
/// SECURITY: ONLY inspects metadata (`is_file() && len() > 0`) and env var presence.
/// NEVER opens or reads any credential file.
fn detect_auth(tool_id: &str, ctx: &CatalogProbeContext) -> bool {
    let home = ctx.home_dir.as_deref();
    match tool_id {
        "codex" => {
            if ctx.has_non_empty_env("OPENAI_API_KEY") {
                return true;
            }
            if let Some(codex_home) = ctx.env_path("CODEX_HOME") {
                if is_non_empty_file(&codex_home.join("auth.json"))
                    || is_non_empty_file(&codex_home.join("config.toml"))
                {
                    return true;
                }
            }
            home.is_some_and(|h| {
                is_non_empty_file(&h.join(".codex/auth.json"))
                    || is_non_empty_file(&h.join(".codex/config.toml"))
            })
        }
        "claude" => {
            if ctx.has_non_empty_env("ANTHROPIC_API_KEY") {
                return true;
            }
            let Some(h) = home else {
                return false;
            };
            if is_non_empty_file(&h.join(".claude/.credentials.json"))
                || is_non_empty_file(&h.join(".claude.json"))
            {
                return true;
            }
            // Check ~/.config/claude* (file or directory containing non-empty auth/config file).
            let config_dir = h.join(".config");
            if let Ok(entries) = fs::read_dir(&config_dir) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_lower = name.to_string_lossy().to_ascii_lowercase();
                    if !name_lower.starts_with("claude") {
                        continue;
                    }
                    let path = entry.path();
                    if is_non_empty_file(&path) || dir_has_non_empty_file(&path, 2) {
                        return true;
                    }
                }
            }
            false
        }
        "agy" => {
            let Some(h) = home else {
                return false;
            };
            dir_has_non_empty_auth_file(&h.join(".gemini/antigravity-cli"))
                || dir_has_non_empty_auth_file(&h.join(".config/antigravity"))
        }
        "opencode" => {
            let Some(h) = home else {
                return false;
            };
            is_non_empty_file(&h.join(".local/share/opencode/auth.json"))
                || is_non_empty_file(&h.join(".config/opencode/opencode.json"))
                || is_non_empty_file(&h.join(".config/opencode/opencode.jsonc"))
        }
        "codebuddy" => {
            let Some(h) = home else {
                return false;
            };
            dir_has_non_empty_auth_file(&h.join(".codebuddy"))
        }
        "dsh-tui" => {
            if ctx.has_non_empty_env("DEEPSEEK_API_KEY") {
                return true;
            }
            home.is_some_and(|h| {
                is_non_empty_file(&h.join(".dsh/profiles/dsh-tui/cordis.patch.yml"))
            })
        }
        _ => false,
    }
}

/// Check file existence and non-zero byte length purely via metadata (never reads contents).
fn is_non_empty_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|meta| meta.is_file() && meta.len() > 0)
        .unwrap_or(false)
}

/// Check if a directory contains any non-empty regular file up to `max_depth`.
fn dir_has_non_empty_file(dir: &Path, max_depth: usize) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if is_non_empty_file(&path) {
            return true;
        }
        if max_depth > 1 && path.is_dir() && dir_has_non_empty_file(&path, max_depth - 1) {
            return true;
        }
    }
    false
}

const SKIP_SUBDIRS: &[&str] = &[
    "builtin",
    "brain",
    "logs",
    "cache",
    "tmp",
    "temp",
    "plugins",
    "skills",
    "node_modules",
];

const AUTH_FILENAME_HINTS: &[&str] = &[
    "auth",
    "cred",
    "token",
    "oauth",
    "account",
    "session",
    "login",
    "state",
    "user",
];

fn looks_like_auth_filename(name: &OsStr) -> bool {
    let lower = name.to_string_lossy().to_ascii_lowercase();
    AUTH_FILENAME_HINTS.iter().any(|hint| lower.contains(hint))
}

/// Check whether `dir` contains a non-empty auth/credential state file (metadata-only, never reads contents).
fn dir_has_non_empty_auth_file(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    // Fast-path well-known credential filenames.
    for common in [
        "auth.json",
        "credentials.json",
        ".credentials.json",
        "oauth_creds.json",
        "google_accounts.json",
        "token.json",
        "session.json",
        "account.json",
        "login.json",
        "state.json",
    ] {
        if is_non_empty_file(&dir.join(common)) {
            return true;
        }
    }

    // Scan direct entries and one nested level (skipping non-auth directories like builtin/logs/cache).
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if is_non_empty_file(&path) && looks_like_auth_filename(&name) {
            return true;
        }
        if path.is_dir() {
            let lower = name.to_string_lossy().to_ascii_lowercase();
            if SKIP_SUBDIRS.contains(&lower.as_str()) {
                continue;
            }
            if let Ok(sub_entries) = fs::read_dir(&path) {
                for sub in sub_entries.flatten() {
                    let sub_path = sub.path();
                    if is_non_empty_file(&sub_path)
                        && (looks_like_auth_filename(&sub.file_name())
                            || looks_like_auth_filename(&name))
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

const MAX_MODEL_CONFIG_BYTES: u64 = 1024 * 1024;
const OPENCODE_MAX_MODELS: usize = 60;

const CURATED_CODEX_MODELS: &[&str] = &["gpt-6.2-sol", "gpt-5.3-codex", "gpt-5.2-codex", "gpt-5"];
const CURATED_CLAUDE_MODELS: &[&str] = &[
    "claude-opus-4-7",
    "claude-sonnet-4-6",
    "claude-haiku-4-5",
];
const CURATED_AGY_MODELS: &[&str] = &[
    "gemini-4-neon-high",
    "gemini-4-carbon-high",
    "gemini-3.8-flash-high",
    "gemini-3.1-pro-high",
];
const CURATED_DSH_MODELS: &[&str] = &[
    "deepseek-v4.1-flash-1017",
    "deepseek-chat",
    "deepseek-reasoner",
];

/// Probe selectable model IDs and optional default model for a built-in CLI tool.
///
/// SECURITY: Never reads or returns API keys, tokens, or secrets. Only extracts
/// non-sensitive model identifier strings synchronously from local config files
/// or curated fallback lists (never spawns subprocesses).
fn probe_tool_models(tool_id: &str, ctx: &CatalogProbeContext) -> (Vec<String>, Option<String>) {
    let home = ctx.home_dir.as_deref();
    match tool_id {
        "codex" => {
            let default_model = probe_codex_default_model(ctx);
            let mut models = Vec::new();
            if let Some(ref m) = default_model {
                push_unique_model(&mut models, m, usize::MAX);
            }
            for &curated in CURATED_CODEX_MODELS {
                push_unique_model(&mut models, curated, usize::MAX);
            }
            (models, default_model)
        }
        "claude" => {
            let default_model = home
                .map(|h| h.join(".claude/settings.json"))
                .and_then(|p| read_json_top_level_model(&p));
            let mut models = Vec::new();
            if let Some(ref m) = default_model {
                push_unique_model(&mut models, m, usize::MAX);
            }
            for &curated in CURATED_CLAUDE_MODELS {
                push_unique_model(&mut models, curated, usize::MAX);
            }
            (models, default_model)
        }
        "agy" => {
            let default_model = home
                .map(|h| h.join(".gemini/antigravity-cli/settings.json"))
                .and_then(|p| read_json_top_level_model(&p));
            let mut models = Vec::new();
            if let Some(ref m) = default_model {
                push_unique_model(&mut models, m, usize::MAX);
            }
            for &curated in CURATED_AGY_MODELS {
                push_unique_model(&mut models, curated, usize::MAX);
            }
            (models, default_model)
        }
        "opencode" => probe_opencode_models(home),
        "dsh-tui" => {
            let default_model = home
                .map(|h| h.join(".dsh/profiles/dsh-tui/cordis.patch.yml"))
                .and_then(|p| read_small_text_file(&p))
                .and_then(|content| extract_dsh_patch_model(&content));
            let mut models = Vec::new();
            if let Some(ref m) = default_model {
                push_unique_model(&mut models, m, usize::MAX);
            }
            for &curated in CURATED_DSH_MODELS {
                push_unique_model(&mut models, curated, usize::MAX);
            }
            (models, default_model)
        }
        "codebuddy" => {
            let default_model = home
                .map(|h| h.join(".codebuddy/settings.json"))
                .and_then(|p| read_json_top_level_model(&p));
            let mut models = Vec::new();
            if let Some(ref m) = default_model {
                push_unique_model(&mut models, m, usize::MAX);
            }
            (models, default_model)
        }
        _ => (Vec::new(), None),
    }
}

fn read_small_text_file(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_MODEL_CONFIG_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

fn sanitize_model_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("sk-")
        || lower.starts_with("ghp_")
        || lower.starts_with("gho_")
        || lower.starts_with("xox")
        || trimmed.contains("${")
        || trimmed.contains("{env:")
        || lower.contains("secret")
        || lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("token")
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn push_unique_model(models: &mut Vec<String>, candidate: &str, max_len: usize) {
    if models.len() >= max_len {
        return;
    }
    let Some(clean) = sanitize_model_id(candidate) else {
        return;
    };
    if !models.iter().any(|existing| existing == &clean) {
        models.push(clean);
    }
}

fn probe_codex_default_model(ctx: &CatalogProbeContext) -> Option<String> {
    if let Some(codex_home) = ctx.env_path("CODEX_HOME") {
        if let Some(content) = read_small_text_file(&codex_home.join("config.toml")) {
            if let Some(model) = extract_codex_top_level_model(&content) {
                return Some(model);
            }
        }
    }
    let home = ctx.home_dir.as_deref()?;
    let content = read_small_text_file(&home.join(".codex/config.toml"))?;
    extract_codex_top_level_model(&content)
}

fn extract_codex_top_level_model(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // In TOML, top-level keys only appear before the first `[table]` header.
        if line.starts_with('[') {
            break;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "model" {
            continue;
        }
        if let Some(val) = parse_quoted_string_value(rest) {
            if let Some(clean) = sanitize_model_id(&val) {
                return Some(clean);
            }
        }
    }
    None
}

fn parse_quoted_string_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start();
    let mut chars = trimmed.chars();
    let quote = chars.next()?;
    if quote == '"' {
        let mut out = String::new();
        let mut escaped = false;
        for c in chars {
            if escaped {
                match c {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                return Some(out);
            } else {
                out.push(c);
            }
        }
        None
    } else if quote == '\'' {
        let mut out = String::new();
        for c in chars {
            if c == '\'' {
                return Some(out);
            }
            out.push(c);
        }
        None
    } else {
        None
    }
}

fn read_json_top_level_model(path: &Path) -> Option<String> {
    let content = read_small_text_file(path)?;
    let val = parse_jsonc_value(&content)?;
    // Only inspect the top-level `"model"` string field; never touch other keys.
    let raw = val.as_object()?.get("model")?.as_str()?;
    sanitize_model_id(raw)
}

fn probe_opencode_models(home: Option<&Path>) -> (Vec<String>, Option<String>) {
    let Some(home) = home else {
        return (Vec::new(), None);
    };
    let mut models = Vec::new();
    let mut default_model: Option<String> = None;

    for rel in [
        ".config/opencode/opencode.jsonc",
        ".config/opencode/opencode.json",
    ] {
        let Some(content) = read_small_text_file(&home.join(rel)) else {
            continue;
        };
        let Some(val) = parse_jsonc_value(&content) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        if default_model.is_none() {
            if let Some(m) = obj
                .get("model")
                .and_then(serde_json::Value::as_str)
                .and_then(sanitize_model_id)
            {
                push_unique_model(&mut models, &m, OPENCODE_MAX_MODELS);
                default_model = Some(m);
            }
        }
        // Only inspect provider keys and their nested `models` object keys.
        // NEVER read `apiKey`, `options`, `headers`, or any credential values.
        if let Some(providers) = obj.get("provider").and_then(serde_json::Value::as_object) {
            for (provider_id, provider_val) in providers {
                let p_id = provider_id.trim();
                if p_id.is_empty() {
                    continue;
                }
                let Some(provider_models) = provider_val
                    .as_object()
                    .and_then(|p| p.get("models"))
                    .and_then(serde_json::Value::as_object)
                else {
                    continue;
                };
                for model_id in provider_models.keys() {
                    let m_id = model_id.trim();
                    if m_id.is_empty() {
                        continue;
                    }
                    let combined = format!("{p_id}/{m_id}");
                    push_unique_model(&mut models, &combined, OPENCODE_MAX_MODELS);
                }
            }
        }
    }

    // Merge recently used providerID/modelID entries from ~/.local/state/opencode/model.json.
    if models.len() < OPENCODE_MAX_MODELS {
        if let Some(content) = read_small_text_file(&home.join(".local/state/opencode/model.json")) {
            if let Some(val) = parse_jsonc_value(&content) {
                collect_opencode_state_models(&val, &mut models, OPENCODE_MAX_MODELS);
            }
        }
    }

    (models, default_model)
}

fn collect_opencode_state_models(
    val: &serde_json::Value,
    models: &mut Vec<String>,
    max_len: usize,
) {
    let mut collect_list = |items: &[serde_json::Value]| {
        for item in items {
            if models.len() >= max_len {
                break;
            }
            if let Some(obj) = item.as_object() {
                let provider_id = obj
                    .get("providerID")
                    .or_else(|| obj.get("providerId"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let model_id = obj
                    .get("modelID")
                    .or_else(|| obj.get("modelId"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if let (Some(pid), Some(mid)) = (provider_id, model_id) {
                    let combined = format!("{pid}/{mid}");
                    push_unique_model(models, &combined, max_len);
                }
            } else if let Some(raw) = item.as_str() {
                if raw.contains('/') {
                    push_unique_model(models, raw, max_len);
                }
            }
        }
    };

    if let Some(obj) = val.as_object() {
        for key in ["recent", "favorite"] {
            if let Some(arr) = obj.get(key).and_then(serde_json::Value::as_array) {
                collect_list(arr);
            }
        }
    } else if let Some(arr) = val.as_array() {
        collect_list(arr);
    }
}

fn parse_jsonc_value(input: &str) -> Option<serde_json::Value> {
    let stripped = strip_jsonc(input);
    serde_json::from_str(&stripped).ok()
}

/// Strip `//` line comments, `/* */` block comments, and trailing commas before `}` or `]`
/// while keeping string literals intact.
fn strip_jsonc(input: &str) -> String {
    let chars: Vec<char> = input
        .strip_prefix('\u{feff}')
        .unwrap_or(input)
        .chars()
        .collect();
    let mut no_comments = String::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escaped = false;

    while i < chars.len() {
        let c = chars[i];
        if in_string {
            no_comments.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            no_comments.push(c);
            i += 1;
            continue;
        }
        if c == '/' && i + 1 < chars.len() {
            if chars[i + 1] == '/' {
                i += 2;
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            if chars[i + 1] == '*' {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                if i + 1 < chars.len() {
                    i += 2;
                } else {
                    i = chars.len();
                }
                no_comments.push(' ');
                continue;
            }
        }
        no_comments.push(c);
        i += 1;
    }

    let chars2: Vec<char> = no_comments.chars().collect();
    let mut cleaned = String::with_capacity(no_comments.len());
    let mut j = 0;
    let mut in_str2 = false;
    let mut esc2 = false;

    while j < chars2.len() {
        let c = chars2[j];
        if in_str2 {
            cleaned.push(c);
            if esc2 {
                esc2 = false;
            } else if c == '\\' {
                esc2 = true;
            } else if c == '"' {
                in_str2 = false;
            }
            j += 1;
            continue;
        }
        if c == '"' {
            in_str2 = true;
            cleaned.push(c);
            j += 1;
            continue;
        }
        if c == ',' {
            let mut k = j + 1;
            while k < chars2.len() && chars2[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < chars2.len() && (chars2[k] == '}' || chars2[k] == ']') {
                j += 1;
                continue;
            }
        }
        cleaned.push(c);
        j += 1;
    }

    cleaned
}

fn extract_dsh_patch_model(content: &str) -> Option<String> {
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.contains("key") || lower.contains("token") || lower.contains("secret") {
            continue;
        }
        let effective = line.strip_prefix("- ").map(str::trim_start).unwrap_or(line);
        let Some((key, rest)) = effective.split_once(':') else {
            continue;
        };
        if key.trim() != "model" {
            continue;
        }
        let val_raw = rest.trim();
        if val_raw.is_empty() {
            continue;
        }
        let extracted = if val_raw.starts_with('"') || val_raw.starts_with('\'') {
            parse_quoted_string_value(val_raw)
        } else {
            let before_comment = val_raw
                .find(" #")
                .or_else(|| val_raw.find("\t#"))
                .map(|idx| &val_raw[..idx])
                .unwrap_or(val_raw)
                .trim();
            if matches!(
                before_comment,
                "" | "|" | ">" | "|-" | ">-" | "null" | "~" | "true" | "false"
            ) || before_comment.starts_with('{')
                || before_comment.starts_with('[')
                || before_comment.starts_with('#')
            {
                None
            } else {
                Some(before_comment.to_string())
            }
        };
        if let Some(val) = extracted {
            if let Some(clean) = sanitize_model_id(&val) {
                return Some(clean);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DependencyEdge, LockedPackage, NodeConfig, PlatformPackages, RegistryConfig,
        RuntimeEngine, RuntimeNpmLock, platform_key,
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha512};
    use tempfile::tempdir;

    fn make_executable_script(dir: &Path, name: &str, version_output: &str) -> PathBuf {
        let path = dir.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, format!("#!/bin/sh\necho \"{version_output}\"\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }

    fn isolated_ctx(home: &Path, bin_dir: &Path) -> CatalogProbeContext {
        CatalogProbeContext {
            home_dir: Some(home.to_path_buf()),
            path_dirs: vec![bin_dir.to_path_buf()],
            env_vars: HashMap::new(),
            include_system_dirs: false,
            probe_versions: true,
        }
    }

    #[test]
    fn probes_all_six_tools_in_order_when_absent() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let ctx = isolated_ctx(&home, &bin);
        let tools = probe_agent_catalog_with_context(None, &HashMap::new(), &ctx);

        let ids: Vec<&str> = tools.iter().map(|t| t.tool_id.as_str()).collect();
        assert_eq!(ids, BUILTIN_CATALOG_TOOL_IDS);

        for tool in &tools {
            assert_eq!(tool.binary_source, "none");
            assert_eq!(tool.binary_path, None);
            assert_eq!(tool.version, None);
            assert!(!tool.auth_detected);
            assert_eq!(tool.install_state, "idle");
            assert_eq!(tool.install_progress, None);
            assert_eq!(tool.install_error, None);
        }

        // Verify installable & supportsProviderInjection flags.
        let by_id: HashMap<&str, &CatalogToolProbe> =
            tools.iter().map(|t| (t.tool_id.as_str(), t)).collect();
        assert!(by_id["codex"].installable && by_id["codex"].supports_provider_injection);
        assert!(by_id["claude"].installable && by_id["claude"].supports_provider_injection);
        assert!(!by_id["agy"].installable && !by_id["agy"].supports_provider_injection);
        assert!(by_id["opencode"].installable && by_id["opencode"].supports_provider_injection);
        assert!(!by_id["codebuddy"].installable && !by_id["codebuddy"].supports_provider_injection);
        assert!(by_id["dsh-tui"].installable && by_id["dsh-tui"].supports_provider_injection);
    }

    #[test]
    fn probes_local_binaries_including_extra_locations_and_dsh_priority() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        make_executable_script(&bin, "codex", "codex 0.161.0");
        make_executable_script(&bin, "claude", "claude 1.2.3");
        make_executable_script(&home.join(".local/bin"), "agy", "agy 2.0.0");
        make_executable_script(&home.join(".opencode/bin"), "opencode", "opencode 0.9.1");
        make_executable_script(&bin, "codebuddy", "codebuddy 0.5.0");
        // dsh without ~/.dsh/profiles/dsh-tui should NOT register as dsh-tui.
        make_executable_script(&bin, "dsh", "dsh 0.2.2");

        let ctx = isolated_ctx(&home, &bin);
        let tools = probe_agent_catalog_with_context(None, &HashMap::new(), &ctx);
        let by_id: HashMap<&str, &CatalogToolProbe> =
            tools.iter().map(|t| (t.tool_id.as_str(), t)).collect();

        assert_eq!(by_id["codex"].binary_source, "local");
        assert_eq!(by_id["codex"].version.as_deref(), Some("codex 0.161.0"));
        assert_eq!(by_id["claude"].binary_source, "local");
        assert_eq!(by_id["agy"].binary_source, "local");
        assert!(
            by_id["agy"]
                .binary_path
                .as_deref()
                .unwrap()
                .ends_with(".local/bin/agy")
        );
        assert_eq!(by_id["opencode"].binary_source, "local");
        assert!(
            by_id["opencode"]
                .binary_path
                .as_deref()
                .unwrap()
                .ends_with(".opencode/bin/opencode")
        );
        assert_eq!(by_id["codebuddy"].binary_source, "local");
        assert_eq!(by_id["dsh-tui"].binary_source, "none");

        // Creating ~/.dsh/profiles/dsh-tui enables fallback to `dsh`.
        fs::create_dir_all(home.join(".dsh/profiles/dsh-tui")).unwrap();
        let dsh_fallback =
            probe_catalog_tool_with_context("dsh-tui", None, &HashMap::new(), &ctx).unwrap();
        assert_eq!(dsh_fallback.binary_source, "local");
        assert!(dsh_fallback.binary_path.as_deref().unwrap().ends_with("/dsh"));

        // Adding `dsh-tui` in PATH takes priority over `dsh`.
        make_executable_script(&bin, "dsh-tui", "dsh-tui 0.3.0");
        let dsh_primary =
            probe_catalog_tool_with_context("dsh-tui", None, &HashMap::new(), &ctx).unwrap();
        assert_eq!(dsh_primary.binary_source, "local");
        assert!(
            dsh_primary
                .binary_path
                .as_deref()
                .unwrap()
                .ends_with("/dsh-tui")
        );
        assert_eq!(dsh_primary.version.as_deref(), Some("dsh-tui 0.3.0"));
    }

    #[test]
    fn auth_detection_checks_non_empty_existence_only_and_never_leaks_secrets() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let secret_canary = "SUPER_SECRET_CANARY_TOKEN_DO_NOT_READ_99999";

        // 0-byte files must NOT count as authenticated.
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::write(home.join(".codex/auth.json"), b"").unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(home.join(".claude/.credentials.json"), b"").unwrap();
        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::write(home.join(".gemini/antigravity-cli/auth.json"), b"").unwrap();
        fs::create_dir_all(home.join(".local/share/opencode")).unwrap();
        fs::write(home.join(".local/share/opencode/auth.json"), b"").unwrap();
        fs::create_dir_all(home.join(".codebuddy")).unwrap();
        fs::write(home.join(".codebuddy/credentials.json"), b"").unwrap();
        fs::create_dir_all(home.join(".dsh/profiles/dsh-tui")).unwrap();
        fs::write(home.join(".dsh/profiles/dsh-tui/cordis.patch.yml"), b"").unwrap();

        let ctx = isolated_ctx(&home, &bin);
        let empty_tools = probe_agent_catalog_with_context(None, &HashMap::new(), &ctx);
        for t in &empty_tools {
            assert!(!t.auth_detected, "{} should be false for 0-byte file", t.tool_id);
        }

        // Write non-empty files containing secret canary.
        fs::write(home.join(".codex/auth.json"), secret_canary).unwrap();
        fs::write(home.join(".claude/.credentials.json"), secret_canary).unwrap();
        fs::write(home.join(".gemini/antigravity-cli/auth.json"), secret_canary).unwrap();
        fs::write(home.join(".local/share/opencode/auth.json"), secret_canary).unwrap();
        fs::write(home.join(".codebuddy/credentials.json"), secret_canary).unwrap();
        fs::write(
            home.join(".dsh/profiles/dsh-tui/cordis.patch.yml"),
            secret_canary,
        )
        .unwrap();

        let authed_tools = probe_agent_catalog_with_context(None, &HashMap::new(), &ctx);
        for t in &authed_tools {
            assert!(t.auth_detected, "{} should be true for non-empty auth file", t.tool_id);
        }
        let serialized = serde_json::to_string(&authed_tools).unwrap();
        assert!(
            !serialized.contains(secret_canary),
            "serialized catalog probe must NEVER contain secret file contents"
        );

        // Verify env var auth paths (CODEX_HOME, OPENAI_API_KEY, ANTHROPIC_API_KEY, DEEPSEEK_API_KEY).
        let home2 = tmp.path().join("home2");
        fs::create_dir_all(&home2).unwrap();
        let custom_codex_home = tmp.path().join("custom-codex-home");
        fs::create_dir_all(&custom_codex_home).unwrap();
        fs::write(custom_codex_home.join("auth.json"), secret_canary).unwrap();

        let mut env_ctx = isolated_ctx(&home2, &bin);
        env_ctx.env_vars.insert(
            "CODEX_HOME".to_string(),
            custom_codex_home.to_string_lossy().into_owned(),
        );
        env_ctx
            .env_vars
            .insert("ANTHROPIC_API_KEY".to_string(), secret_canary.to_string());
        env_ctx
            .env_vars
            .insert("DEEPSEEK_API_KEY".to_string(), secret_canary.to_string());

        let env_tools = probe_agent_catalog_with_context(None, &HashMap::new(), &env_ctx);
        let by_id: HashMap<&str, &CatalogToolProbe> =
            env_tools.iter().map(|t| (t.tool_id.as_str(), t)).collect();
        assert!(by_id["codex"].auth_detected);
        assert!(by_id["claude"].auth_detected);
        assert!(by_id["dsh-tui"].auth_detected);
        assert!(!by_id["agy"].auth_detected);
        assert!(!by_id["opencode"].auth_detected);
        assert!(!by_id["codebuddy"].auth_detected);

        let serialized_env = serde_json::to_string(&env_tools).unwrap();
        assert!(!serialized_env.contains(secret_canary));
    }

    #[test]
    fn managed_installation_and_install_overrides_take_precedence() {
        let tmp = tempdir().unwrap();
        let data_dir = tmp.path().join("pkg-data");
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        // Prepare a valid managed installation for `codex` directly on disk.
        let key = platform_key();
        let engine_dir = data_dir.join("engines/codex/0.161.0").join(&key);
        let entry_file = engine_dir.join("bin/codex");
        fs::create_dir_all(entry_file.parent().unwrap()).unwrap();
        fs::write(&entry_file, "#!/bin/sh\necho 0.161.0\n").unwrap();

        let ready = crate::ReadyRecord {
            schema_version: 1,
            entry: entry_file.to_string_lossy().into_owned(),
            version: "0.161.0".to_string(),
            kind: "executable".to_string(),
            native_node_path: None,
            platform: Some(key.clone()),
        };
        fs::write(
            engine_dir.join("ready.json"),
            serde_json::to_vec_pretty(&ready).unwrap(),
        )
        .unwrap();

        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        let archive = tar::Builder::new(&mut gzip);
        drop(archive);
        let digest = STANDARD.encode(Sha512::digest(gzip.finish().unwrap()));

        let mut packages = HashMap::new();
        packages.insert(
            "codex@0.161.0".to_string(),
            LockedPackage {
                name: "codex".to_string(),
                version: "0.161.0".to_string(),
                integrity: Some(format!("sha512-{digest}")),
                dependencies: Vec::<DependencyEdge>::new(),
                os: None,
                cpu: None,
                libc: None,
                extra: HashMap::new(),
            },
        );
        let mut platforms = HashMap::new();
        platforms.insert(
            key.clone(),
            PlatformPackages {
                packages: vec!["codex@0.161.0".to_string()],
                requests: None,
            },
        );
        let mut engines = HashMap::new();
        engines.insert(
            "codex".to_string(),
            RuntimeEngine {
                id: "codex".to_string(),
                engine: "codex".to_string(),
                package: "codex".to_string(),
                version: "0.161.0".to_string(),
                kind: "executable".to_string(),
                node: None,
                space_bytes: None,
                entry: serde_json::json!({"file": "bin/codex"}),
                platforms,
                packages,
                scripts: None,
            },
        );

        let lock = RuntimeNpmLock {
            schema_version: 1,
            kind: None,
            registry: RegistryConfig {
                default: "https://registry.npmjs.org/".to_string(),
                mirrors: vec![],
            },
            node: NodeConfig {
                version: "24.0.0".to_string(),
            },
            platforms: vec![key],
            engines,
        };
        let mgr = PackageManager::new(
            crate::PackageStoreConfig {
                data_dir,
                npm_lock_path: None,
            },
            lock,
        )
        .unwrap();

        let mut overrides = HashMap::new();
        overrides.insert(
            "dsh".to_string(),
            CatalogInstallStatus {
                install_state: "installing".to_string(),
                install_progress: Some(42),
                install_error: None,
            },
        );

        let ctx = isolated_ctx(&home, &bin);
        let tools = probe_agent_catalog_with_context(Some(&mgr), &overrides, &ctx);
        let by_id: HashMap<&str, &CatalogToolProbe> =
            tools.iter().map(|t| (t.tool_id.as_str(), t)).collect();

        assert_eq!(by_id["codex"].binary_source, "managed");
        assert_eq!(by_id["codex"].version.as_deref(), Some("0.161.0"));
        assert_eq!(by_id["codex"].install_state, "installed");

        // Engine id "dsh" install override applies to catalog tool "dsh-tui".
        assert_eq!(by_id["dsh-tui"].install_state, "installing");
        assert_eq!(by_id["dsh-tui"].install_progress, Some(42));
    }

    #[test]
    fn probes_codex_claude_agy_and_codebuddy_models_with_default_first_and_dedup() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let secret_key = "sk-codex-do-not-leak-secret-12345";
        let custom_codex_home = tmp.path().join("codex-home");
        fs::create_dir_all(&custom_codex_home).unwrap();
        fs::write(
            custom_codex_home.join("config.toml"),
            format!(
                "# Top-level config\nmodel_provider = \"openai\"\nmodel = \"gpt-5.3-codex\" # active\napi_key = \"{secret_key}\"\n\n[model_providers.custom]\nmodel = \"should-ignore-nested-model\"\n"
            ),
        )
        .unwrap();

        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            r#"{
                "model": "claude-opus-4-7",
                "apiKeyHelper": "sk-claude-secret-should-never-appear"
            }"#,
        )
        .unwrap();

        fs::create_dir_all(home.join(".gemini/antigravity-cli")).unwrap();
        fs::write(
            home.join(".gemini/antigravity-cli/settings.json"),
            r#"{
                "model": "gemini-4-custom-preview"
            }"#,
        )
        .unwrap();

        let mut ctx = isolated_ctx(&home, &bin);
        ctx.env_vars.insert(
            "CODEX_HOME".to_string(),
            custom_codex_home.to_string_lossy().into_owned(),
        );

        let tools = probe_agent_catalog_with_context(None, &HashMap::new(), &ctx);
        let by_id: HashMap<&str, &CatalogToolProbe> =
            tools.iter().map(|t| (t.tool_id.as_str(), t)).collect();

        // Codex: top-level default model moved to index 0 and deduplicated; nested `[table]` model ignored.
        assert_eq!(by_id["codex"].default_model.as_deref(), Some("gpt-5.3-codex"));
        assert_eq!(
            by_id["codex"].models,
            vec!["gpt-5.3-codex", "gpt-6.2-sol", "gpt-5.2-codex", "gpt-5"]
        );

        // Claude: default model first and deduplicated.
        assert_eq!(
            by_id["claude"].default_model.as_deref(),
            Some("claude-opus-4-7")
        );
        assert_eq!(
            by_id["claude"].models,
            vec!["claude-opus-4-7", "claude-sonnet-4-6", "claude-haiku-4-5"]
        );

        // Antigravity CLI: custom default model prepended before curated list.
        assert_eq!(
            by_id["agy"].default_model.as_deref(),
            Some("gemini-4-custom-preview")
        );
        assert_eq!(
            by_id["agy"].models,
            vec![
                "gemini-4-custom-preview",
                "gemini-4-neon-high",
                "gemini-4-carbon-high",
                "gemini-3.8-flash-high",
                "gemini-3.1-pro-high"
            ]
        );

        // CodeBuddy: empty list when no config file exists.
        assert_eq!(by_id["codebuddy"].default_model, None);
        assert!(by_id["codebuddy"].models.is_empty());

        let json_out = serde_json::to_string(&tools).unwrap();
        assert!(!json_out.contains(secret_key));
        assert!(!json_out.contains("sk-claude-secret-should-never-appear"));
        assert!(!json_out.contains("should-ignore-nested-model"));
    }

    #[test]
    fn probes_opencode_jsonc_and_state_models_without_leaking_apikeys() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let secret_api_key_1 = "sk-opencode-super-secret-key-AAA111";
        let secret_api_key_2 = "sk-opencode-options-secret-key-BBB222";

        fs::create_dir_all(home.join(".config/opencode")).unwrap();
        fs::write(
            home.join(".config/opencode/opencode.jsonc"),
            format!(
                r#"{{
  // Active OpenCode model
  "model": "anthropic/claude-sonnet-4-6",
  /* Provider definitions with sensitive options that MUST be ignored */
  "provider": {{
    "anthropic": {{
      "apiKey": "{secret_api_key_1}",
      "options": {{
        "baseURL": "https://api.anthropic.com/v1", // URL with // inside string
        "apiKey": "{secret_api_key_2}",
      }},
      "models": {{
        "claude-sonnet-4-6": {{ "name": "Claude Sonnet 4.6" }},
        "claude-opus-4-7": {{ "name": "Claude Opus 4.7" }},
      }},
    }},
    "openai": {{
      "options": {{ "apiKey": "{secret_api_key_1}" }},
      "models": {{
        "gpt-5": {{}},
      }},
    }},
  }},
}}"#
            ),
        )
        .unwrap();

        fs::create_dir_all(home.join(".local/state/opencode")).unwrap();
        // Write 70 recent entries to verify deduplication + 60-item cap.
        let mut recent = Vec::new();
        recent.push(serde_json::json!({
            "providerID": "anthropic",
            "modelID": "claude-sonnet-4-6"
        }));
        recent.push(serde_json::json!({
            "providerID": "deepseek",
            "modelID": "deepseek-reasoner"
        }));
        for idx in 0..70 {
            recent.push(serde_json::json!({
                "providerID": "recentprov",
                "modelID": format!("model-{idx}")
            }));
        }
        fs::write(
            home.join(".local/state/opencode/model.json"),
            serde_json::to_string_pretty(&serde_json::json!({ "recent": recent })).unwrap(),
        )
        .unwrap();

        let ctx = isolated_ctx(&home, &bin);
        let probe =
            probe_catalog_tool_with_context("opencode", None, &HashMap::new(), &ctx).unwrap();

        assert_eq!(
            probe.default_model.as_deref(),
            Some("anthropic/claude-sonnet-4-6")
        );
        assert_eq!(
            probe.models.first().map(String::as_str),
            Some("anthropic/claude-sonnet-4-6")
        );
        assert!(probe.models.contains(&"anthropic/claude-opus-4-7".to_string()));
        assert!(probe.models.contains(&"openai/gpt-5".to_string()));
        assert!(probe.models.contains(&"deepseek/deepseek-reasoner".to_string()));
        assert_eq!(probe.models.len(), 60, "opencode models must be capped at 60");
        // Verify deduplication: default model appears only once.
        assert_eq!(
            probe
                .models
                .iter()
                .filter(|m| m.as_str() == "anthropic/claude-sonnet-4-6")
                .count(),
            1
        );

        let serialized = serde_json::to_string(&probe).unwrap();
        assert!(!serialized.contains(secret_api_key_1));
        assert!(!serialized.contains(secret_api_key_2));
    }

    #[test]
    fn probes_dsh_tui_models_and_skips_comments_and_secret_lines() {
        let tmp = tempdir().unwrap();
        let home = tmp.path().join("home");
        let bin = tmp.path().join("bin");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&bin).unwrap();

        let secret_key = "sk-dsh-secret-should-never-leak-77777";
        fs::create_dir_all(home.join(".dsh/profiles/dsh-tui")).unwrap();
        fs::write(
            home.join(".dsh/profiles/dsh-tui/cordis.patch.yml"),
            format!(
                "# model: commented-out-model\n- id: llm-pi-ai\n  config:\n    apiKey: {secret_key}\n    model_token: secret-token-value\n    model: deepseek-v4.2-custom # preferred model\n    secret: top-secret-value\n"
            ),
        )
        .unwrap();

        let ctx = isolated_ctx(&home, &bin);
        let probe =
            probe_catalog_tool_with_context("dsh-tui", None, &HashMap::new(), &ctx).unwrap();

        assert_eq!(
            probe.default_model.as_deref(),
            Some("deepseek-v4.2-custom")
        );
        assert_eq!(
            probe.models,
            vec![
                "deepseek-v4.2-custom",
                "deepseek-v4.1-flash-1017",
                "deepseek-chat",
                "deepseek-reasoner"
            ]
        );

        let serialized = serde_json::to_string(&probe).unwrap();
        assert!(!serialized.contains(secret_key));
        assert!(!serialized.contains("secret-token-value"));
        assert!(!serialized.contains("top-secret-value"));
        assert!(!serialized.contains("commented-out-model"));
    }
}
