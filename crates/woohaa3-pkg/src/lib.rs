//! Lockfile-driven npm runtime package installer.

pub mod catalog;
pub mod launcher;

pub use catalog::{
    BUILTIN_CATALOG_TOOL_IDS, CatalogInstallStatus, CatalogProbeContext, CatalogToolProbe,
    managed_engine_id, probe_agent_catalog, probe_agent_catalog_with_context,
    probe_catalog_tool_with_context,
};
pub use launcher::{
    HERDR_OSC7501_ENV, LaunchError, MCP_BEARER_ENV, MCP_NAME_ENV, MCP_URL_ENV,
    PROVIDER_API_KEY_ENV, TerminalLaunchPlan, TerminalLaunchSpec, TerminalMcpSpec,
    TerminalProviderInjection, build_terminal_launch_plan, cleanup_isolation_dir,
    recommended_tool_for_wire_api,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tar::Archive;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PackageError {
    #[error("invalid lockfile: {0}")]
    InvalidLock(#[from] serde_json::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("network: {0}")]
    Network(#[from] reqwest::Error),
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("integrity mismatch")]
    IntegrityMismatch,
    #[error("http status {0}")]
    Http(StatusCode),
    #[error("missing dependency: {0}")]
    MissingDependency(String),
    #[error("layout verification failed: {0}")]
    Layout(String),
    #[error("installation is busy")]
    Busy,
    #[error("engine not found: {0}")]
    EngineNotFound(String),
    #[error("engine_not_installed: {0}")]
    EngineNotInstalled(String),
    #[error("installation cancelled")]
    Cancelled,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeNpmLock {
    pub schema_version: u32,
    #[serde(default)]
    pub kind: Option<String>,
    pub registry: RegistryConfig,
    pub node: NodeConfig,
    #[serde(default)]
    pub platforms: Vec<String>,
    pub engines: HashMap<String, RuntimeEngine>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RegistryConfig {
    pub default: String,
    #[serde(default)]
    pub mirrors: Vec<String>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NodeConfig {
    pub version: String,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeEngine {
    pub id: String,
    pub engine: String,
    pub package: String,
    pub version: String,
    pub kind: String,
    pub node: Option<String>,
    pub space_bytes: Option<u64>,
    pub entry: serde_json::Value,
    #[serde(default)]
    pub platforms: HashMap<String, PlatformPackages>,
    #[serde(default)]
    pub packages: HashMap<String, LockedPackage>,
    #[serde(default)]
    pub scripts: Option<EngineScripts>,
}
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EngineScripts {
    #[serde(default)]
    pub policy: Option<String>,
    #[serde(default)]
    pub ignored_lifecycles: Vec<String>,
    #[serde(default)]
    pub allowed: Vec<AllowedScript>,
    #[serde(default)]
    pub denied: Vec<AllowedScript>,
}
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AllowedScript {
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub lifecycle: String,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}
impl AllowedScript {
    pub fn command_text(&self) -> Option<&str> {
        self.command
            .as_deref()
            .filter(|value| !value.is_empty())
            .or(self.script.as_deref().filter(|value| !value.is_empty()))
    }
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PlatformPackages {
    pub packages: Vec<String>,
    #[serde(default)]
    pub requests: Option<u64>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub integrity: Option<String>,
    #[serde(default)]
    pub dependencies: Vec<DependencyEdge>,
    #[serde(default)]
    pub os: Option<Vec<String>>,
    #[serde(default)]
    pub cpu: Option<Vec<String>>,
    #[serde(default)]
    pub libc: Option<Vec<String>>,
    #[serde(flatten)]
    pub extra: HashMap<String, serde_json::Value>,
}
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DependencyEdge {
    pub name: String,
    pub target: String,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub peer: bool,
}

impl RuntimeNpmLock {
    pub fn parse(json: &str) -> Result<Self, PackageError> {
        let lock: Self = serde_json::from_str(json)?;
        if lock.schema_version != 1 {
            return Err(PackageError::InvalidConfig(format!(
                "unsupported runtime npm lock schema {}",
                lock.schema_version
            )));
        }
        Ok(lock)
    }
    pub fn from_str(json: &str) -> Result<Self, PackageError> {
        Self::parse(json)
    }
    pub fn from_path(path: impl AsRef<Path>) -> Result<Self, PackageError> {
        Self::parse(&fs::read_to_string(path)?)
    }
    pub fn load(path: impl AsRef<Path>) -> Result<Self, PackageError> {
        Self::from_path(path)
    }
}

pub fn platform_key() -> String {
    platform_key_from_rust(std::env::consts::OS, std::env::consts::ARCH)
}
/// Map Rust `std::env::consts` OS/arch names onto npm lock platform keys.
pub fn platform_key_from_rust(os: &str, arch: &str) -> String {
    let os = match os {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    };
    let arch = match arch {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    format!("{os}-{arch}")
}
pub fn platform_key_for(os: &str, cpu: &str) -> String {
    format!("{os}-{cpu}")
}
fn exe_suffix() -> &'static str {
    if cfg!(windows) { ".exe" } else { "" }
}
fn expand_tokens(value: &str, platform: &str) -> String {
    value
        .replace("{platform}", platform)
        .replace("{exe}", exe_suffix())
}
fn allows(list: &Option<Vec<String>>, value: &str) -> bool {
    let Some(values) = list else { return true };
    if values.iter().any(|v| v == &format!("!{value}")) {
        return false;
    };
    values.iter().any(|v| v == value)
}
pub fn matches_platform(package: &LockedPackage, key: &str) -> bool {
    let mut parts = key.splitn(2, '-');
    let os = parts.next().unwrap_or(key);
    let cpu = parts.next().unwrap_or("");
    allows(&package.os, os)
        && allows(&package.cpu, cpu)
        && package
            .libc
            .as_ref()
            .map(|v| v.iter().any(|x| x == "glibc" || x == "any"))
            .unwrap_or(true)
}

fn package_name_valid(name: &str) -> bool {
    let valid_part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-_".contains(c))
    };
    if let Some(scoped) = name.strip_prefix('@') {
        let mut parts = scoped.split('/');
        matches!((parts.next(), parts.next(), parts.next()), (Some(scope), Some(pkg), None) if valid_part(scope) && valid_part(pkg))
    } else {
        valid_part(name)
    }
}
fn version_valid(version: &str) -> bool {
    let (core, pre) = version
        .split_once('-')
        .map_or((version, None), |(core, pre)| (core, Some(pre)));
    let mut components = core.split('.');
    let valid_number = |value: &str| !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());
    if !matches!((components.next(), components.next(), components.next(), components.next()), (Some(a), Some(b), Some(c), None) if valid_number(a) && valid_number(b) && valid_number(c))
    {
        return false;
    }
    pre.map(|value| {
        !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-".contains(c))
    })
    .unwrap_or(true)
}
pub fn registry_tarball_url(
    base_url: &str,
    name: &str,
    version: &str,
) -> Result<String, PackageError> {
    if !package_name_valid(name) || !version_valid(version) {
        return Err(PackageError::InvalidConfig(format!(
            "invalid package identity {name}@{version}"
        )));
    }
    let base = reqwest::Url::parse(
        if base_url.ends_with('/') {
            base_url.to_owned()
        } else {
            format!("{base_url}/")
        }
        .as_str(),
    )
    .map_err(|e| PackageError::InvalidConfig(e.to_string()))?;
    let loopback = matches!(base.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if base.scheme() != "https" && !(base.scheme() == "http" && loopback) {
        return Err(PackageError::InvalidConfig(
            "registry requires HTTPS (or loopback HTTP)".into(),
        ));
    }
    let basename = name.rsplit('/').next().unwrap_or(name);
    let mut url = base
        .join(&format!("{name}/-/{basename}-{version}.tgz"))
        .map_err(|e| PackageError::InvalidConfig(e.to_string()))?;
    if url.origin() != base.origin() || !url.path().starts_with(base.path()) {
        return Err(PackageError::InvalidConfig(
            "tarball escapes registry root".into(),
        ));
    }
    url.set_query(None);
    Ok(url.to_string())
}

pub async fn order_registries(
    registries: &[String],
    name: &str,
    version: &str,
) -> Result<Vec<String>, PackageError> {
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    order_registries_with_client(registries, name, version, &client).await
}
pub async fn order_registries_with_client(
    registries: &[String],
    name: &str,
    version: &str,
    client: &Client,
) -> Result<Vec<String>, PackageError> {
    let candidates: Vec<String> = registries
        .iter()
        .filter(|x| !x.is_empty())
        .cloned()
        .collect();
    let mut tasks = Vec::new();
    for (index, base) in candidates.iter().enumerate() {
        let client = client.clone();
        let base = base.clone();
        let name = name.to_owned();
        let version = version.to_owned();
        tasks.push(tokio::spawn(async move {
            let url = registry_tarball_url(&base, &name, &version)?;
            let start = std::time::Instant::now();
            let mut response = client
                .head(&url)
                .timeout(Duration::from_secs(2))
                .send()
                .await?;
            if matches!(
                response.status(),
                StatusCode::FORBIDDEN
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::NOT_IMPLEMENTED
            ) {
                response = client
                    .get(&url)
                    .header("Range", "bytes=0-0")
                    .timeout(Duration::from_secs(2))
                    .send()
                    .await?;
            }
            if !response.status().is_success() {
                return Err(PackageError::Http(response.status()));
            }
            Ok::<_, PackageError>((index, start.elapsed()))
        }));
    }
    let mut healthy = Vec::new();
    for task in tasks {
        if let Ok(Ok(v)) = task.await {
            healthy.push(v);
        }
    }
    healthy.sort_by_key(|(_, elapsed)| *elapsed);
    let mut result: Vec<String> = healthy
        .into_iter()
        .map(|(i, _)| candidates[i].clone())
        .collect();
    for candidate in candidates {
        if !result.contains(&candidate) {
            result.push(candidate);
        }
    }
    Ok(result)
}

pub fn verify_integrity(bytes: &[u8], integrity: &str) -> Result<(), PackageError> {
    for token in integrity.split_whitespace() {
        let Some((algorithm, digest)) = token.split_once('-') else {
            continue;
        };
        let computed = match algorithm {
            "sha512" => STANDARD.encode(Sha512::digest(bytes)),
            "sha256" => STANDARD.encode(Sha256::digest(bytes)),
            _ => continue,
        };
        if computed == digest {
            return Ok(());
        }
    }
    Err(PackageError::IntegrityMismatch)
}
fn safe_relative(path: &Path) -> Result<PathBuf, PackageError> {
    if path.is_absolute() {
        return Err(PackageError::Layout("absolute archive path".into()));
    }
    for component in path.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(PackageError::Layout(format!(
                "path traversal: {}",
                path.display()
            )));
        }
    }
    Ok(path.to_path_buf())
}
struct ListedEntry {
    path: PathBuf,
    is_dir: bool,
}
fn common_top_prefix(entries: &[ListedEntry]) -> Option<String> {
    let mut prefix: Option<String> = None;
    let mut nested = false;
    for entry in entries {
        let comps: Vec<_> = entry
            .path
            .components()
            .filter(|component| !matches!(component, Component::CurDir))
            .collect();
        if comps.is_empty() {
            continue;
        }
        if comps.len() == 1 && !entry.is_dir {
            return None;
        }
        if comps.len() >= 2 {
            nested = true;
        }
        let first = comps[0].as_os_str().to_string_lossy().into_owned();
        if first.is_empty() || first == ".." {
            return None;
        }
        match &prefix {
            None => prefix = Some(first),
            Some(existing) if existing != &first => return None,
            _ => {}
        }
    }
    if nested { prefix } else { None }
}
fn strip_top_prefix(path: &Path, prefix: Option<&str>) -> PathBuf {
    let Some(prefix) = prefix else {
        return path.to_path_buf();
    };
    let mut comps = path
        .components()
        .filter(|component| !matches!(component, Component::CurDir));
    if comps.next().and_then(|component| component.as_os_str().to_str()) == Some(prefix) {
        comps.collect()
    } else {
        path.to_path_buf()
    }
}
fn archive_entries(bytes: &[u8]) -> Result<Vec<ListedEntry>, PackageError> {
    let mut listed = Vec::new();
    let mut archive = Archive::new(GzDecoder::new(Cursor::new(bytes)));
    for item in archive.entries()? {
        let entry = item?;
        let path = safe_relative(&entry.path()?.into_owned())?;
        let kind = entry.header().entry_type();
        if kind.is_symlink()
            || kind.is_hard_link()
            || kind.is_block_special()
            || kind.is_character_special()
            || kind.is_fifo()
        {
            return Err(PackageError::Layout(
                "archive links or devices are not permitted".into(),
            ));
        }
        listed.push(ListedEntry {
            path,
            is_dir: kind.is_dir(),
        });
    }
    Ok(listed)
}
fn set_extracted_mode(path: &Path, mode: u32) -> Result<(), PackageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bits = if mode & 0o111 != 0 { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(bits))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
    Ok(())
}
pub fn extract_tgz(bytes: &[u8], destination: &Path) -> Result<(), PackageError> {
    fs::create_dir_all(destination)?;
    let listed = archive_entries(bytes)?;
    let prefix = common_top_prefix(&listed);
    let mut archive = Archive::new(GzDecoder::new(Cursor::new(bytes)));
    for item in archive.entries()? {
        let mut entry = item?;
        let entry_path = safe_relative(&entry.path()?.into_owned())?;
        let kind = entry.header().entry_type();
        if kind.is_symlink()
            || kind.is_hard_link()
            || kind.is_block_special()
            || kind.is_character_special()
            || kind.is_fifo()
        {
            return Err(PackageError::Layout(
                "archive links or devices are not permitted".into(),
            ));
        }
        let relative = strip_top_prefix(&entry_path, prefix.as_deref());
        if relative.as_os_str().is_empty() {
            continue;
        }
        let relative = safe_relative(&relative)?;
        let out = destination.join(&relative);
        if !out.starts_with(destination) {
            return Err(PackageError::Layout("archive escapes destination".into()));
        }
        if kind.is_dir() {
            fs::create_dir_all(&out)?;
            continue;
        }
        if !kind.is_file() {
            return Err(PackageError::Layout("unsupported archive entry".into()));
        }
        if entry.size() > 4 * 1024 * 1024 * 1024 {
            return Err(PackageError::Layout("archive entry too large".into()));
        }
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = fs::File::create(&out)?;
        std::io::copy(&mut entry, &mut file)?;
        set_extracted_mode(&out, entry.header().mode().unwrap_or(0o644))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LayoutPlan {
    pub placements: BTreeMap<String, String>,
}
fn package_id(name: &str, version: &str) -> String {
    format!("{name}@{version}")
}
pub fn plan_layout(engine: &RuntimeEngine, key: &str) -> Result<LayoutPlan, PackageError> {
    let root_id = package_id(&engine.package, &engine.version);
    if !engine.packages.contains_key(&root_id) {
        return Err(PackageError::MissingDependency(root_id));
    }
    let mut selected = HashSet::new();
    if let Some(platform) = engine.platforms.get(key) {
        selected.extend(platform.packages.iter().cloned());
    } else {
        selected.insert(root_id.clone());
        let mut q = vec![root_id.clone()];
        while let Some(id) = q.pop() {
            let pkg = engine
                .packages
                .get(&id)
                .ok_or_else(|| PackageError::MissingDependency(id.clone()))?;
            if !matches_platform(pkg, key) {
                continue;
            }
            for dep in &pkg.dependencies {
                selected.insert(dep.target.clone());
                q.push(dep.target.clone());
            }
        }
    }
    selected.insert(root_id.clone());
    let mut placements = BTreeMap::new();
    placements.insert(format!("node_modules/{}", engine.package), root_id.clone());
    let mut q = vec![(root_id, String::new())];
    while let Some((id, parent)) = q.pop() {
        let pkg = engine
            .packages
            .get(&id)
            .ok_or_else(|| PackageError::MissingDependency(id.clone()))?;
        for dep in &pkg.dependencies {
            if !selected.contains(&dep.target) {
                if dep.optional {
                    continue;
                }
                return Err(PackageError::MissingDependency(dep.target.clone()));
            }
            let top = format!("node_modules/{}", dep.name);
            let slot = if !placements.contains_key(&top) {
                top
            } else if placements[&top] == dep.target {
                continue;
            } else {
                format!("{parent}/node_modules/{}", dep.name)
            };
            if let Some(existing) = placements.get(&slot) {
                if existing != &dep.target {
                    return Err(PackageError::Layout(format!("conflict at {slot}")));
                }
                continue;
            }
            placements.insert(slot.clone(), dep.target.clone());
            q.push((dep.target.clone(), slot));
        }
    }
    Ok(LayoutPlan { placements })
}
pub fn verify_layout(
    root: &Path,
    engine: &RuntimeEngine,
    plan: &LayoutPlan,
) -> Result<(), PackageError> {
    for (relative, id) in &plan.placements {
        let data = fs::read_to_string(root.join(relative).join("package.json"))
            .map_err(|_| PackageError::Layout(format!("missing {relative}")))?;
        let json: serde_json::Value =
            serde_json::from_str(&data).map_err(|e| PackageError::Layout(e.to_string()))?;
        let expected = engine
            .packages
            .get(id)
            .ok_or_else(|| PackageError::MissingDependency(id.clone()))?;
        if json.get("name").and_then(|v| v.as_str()) != Some(expected.name.as_str())
            || json.get("version").and_then(|v| v.as_str()) != Some(expected.version.as_str())
        {
            return Err(PackageError::Layout(format!(
                "manifest mismatch at {relative}"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct PackageStoreConfig {
    pub data_dir: PathBuf,
    pub npm_lock_path: Option<PathBuf>,
}
impl PackageStoreConfig {
    pub fn cache_dir(&self) -> PathBuf {
        self.data_dir.join("cache/npm")
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReadyRecord {
    pub schema_version: u32,
    pub entry: String,
    pub version: String,
    pub kind: String,
    #[serde(default)]
    pub native_node_path: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
}
#[derive(Debug)]
pub struct Lease {
    path: PathBuf,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
#[derive(Debug)]
pub struct InstalledEngine {
    pub id: String,
    pub version: String,
    pub kind: String,
    pub entry: PathBuf,
    pub native_node_path: Option<PathBuf>,
    pub lease: Lease,
}
#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub id: String,
    pub installed: bool,
    pub version: Option<String>,
    pub entry: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct LocalProbeResult {
    pub id: String,
    pub available: bool,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}
#[derive(Clone)]
pub struct PackageManager {
    pub config: PackageStoreConfig,
    pub lock: RuntimeNpmLock,
    client: Client,
}
struct StagingGuard(PathBuf);
impl Drop for StagingGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[derive(Debug, Deserialize)]
struct EntrySpec {
    #[serde(default, rename = "type")]
    kind: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    package: Option<String>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default, rename = "probeVersion")]
    probe_version: Option<String>,
    #[serde(default)]
    module: Option<String>,
    #[serde(default, rename = "export")]
    export_name: Option<String>,
}

/// Lockfile lookup: explicit path, then `WOOHAA3_RUNTIME_NPM_LOCK_FILE`, then `<state>/runtime-npm-lock.json`.
pub fn resolve_lock_path(explicit: Option<&Path>, state_dir: &Path) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = explicit {
        candidates.push(path.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("WOOHAA3_RUNTIME_NPM_LOCK_FILE") {
        if !env_path.is_empty() {
            candidates.push(PathBuf::from(env_path));
        }
    }
    candidates.push(state_dir.join("runtime-npm-lock.json"));
    candidates.into_iter().find(|path| path.is_file())
}

impl PackageManager {
    pub fn new(config: PackageStoreConfig, lock: RuntimeNpmLock) -> Result<Self, PackageError> {
        Ok(Self {
            config,
            lock,
            client: Client::builder().build()?,
        })
    }
    fn engine<'a>(&'a self, id: &str) -> Result<&'a RuntimeEngine, PackageError> {
        self.lock
            .engines
            .get(id)
            .ok_or_else(|| PackageError::EngineNotFound(id.into()))
    }
    fn engine_dir(&self, id: &str) -> Result<PathBuf, PackageError> {
        let engine = self.engine(id)?;
        Ok(self
            .config
            .data_dir
            .join("engines")
            .join(id)
            .join(&engine.version)
            .join(platform_key()))
    }
    fn cache_file(&self, package_id: &str) -> PathBuf {
        self.config.cache_dir().join(format!(
            "{}.tgz",
            Sha256::digest(package_id.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ))
    }
    fn read_cached(cache: &Path, integrity: Option<&str>) -> Option<Vec<u8>> {
        let cached = fs::read(cache).ok()?;
        if cached.is_empty() {
            return None;
        }
        if let Some(integrity) = integrity {
            if verify_integrity(&cached, integrity).is_err() {
                let _ = fs::remove_file(cache);
                return None;
            }
        }
        Some(cached)
    }
    fn live_leases(dir: &Path) -> Result<Vec<PathBuf>, PackageError> {
        let lease_dir = dir.join(".leases");
        fs::create_dir_all(&lease_dir)?;
        let mut live = Vec::new();
        for item in fs::read_dir(lease_dir)? {
            let path = item?.path();
            let pid = serde_json::from_str::<serde_json::Value>(
                &fs::read_to_string(&path).unwrap_or_default(),
            )
            .ok()
            .and_then(|v| v.get("pid").and_then(|x| x.as_u64()));
            if pid
                .map(|p| unsafe { libc::kill(p as i32, 0) == 0 })
                .unwrap_or(false)
            {
                live.push(path)
            } else {
                let _ = fs::remove_file(path);
            }
        }
        Ok(live)
    }
    pub fn status(&self, id: &str) -> Result<EngineStatus, PackageError> {
        let ready = self.engine_dir(id)?.join("ready.json");
        if !ready.exists() {
            return Ok(EngineStatus {
                id: id.into(),
                installed: false,
                version: None,
                entry: None,
            });
        }
        let r: ReadyRecord = serde_json::from_str(&fs::read_to_string(ready)?)?;
        Ok(EngineStatus {
            id: id.into(),
            installed: true,
            version: Some(r.version),
            entry: Some(r.entry),
        })
    }
    pub fn list_engines(&self) -> Vec<String> {
        let mut ids: Vec<_> = self.lock.engines.keys().cloned().collect();
        ids.sort();
        ids
    }
    pub fn probe_local(&self, id: &str) -> LocalProbeResult {
        // 1. 先查受管 woohaa3-pkg 目录
        if let Ok(record) = self.verify_engine(id) {
            let entry_path = PathBuf::from(&record.entry);
            if entry_path.is_file() {
                return LocalProbeResult {
                    id: id.to_string(),
                    available: true,
                    source: "managed".to_string(),
                    executable_path: Some(record.entry),
                    version: Some(record.version),
                    error: None,
                };
            }
        }

        // 2. 查 PATH 及常见用户目录，执行 --version 探针
        let mut last_error = None;
        if let Some((path, ver)) = probe_system_executable(id, &mut last_error) {
            return LocalProbeResult {
                id: id.to_string(),
                available: true,
                source: "system".to_string(),
                executable_path: Some(path.to_string_lossy().into_owned()),
                version: ver,
                error: None,
            };
        }

        // 3. 本机未找到
        LocalProbeResult {
            id: id.to_string(),
            available: false,
            source: "none".to_string(),
            executable_path: None,
            version: None,
            error: last_error.or_else(|| Some(format!("engine `{id}` not found locally"))),
        }
    }

    pub fn resolve_managed_node(&self) -> Option<PathBuf> {
        // 1. WOOHAA3_NODE_BIN 环境变量
        if let Ok(explicit) = std::env::var("WOOHAA3_NODE_BIN") {
            let path = PathBuf::from(explicit);
            if path.is_file() {
                return Some(path);
            }
        }

        // 2. lock 文件中的 node 受管包安装路径
        if self.lock.engines.contains_key("node") {
            if let Ok(record) = self.verify_engine("node") {
                let entry_path = PathBuf::from(&record.entry);
                if entry_path.is_file() {
                    return Some(entry_path);
                }
            }
        }

        let node_engine_base = self.config.data_dir.join("engines/node");
        if node_engine_base.is_dir() {
            if let Ok(entries) = fs::read_dir(&node_engine_base) {
                for version_entry in entries.flatten() {
                    let platform_dir = version_entry.path().join(platform_key());
                    let ready_file = platform_dir.join("ready.json");
                    if ready_file.is_file() {
                        if let Ok(record) = serde_json::from_str::<ReadyRecord>(
                            &fs::read_to_string(&ready_file).unwrap_or_default(),
                        ) {
                            let entry_path = PathBuf::from(record.entry);
                            if entry_path.is_file() {
                                return Some(entry_path);
                            }
                        }
                    }
                    let bin_node = platform_dir
                        .join("bin")
                        .join(if cfg!(windows) { "node.exe" } else { "node" });
                    if bin_node.is_file() {
                        return Some(bin_node);
                    }
                }
            }
        }

        // 3. PATH 中的 node
        find_node()
    }

    pub async fn install_engine_cancellable<F>(
        &self,
        id: &str,
        cancel: Arc<AtomicBool>,
        mut progress: F,
    ) -> Result<ReadyRecord, PackageError>
    where
        F: FnMut(u64, u64) + Send,
    {
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        let engine = self.engine(id)?;
        let key = platform_key();
        let plan = plan_layout(engine, &key)?;
        let destination = self.engine_dir(id)?;
        let staging = self
            .config
            .data_dir
            .join("engines")
            .join(format!(".staging-{id}-{}", Uuid::new_v4()));
        let _guard = StagingGuard(staging.clone());
        fs::create_dir_all(&staging)?;
        fs::create_dir_all(self.config.cache_dir())?;
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        let registries = std::iter::once(self.lock.registry.default.clone())
            .chain(self.lock.registry.mirrors.clone())
            .collect::<Vec<_>>();
        let probe = plan.placements.iter().find_map(|(_, package_id)| {
            let pkg = engine.packages.get(package_id)?;
            let cache = self.cache_file(package_id);
            if Self::read_cached(&cache, pkg.integrity.as_deref()).is_some() {
                None
            } else {
                Some(pkg)
            }
        });
        let ordered = if let Some(pkg) = probe {
            order_registries_with_client(&registries, &pkg.name, &pkg.version, &self.client).await?
        } else {
            registries
        };
        let total = plan.placements.len() as u64;
        let mut done = 0u64;
        for (relative, package_id) in &plan.placements {
            if cancel.load(Ordering::Relaxed) {
                return Err(PackageError::Cancelled);
            }
            let pkg = engine
                .packages
                .get(package_id)
                .ok_or_else(|| PackageError::MissingDependency(package_id.clone()))?;
            let cache = self.cache_file(package_id);
            let bytes = if let Some(cached) = Self::read_cached(&cache, pkg.integrity.as_deref()) {
                cached
            } else {
                self.download_package(pkg, &ordered, &cache).await?
            };
            if cancel.load(Ordering::Relaxed) {
                return Err(PackageError::Cancelled);
            }
            if let Some(integrity) = &pkg.integrity {
                verify_integrity(&bytes, integrity)?;
            }
            let target = staging.join(relative);
            fs::create_dir_all(&target)?;
            extract_tgz(&bytes, &target)?;
            if cancel.load(Ordering::Relaxed) {
                return Err(PackageError::Cancelled);
            }
            done += 1;
            progress(done, total);
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        verify_layout(&staging, engine, &plan)?;
        let entry = self
            .materialize_entry(&staging, &destination, engine, &plan)
            .await?;
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        self.run_allowed_scripts(&staging, engine, &plan).await?;
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        let native = resolve_native_node_path(&staging)
            .map(|path| remap_path(&staging, &destination, &path));
        let record = ReadyRecord {
            schema_version: 1,
            entry: entry.to_string_lossy().into_owned(),
            version: engine.version.clone(),
            kind: engine.kind.clone(),
            native_node_path: native.map(|path| path.to_string_lossy().into_owned()),
            platform: Some(key),
        };
        fs::write(
            staging.join("ready.json"),
            serde_json::to_vec_pretty(&record)?,
        )?;
        if cancel.load(Ordering::Relaxed) {
            return Err(PackageError::Cancelled);
        }
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        if destination.exists() {
            let old = self
                .config
                .data_dir
                .join("engines")
                .join(format!(".old-{id}-{}", Uuid::new_v4()));
            fs::rename(&destination, &old)?;
            if let Err(error) = fs::rename(&staging, &destination) {
                let _ = fs::rename(&old, &destination);
                return Err(error.into());
            }
            let _ = fs::remove_dir_all(old);
        } else {
            fs::rename(&staging, &destination)?;
        }
        Ok(record)
    }

    pub async fn install_engine<F>(
        &self,
        id: &str,
        progress: F,
    ) -> Result<ReadyRecord, PackageError>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.install_engine_cancellable(id, Arc::new(AtomicBool::new(false)), progress)
            .await
    }
    async fn download_package(
        &self,
        pkg: &LockedPackage,
        ordered: &[String],
        cache: &Path,
    ) -> Result<Vec<u8>, PackageError> {
        let mut fetched = None;
        let mut last_error = None;
        for registry in ordered {
            let url = match registry_tarball_url(registry, &pkg.name, &pkg.version) {
                Ok(url) => url,
                Err(error) => {
                    last_error = Some(error);
                    continue;
                }
            };
            let response = match self.client.get(url).send().await {
                Ok(response) => response,
                Err(error) => {
                    last_error = Some(PackageError::Network(error));
                    continue;
                }
            };
            if !response.status().is_success() {
                last_error = Some(PackageError::Http(response.status()));
                continue;
            }
            let bytes = match response.bytes().await {
                Ok(bytes) => bytes.to_vec(),
                Err(error) => {
                    last_error = Some(PackageError::Network(error));
                    continue;
                }
            };
            if let Some(integrity) = &pkg.integrity {
                if let Err(error) = verify_integrity(&bytes, integrity) {
                    last_error = Some(error);
                    continue;
                }
            }
            fetched = Some(bytes);
            break;
        }
        let bytes = fetched.ok_or_else(|| last_error.unwrap_or(PackageError::IntegrityMismatch))?;
        fs::write(cache, &bytes)?;
        Ok(bytes)
    }
    async fn materialize_entry(
        &self,
        staging: &Path,
        destination: &Path,
        engine: &RuntimeEngine,
        plan: &LayoutPlan,
    ) -> Result<PathBuf, PackageError> {
        let spec: EntrySpec = serde_json::from_value(engine.entry.clone())
            .map_err(|error| PackageError::Layout(error.to_string()))?;
        let key = platform_key();
        match spec.kind.as_deref() {
            Some("package-file") => {
                let package = expand_tokens(
                    spec.package
                        .as_deref()
                        .ok_or_else(|| PackageError::Layout("package-file entry missing package".into()))?,
                    &key,
                );
                let pattern = expand_tokens(
                    spec.pattern
                        .as_deref()
                        .ok_or_else(|| PackageError::Layout("package-file entry missing pattern".into()))?,
                    &key,
                );
                let found = resolve_package_file(staging, engine, plan, &package, &pattern)?;
                set_extracted_mode(&found, 0o755)?;
                if let Some(expected) = spec.probe_version.as_deref().filter(|value| !value.is_empty())
                {
                    probe_version(&found, expected).await?;
                }
                Ok(remap_path(staging, destination, &found))
            }
            Some("module-generator") => {
                let file = spec
                    .file
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .unwrap_or("entry.mjs");
                let module = spec
                    .module
                    .as_deref()
                    .ok_or_else(|| PackageError::Layout("module-generator entry missing module".into()))?;
                let export_name = spec.export_name.as_deref().ok_or_else(|| {
                    PackageError::Layout("module-generator entry missing export".into())
                })?;
                let relative = safe_relative(Path::new(file))?;
                let staged = staging.join(&relative);
                if let Some(parent) = staged.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(&staged, module_generator_source(&engine.id, module, export_name)?)?;
                set_extracted_mode(&staged, 0o644)?;
                Ok(destination.join(relative))
            }
            Some(other) => Err(PackageError::Layout(format!(
                "unsupported entry type {other}"
            ))),
            None => {
                let file = spec.file.as_deref().unwrap_or("");
                let relative = if file.is_empty() {
                    PathBuf::new()
                } else {
                    safe_relative(Path::new(file))?
                };
                Ok(destination
                    .join("node_modules")
                    .join(&engine.package)
                    .join(relative))
            }
        }
    }
    async fn run_allowed_scripts(
        &self,
        staging: &Path,
        engine: &RuntimeEngine,
        plan: &LayoutPlan,
    ) -> Result<(), PackageError> {
        let Some(scripts) = &engine.scripts else {
            return Ok(());
        };
        let allowed: Vec<_> = scripts
            .allowed
            .iter()
            .filter(|script| script.command_text().is_some())
            .collect();
        if allowed.is_empty() {
            return Ok(());
        }
        let Some(node) = find_node() else {
            return Ok(());
        };
        for script in allowed {
            let Some(command) = script.command_text() else {
                continue;
            };
            let args = node_script_args(command)?;
            let dirs = package_dirs_named(staging, engine, plan, &script.package);
            if dirs.is_empty() {
                continue;
            }
            for directory in dirs {
                if !directory.is_dir() {
                    continue;
                }
                let script_path = directory.join(&args[0]);
                if !script_path.is_file() {
                    return Err(PackageError::Layout(format!(
                        "allowlisted script missing: {}",
                        script_path.display()
                    )));
                }
                let child = tokio::process::Command::new(&node)
                    .args(&args)
                    .current_dir(&directory)
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|error| {
                        PackageError::Layout(format!("lifecycle script failed to start: {error}"))
                    })?;
                let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
                    .await
                    .map_err(|_| PackageError::Layout("lifecycle script timed out".into()))?
                    .map_err(|error| PackageError::Layout(format!("lifecycle script failed: {error}")))?;
                if !output.status.success() {
                    return Err(PackageError::Layout(format!(
                        "lifecycle script exited {}",
                        output.status
                    )));
                }
            }
        }
        Ok(())
    }
    fn record_usable(&self, id: &str, record: &ReadyRecord) -> bool {
        record.version == self.engine(id).map(|engine| engine.version.as_str()).unwrap_or("")
            && record
                .platform
                .as_deref()
                .map(|platform| platform == platform_key())
                .unwrap_or(true)
    }
    fn installed_from(&self, id: &str, record: &ReadyRecord, lease: Lease) -> InstalledEngine {
        InstalledEngine {
            id: id.into(),
            version: record.version.clone(),
            kind: record.kind.clone(),
            entry: PathBuf::from(&record.entry),
            native_node_path: record.native_node_path.as_ref().map(PathBuf::from),
            lease,
        }
    }
    pub async fn ensure_engine_cancellable<F>(
        &self,
        id: &str,
        auto_install: bool,
        cancel: Arc<AtomicBool>,
        progress: F,
    ) -> Result<InstalledEngine, PackageError>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.engine(id)?;
        if let Ok(record) = self.verify_engine(id) {
            if self.record_usable(id, &record) {
                let lease = self.acquire_lease(id)?;
                return Ok(self.installed_from(id, &record, lease));
            }
        }
        if !auto_install {
            return Err(PackageError::EngineNotInstalled(id.into()));
        }
        let record = self.install_engine_cancellable(id, cancel, progress).await?;
        let lease = self.acquire_lease(id)?;
        Ok(self.installed_from(id, &record, lease))
    }
    pub async fn ensure_engine<F>(
        &self,
        id: &str,
        auto_install: bool,
        progress: F,
    ) -> Result<InstalledEngine, PackageError>
    where
        F: FnMut(u64, u64) + Send,
    {
        self.ensure_engine_cancellable(id, auto_install, Arc::new(AtomicBool::new(false)), progress)
            .await
    }
    pub fn verify_engine(&self, id: &str) -> Result<ReadyRecord, PackageError> {
        let dir = self.engine_dir(id)?;
        let record: ReadyRecord =
            serde_json::from_str(&fs::read_to_string(dir.join("ready.json"))?)?;
        if !path_within(&dir, Path::new(&record.entry)) {
            return Err(PackageError::Layout("entry escapes installation".into()));
        }
        if let Some(native) = record.native_node_path.as_deref() {
            if !path_within(&dir, Path::new(native)) {
                return Err(PackageError::Layout(
                    "native_node_path escapes installation".into(),
                ));
            }
        }
        Ok(record)
    }
    pub fn remove_engine(&self, id: &str) -> Result<(), PackageError> {
        let dir = self.engine_dir(id)?;
        if !dir.exists() {
            return Ok(());
        }
        if !Self::live_leases(&dir)?.is_empty() {
            fs::write(dir.join(".release-requested"), b"{}")?;
            return Err(PackageError::Busy);
        }
        fs::remove_dir_all(dir)?;
        Ok(())
    }
    pub fn acquire_lease(&self, id: &str) -> Result<Lease, PackageError> {
        self.verify_engine(id)?;
        let directory = self.engine_dir(id)?;
        if directory.join(".release-requested").exists() {
            return Err(PackageError::Busy);
        }
        let leases = directory.join(".leases");
        fs::create_dir_all(&leases)?;
        let path = leases.join(format!("{}-{}.json", std::process::id(), Uuid::new_v4()));
        fs::write(
            &path,
            serde_json::json!({"pid":std::process::id()}).to_string(),
        )?;
        if self.verify_engine(id).is_err() {
            let _ = fs::remove_file(&path);
            return Err(PackageError::EngineNotFound(id.into()));
        }
        Ok(Lease { path })
    }
}

fn path_within(root: &Path, path: &Path) -> bool {
    path.starts_with(root)
}
fn remap_path(staging: &Path, destination: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(staging)
        .map(|relative| destination.join(relative))
        .unwrap_or_else(|_| path.to_path_buf())
}
fn find_node() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("WOOHAA3_NODE_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut search_dirs = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);
    if let Some(home) = home {
        for dir in [
            home.join(".nvm/current/bin"),
            home.join(".asdf/shims"),
            home.join(".fnm/current/bin"),
            home.join(".volta/bin"),
            home.join(".local/bin"),
        ] {
            if dir.is_dir() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }
    #[cfg(unix)]
    {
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
    for dir in search_dirs {
        let candidate = dir.join(if cfg!(windows) { "node.exe" } else { "node" });
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn probe_system_executable(
    id: &str,
    last_error: &mut Option<String>,
) -> Option<(PathBuf, Option<String>)> {
    let mut names = vec![id.to_string()];
    if cfg!(windows) {
        names.push(format!("{id}.cmd"));
        names.push(format!("{id}.exe"));
        names.push(format!("{id}.bat"));
    }

    let mut search_dirs = Vec::new();

    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from);

    if let Some(home) = home {
        let candidates = [
            home.join(".local/bin"),
            home.join(".cargo/bin"),
            home.join(".npm-global/bin"),
            home.join("bin"),
            home.join(".volta/bin"),
            home.join(".nvm/current/bin"),
            home.join(".asdf/shims"),
            home.join(".fnm/current/bin"),
        ];
        for dir in candidates {
            if dir.is_dir() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    #[cfg(unix)]
    {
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

    for dir in search_dirs {
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                match std::process::Command::new(&candidate)
                    .arg("--version")
                    .output()
                {
                    Ok(output) if output.status.success() => {
                        let text = format!(
                            "{}{}",
                            String::from_utf8_lossy(&output.stdout),
                            String::from_utf8_lossy(&output.stderr)
                        );
                        let ver = text
                            .lines()
                            .next()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty());
                        return Some((candidate, ver));
                    }
                    Ok(output) => {
                        *last_error = Some(format!(
                            "version probe exited non-zero status {}",
                            output.status
                        ));
                    }
                    Err(e) => {
                        *last_error = Some(format!("version probe execution failed: {e}"));
                    }
                }
            }
        }
    }
    None
}
fn node_script_args(command: &str) -> Result<Vec<String>, PackageError> {
    let mut parts = command.split_whitespace();
    let program = parts.next().unwrap_or("");
    if program != "node" {
        return Err(PackageError::Layout(format!(
            "only node lifecycle scripts are allowlisted: {command}"
        )));
    }
    let args: Vec<String> = parts.map(str::to_string).collect();
    if args.is_empty()
        || args.iter().any(|arg| {
            arg.contains("..")
                || arg.starts_with('/')
                || arg.starts_with('\\')
                || arg.contains('|')
                || arg.contains(';')
                || arg.contains('&')
                || arg.contains('\0')
        })
    {
        return Err(PackageError::Layout(
            "lifecycle script path is not contained".into(),
        ));
    }
    Ok(args)
}
fn package_dirs_named(
    staging: &Path,
    engine: &RuntimeEngine,
    plan: &LayoutPlan,
    name: &str,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for (slot, id) in &plan.placements {
        let name_match = engine
            .packages
            .get(id)
            .map(|pkg| pkg.name == name)
            .unwrap_or(false);
        let slot_match = slot.ends_with(&format!("node_modules/{name}"));
        if name_match || slot_match {
            let path = staging.join(slot);
            if !dirs.contains(&path) {
                dirs.push(path);
            }
        }
    }
    dirs
}
fn js_ident(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {
            chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
        }
        _ => false,
    }
}
fn module_generator_source(id: &str, module: &str, export_name: &str) -> Result<String, PackageError> {
    if !js_ident(export_name) {
        return Err(PackageError::Layout(format!(
            "invalid module export {export_name}"
        )));
    }
    if module.is_empty()
        || module.split('/').any(|part| part.is_empty() || part == "." || part == "..")
        || module.contains('\\')
        || module.contains('\0')
    {
        return Err(PackageError::Layout("invalid module specifier".into()));
    }
    let argv_name = serde_json::to_string(id).map_err(|error| PackageError::Layout(error.to_string()))?;
    let module_url = serde_json::to_string(&format!("./node_modules/{module}"))
        .map_err(|error| PackageError::Layout(error.to_string()))?;
    Ok(format!(
        "process.argv = [process.argv[0], {argv_name}, ...process.argv.slice(2)]; const {{ {export_name} }} = await import(new URL({module_url}, import.meta.url)); await {export_name}();\n"
    ))
}
fn resolve_native_node_path(staging: &Path) -> Option<PathBuf> {
    let node_modules = staging.join("node_modules");
    let package = node_modules.join("node-addon-require-builtin/package.json");
    if package.is_file() || node_modules.is_dir() {
        Some(node_modules)
    } else {
        None
    }
}
fn entry_package_roots(
    staging: &Path,
    engine: &RuntimeEngine,
    plan: &LayoutPlan,
    package: &str,
) -> Vec<PathBuf> {
    let mut roots = vec![staging.join("node_modules").join(package)];
    for path in package_dirs_named(staging, engine, plan, package) {
        if !roots.contains(&path) {
            roots.push(path);
        }
    }
    roots
}
fn segment_glob(pattern: &str, name: &str) -> bool {
    if !pattern.contains('*') {
        return pattern == name;
    }
    let mut rest = name;
    let parts: Vec<&str> = pattern.split('*').collect();
    if let Some(prefix) = parts.first() {
        if !rest.starts_with(prefix) {
            return false;
        }
        rest = &rest[prefix.len()..];
    }
    for part in parts.iter().skip(1).take(parts.len().saturating_sub(2)) {
        let Some(index) = rest.find(part) else {
            return false;
        };
        rest = &rest[index + part.len()..];
    }
    parts.last().is_some_and(|suffix| rest.ends_with(suffix))
}
fn match_pattern(staging: &Path, root: &Path, pattern: &str) -> Result<Vec<PathBuf>, PackageError> {
    if pattern.is_empty()
        || pattern.contains('\\')
        || pattern
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(PackageError::Layout(format!(
            "unsafe entry pattern {pattern}"
        )));
    }
    let mut current = vec![root.to_path_buf()];
    for segment in pattern.split('/') {
        let mut next = Vec::new();
        for base in current {
            if segment.contains('*') {
                let entries = match fs::read_dir(&base) {
                    Ok(entries) => entries,
                    Err(_) => continue,
                };
                for item in entries {
                    let item = item?;
                    if segment_glob(segment, &item.file_name().to_string_lossy()) {
                        next.push(item.path());
                    }
                }
            } else {
                next.push(base.join(segment));
            }
        }
        current = next;
    }
    let staging_root = fs::canonicalize(staging)?;
    let mut files = Vec::new();
    for candidate in current {
        let Ok(meta) = fs::symlink_metadata(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let canonical = fs::canonicalize(&candidate)?;
        if !canonical.starts_with(&staging_root) {
            return Err(PackageError::Layout("entry escapes staging".into()));
        }
        files.push(candidate);
    }
    Ok(files)
}
fn resolve_package_file(
    staging: &Path,
    engine: &RuntimeEngine,
    plan: &LayoutPlan,
    package: &str,
    pattern: &str,
) -> Result<PathBuf, PackageError> {
    let mut matches = Vec::new();
    for root in entry_package_roots(staging, engine, plan, package) {
        if !root.is_dir() {
            continue;
        }
        matches.extend(match_pattern(staging, &root, pattern)?);
    }
    match matches.len() {
        1 => Ok(matches.remove(0)),
        count => Err(PackageError::Layout(format!(
            "entry pattern {pattern} matched {count} files"
        ))),
    }
}
async fn probe_version(path: &Path, expected: &str) -> Result<(), PackageError> {
    if std::env::var("WOOHAA3_SKIP_ENGINE_PROBE").ok().as_deref() == Some("1") {
        return Ok(());
    }
    let child = tokio::process::Command::new(path)
        .arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|error| PackageError::Layout(format!("version probe failed: {error}")))?;
    let output = tokio::time::timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .map_err(|_| PackageError::Layout("version probe timed out".into()))?
        .map_err(|error| PackageError::Layout(format!("version probe failed: {error}")))?;
    if !output.status.success() {
        return Err(PackageError::Layout(format!(
            "version probe exited {}",
            output.status
        )));
    }
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !text.contains(expected) {
        return Err(PackageError::Layout(format!(
            "probe version mismatch: expected {expected}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::sync::{Arc, Mutex, atomic::{AtomicU32, Ordering}};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn platform_key_maps_rust_consts() {
        assert_eq!(platform_key_from_rust("macos", "aarch64"), "darwin-arm64");
        assert_eq!(platform_key_from_rust("windows", "x86_64"), "win32-x64");
        assert_eq!(platform_key_from_rust("linux", "x86_64"), "linux-x64");
        assert_eq!(platform_key(), platform_key_from_rust(std::env::consts::OS, std::env::consts::ARCH));
    }
    #[test]
    fn integrity_and_url() {
        let data = b"hello";
        let digest = STANDARD.encode(Sha512::digest(data));
        assert!(verify_integrity(data, &format!("sha512-{digest}")).is_ok());
        assert!(
            registry_tarball_url("http://127.0.0.1:1/", "@scope/pkg", "1.2.3")
                .unwrap()
                .ends_with("@scope/pkg/-/pkg-1.2.3.tgz")
        );
    }
    #[test]
    fn real_lock_loads() {
        let path = Path::new("/data/workspace/woohaa3/client/desktop/runtime-npm-lock.json");
        if path.exists() {
            let lock = RuntimeNpmLock::from_path(path).unwrap();
            for id in ["dsh", "codex", "claude"] {
                assert!(lock.engines.contains_key(id));
            }
            let dsh = &lock.engines["dsh"];
            assert_eq!(dsh.entry["type"], "module-generator");
            let allowed = &dsh.scripts.as_ref().unwrap().allowed;
            assert_eq!(allowed[0].package, "@deepseek-ai/dsh-subprocess-local");
            assert_eq!(allowed[0].lifecycle, "postinstall");
            assert_eq!(
                allowed[0].command.as_deref(),
                Some("node scripts/ensure-spawn-helper.mjs")
            );
            assert_eq!(lock.engines["codex"].entry["type"], "package-file");
            assert_eq!(lock.engines["claude"].entry["pattern"], "claude{exe}");
        }
    }
    #[test]
    fn script_alias_and_lock_lookup() {
        let json = r#"{"schemaVersion":1,"registry":{"default":"https://registry.npmjs.org/"},"node":{"version":"24.22.0"},"engines":{"demo":{"id":"demo","engine":"demo","package":"demo","version":"1.0.0","kind":"node","entry":{"file":"bin.js"},"scripts":{"policy":"allowlist","allowed":[{"package":"demo","lifecycle":"postinstall","script":"node scripts/a.mjs"}]}}}}"#;
        let lock = RuntimeNpmLock::parse(json).unwrap();
        assert_eq!(
            lock.engines["demo"].scripts.as_ref().unwrap().allowed[0].command_text(),
            Some("node scripts/a.mjs")
        );
        let dir = tempdir().unwrap();
        let explicit = dir.path().join("explicit.json");
        fs::write(&explicit, json).unwrap();
        assert_eq!(
            resolve_lock_path(Some(&explicit), dir.path()).as_deref(),
            Some(explicit.as_path())
        );
        let state = dir.path().join("state");
        fs::create_dir_all(&state).unwrap();
        let fallback = state.join("runtime-npm-lock.json");
        fs::write(&fallback, json).unwrap();
        assert_eq!(
            resolve_lock_path(None, &state).as_deref(),
            Some(fallback.as_path())
        );
        let _guard = ENV_LOCK.lock().unwrap();
        let env_file = dir.path().join("from-env.json");
        fs::write(&env_file, json).unwrap();
        unsafe { std::env::set_var("WOOHAA3_RUNTIME_NPM_LOCK_FILE", &env_file) };
        assert_eq!(resolve_lock_path(None, &state).as_deref(), Some(env_file.as_path()));
        unsafe { std::env::remove_var("WOOHAA3_RUNTIME_NPM_LOCK_FILE") };
    }
    #[test]
    fn extract_strips_any_top_dir_and_keeps_exec_bit() {
        let bytes = tarball_with(
            "node",
            &[
                ("package.json", b"{\"name\":\"demo\"}", 0o644),
                ("vendor/triple/bin/codex", b"#!/bin/sh\necho ok\n", 0o755),
            ],
        );
        let dir = tempdir().unwrap();
        extract_tgz(&bytes, dir.path()).unwrap();
        assert!(dir.path().join("package.json").is_file());
        assert!(!dir.path().join("node").exists());
        let binary = dir.path().join("vendor/triple/bin/codex");
        assert!(binary.is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&binary).unwrap().permissions().mode() & 0o777, 0o755);
            assert_eq!(
                fs::metadata(dir.path().join("package.json")).unwrap().permissions().mode() & 0o777,
                0o644
            );
        }
    }
    #[test]
    fn extract_rejects_symlink() {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(&mut gzip);
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_path("package/link").unwrap();
        header.set_link_name("target").unwrap();
        header.set_size(0);
        header.set_cksum();
        archive.append(&header, std::io::empty()).unwrap();
        drop(archive);
        let bytes = gzip.finish().unwrap();
        let dir = tempdir().unwrap();
        assert!(matches!(
            extract_tgz(&bytes, dir.path()),
            Err(PackageError::Layout(_))
        ));
    }

    fn tarball(name: &str, version: &str) -> Vec<u8> {
        let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        tarball_with(
            "package",
            &[
                ("package.json", manifest.as_bytes(), 0o644),
                ("index.js", b"export default 1;", 0o755),
            ],
        )
    }
    fn tarball_with(prefix: &str, files: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(&mut gzip);
        for (path, content, mode) in files {
            let mut header = tar::Header::new_gnu();
            header.set_path(format!("{prefix}/{path}")).unwrap();
            header.set_size(content.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            archive.append(&header, *content).unwrap();
        }
        drop(archive);
        gzip.finish().unwrap()
    }
    fn locked(name: &str, version: &str, integrity: &str, deps: Vec<DependencyEdge>) -> LockedPackage {
        LockedPackage {
            name: name.into(),
            version: version.into(),
            integrity: Some(integrity.into()),
            dependencies: deps,
            os: None,
            cpu: None,
            libc: None,
            extra: HashMap::new(),
        }
    }
    fn engine_with(
        id: &str,
        package: &str,
        version: &str,
        kind: &str,
        entry: serde_json::Value,
        packages: HashMap<String, LockedPackage>,
        scripts: Option<EngineScripts>,
    ) -> RuntimeEngine {
        let ids: Vec<_> = packages.keys().cloned().collect();
        let mut platforms = HashMap::new();
        platforms.insert(
            platform_key(),
            PlatformPackages {
                packages: ids,
                requests: None,
            },
        );
        RuntimeEngine {
            id: id.into(),
            engine: id.into(),
            package: package.into(),
            version: version.into(),
            kind: kind.into(),
            node: None,
            space_bytes: None,
            entry,
            platforms,
            packages,
            scripts,
        }
    }

    struct MockBodies {
        by_suffix: HashMap<String, Vec<u8>>,
        fail_get_prefix: Option<String>,
        heads: Arc<AtomicU32>,
        gets: Arc<AtomicU32>,
    }
    async fn serve_mock(bodies: MockBodies) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let bodies = MockBodies {
                    by_suffix: bodies.by_suffix.clone(),
                    fail_get_prefix: bodies.fail_get_prefix.clone(),
                    heads: bodies.heads.clone(),
                    gets: bodies.gets.clone(),
                };
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut chunk = [0u8; 2048];
                    loop {
                        let size = stream.read(&mut chunk).await.unwrap_or(0);
                        if size == 0 { return; }
                        request.extend_from_slice(&chunk[..size]);
                        if request.windows(4).any(|window| window == b"\r\n\r\n") { break; }
                    }
                    let text = String::from_utf8_lossy(&request);
                    let mut parts = text.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("").to_string();
                    if method == "HEAD" { bodies.heads.fetch_add(1, Ordering::SeqCst); }
                    if method == "GET" { bodies.gets.fetch_add(1, Ordering::SeqCst); }
                    let fail = method == "GET" && bodies.fail_get_prefix.as_ref().is_some_and(|prefix| path.starts_with(prefix));
                    let decoded = path.replace("%40", "@");
                    let body = bodies.by_suffix.iter().find(|(suffix, _)| decoded.contains(suffix.as_str())).map(|(_, bytes)| bytes.clone());
                    let response = if fail || body.is_none() {
                        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                    } else if method == "HEAD" {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.unwrap().len()).into_bytes()
                    } else {
                        let body = body.unwrap();
                        let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                        response.extend_from_slice(&body);
                        response
                    };
                    let _ = stream.write_all(&response).await;
                });
            }
        });
        address
    }
    fn manager(data: &Path, address: std::net::SocketAddr, mirrors: Vec<String>, engines: HashMap<String, RuntimeEngine>) -> PackageManager {
        let lock = RuntimeNpmLock {
            schema_version: 1,
            kind: None,
            registry: RegistryConfig { default: format!("http://{address}/"), mirrors },
            node: NodeConfig { version: "24".into() },
            platforms: vec![platform_key()],
            engines,
        };
        PackageManager::new(PackageStoreConfig { data_dir: data.into(), npm_lock_path: None }, lock).unwrap()
    }

    #[tokio::test]
    async fn local_install_cache_and_leases() {
        let bytes = tarball("demo", "1.0.0");
        let digest = STANDARD.encode(Sha512::digest(&bytes));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_bytes = bytes.clone();
        let server = tokio::spawn(async move {
            let mut requests = 0u32;
            while requests < 4 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 2048];
                let size = stream.read(&mut request).await.unwrap_or(0);
                let head = request[..size].starts_with(b"HEAD");
                let response = if head {
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", server_bytes.len()).into_bytes()
                } else {
                    let mut response = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", server_bytes.len()).into_bytes();
                    response.extend_from_slice(&server_bytes);
                    response
                };
                let _ = stream.write_all(&response).await;
                requests += 1;
            }
        });
        let package = locked("demo", "1.0.0", &format!("sha512-{digest}"), vec![]);
        let mut packages = HashMap::new();
        packages.insert("demo@1.0.0".into(), package);
        let engine = engine_with("demo", "demo", "1.0.0", "node", serde_json::json!({"file":"index.js"}), packages, None);
        let data = tempdir().unwrap();
        let pkg_manager = manager(data.path(), address, vec![], HashMap::from([(String::from("demo"), engine)]));
        pkg_manager.install_engine("demo", |_, _| {}).await.unwrap();
        assert!(pkg_manager.verify_engine("demo").is_ok());
        assert!(data.path().join("engines/demo/1.0.0").join(platform_key()).join("ready.json").is_file());
        let lease = pkg_manager.acquire_lease("demo").unwrap();
        assert!(matches!(pkg_manager.remove_engine("demo"), Err(PackageError::Busy)));
        drop(lease);
        pkg_manager.remove_engine("demo").unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn mock_registry_entries_ensure_and_single_probe() {
        let key = platform_key();
        let platform_pkg = format!("@openai/codex-{key}");
        let codex_script = b"#!/bin/sh\necho 0.161.0\n";
        let codex_bytes = tarball_with("package", &[
            ("package.json", format!(r#"{{"name":"{platform_pkg}","version":"0.161.0"}}"#).as_bytes(), 0o644),
            ("vendor/triple/bin/codex", codex_script, 0o644),
            ("vendor/other/bin/codex.bak", b"nope", 0o644),
        ]);
        let codex_root = tarball_with("package", &[("package.json", br#"{"name":"@openai/codex","version":"0.161.0"}"#, 0o644)]);
        let bad_bytes = tarball_with("package", &[
            ("package.json", br#"{"name":"@openai/codex-bad","version":"0.161.0"}"#, 0o644),
            ("vendor/triple/bin/codex", b"#!/bin/sh\necho 0.0.0\n", 0o755),
        ]);
        let bad_root = tarball_with("package", &[("package.json", br#"{"name":"badprobe","version":"0.161.0"}"#, 0o644)]);
        let dsh_root = tarball_with("package", &[
            ("package.json", br#"{"name":"@deepseek-ai/dsh","version":"0.2.2-rc.1"}"#, 0o644),
            ("lib/bin.js", b"export async function runCli(){return 0}\n", 0o644),
        ]);
        let native = tarball_with("package", &[("package.json", br#"{"name":"node-addon-require-builtin","version":"0.1.9"}"#, 0o644)]);
        let helper = tarball_with("package", &[
            ("package.json", br#"{"name":"@deepseek-ai/dsh-subprocess-local","version":"0.2.2-rc.1"}"#, 0o644),
            ("scripts/ensure-spawn-helper.mjs", b"process.stdout.write('ok')\n", 0o644),
            ("scripts/should-not-run.mjs", b"process.stdout.write('denied')\n", 0o644),
        ]);
        let mut bodies = HashMap::new();
        bodies.insert("/@openai/codex/-/codex-0.161.0.tgz".into(), codex_root);
        bodies.insert(format!("/{platform_pkg}/-/codex-{key}-0.161.0.tgz"), codex_bytes);
        bodies.insert("/badprobe/-/badprobe-0.161.0.tgz".into(), bad_root);
        bodies.insert("/@openai/codex-bad/-/codex-bad-0.161.0.tgz".into(), bad_bytes);
        bodies.insert("/@deepseek-ai/dsh/-/dsh-0.2.2-rc.1.tgz".into(), dsh_root);
        bodies.insert("/node-addon-require-builtin/-/node-addon-require-builtin-0.1.9.tgz".into(), native);
        bodies.insert("/@deepseek-ai/dsh-subprocess-local/-/dsh-subprocess-local-0.2.2-rc.1.tgz".into(), helper);
        let heads = Arc::new(AtomicU32::new(0));
        let gets = Arc::new(AtomicU32::new(0));
        let address = serve_mock(MockBodies { by_suffix: bodies.clone(), fail_get_prefix: None, heads: heads.clone(), gets: gets.clone() }).await;
        let codex_digest = |bytes: &[u8]| format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)));
        let platform_id = format!("{platform_pkg}@0.161.0");
        let mut codex_packages = HashMap::new();
        codex_packages.insert("@openai/codex@0.161.0".into(), locked("@openai/codex", "0.161.0", &codex_digest(bodies.get("/@openai/codex/-/codex-0.161.0.tgz").unwrap()), vec![DependencyEdge { name: platform_pkg.clone(), target: platform_id.clone(), optional: false, peer: false }]));
        codex_packages.insert(platform_id.clone(), locked(&platform_pkg, "0.161.0", &codex_digest(bodies.get(&format!("/{platform_pkg}/-/codex-{key}-0.161.0.tgz")).unwrap()), vec![]));
        let codex = engine_with("codex", "@openai/codex", "0.161.0", "executable", serde_json::json!({"type":"package-file","package":"@openai/codex-{platform}","pattern":"vendor/*/bin/codex{exe}","probeVersion":"0.161.0"}), codex_packages, None);
        let mut bad_packages = HashMap::new();
        bad_packages.insert("badprobe@0.161.0".into(), locked("badprobe", "0.161.0", &codex_digest(bodies.get("/badprobe/-/badprobe-0.161.0.tgz").unwrap()), vec![DependencyEdge { name: "@openai/codex-bad".into(), target: "@openai/codex-bad@0.161.0".into(), optional: false, peer: false }]));
        bad_packages.insert("@openai/codex-bad@0.161.0".into(), locked("@openai/codex-bad", "0.161.0", &codex_digest(bodies.get("/@openai/codex-bad/-/codex-bad-0.161.0.tgz").unwrap()), vec![]));
        let bad = engine_with("badprobe", "badprobe", "0.161.0", "executable", serde_json::json!({"type":"package-file","package":"@openai/codex-bad","pattern":"vendor/*/bin/codex","probeVersion":"9.9.9"}), bad_packages, None);
        let mut dsh_packages = HashMap::new();
        dsh_packages.insert("@deepseek-ai/dsh@0.2.2-rc.1".into(), locked("@deepseek-ai/dsh", "0.2.2-rc.1", &codex_digest(bodies.get("/@deepseek-ai/dsh/-/dsh-0.2.2-rc.1.tgz").unwrap()), vec![
            DependencyEdge { name: "node-addon-require-builtin".into(), target: "node-addon-require-builtin@0.1.9".into(), optional: false, peer: false },
            DependencyEdge { name: "@deepseek-ai/dsh-subprocess-local".into(), target: "@deepseek-ai/dsh-subprocess-local@0.2.2-rc.1".into(), optional: false, peer: false },
        ]));
        dsh_packages.insert("node-addon-require-builtin@0.1.9".into(), locked("node-addon-require-builtin", "0.1.9", &codex_digest(bodies.get("/node-addon-require-builtin/-/node-addon-require-builtin-0.1.9.tgz").unwrap()), vec![]));
        dsh_packages.insert("@deepseek-ai/dsh-subprocess-local@0.2.2-rc.1".into(), locked("@deepseek-ai/dsh-subprocess-local", "0.2.2-rc.1", &codex_digest(bodies.get("/@deepseek-ai/dsh-subprocess-local/-/dsh-subprocess-local-0.2.2-rc.1.tgz").unwrap()), vec![]));
        let dsh = engine_with("dsh", "@deepseek-ai/dsh", "0.2.2-rc.1", "node", serde_json::json!({"type":"module-generator","file":"entry.mjs","module":"@deepseek-ai/dsh/lib/bin.js","export":"runCli"}), dsh_packages, Some(EngineScripts {
            policy: Some("allowlist".into()),
            ignored_lifecycles: vec!["prepare".into()],
            allowed: vec![AllowedScript { package: "@deepseek-ai/dsh-subprocess-local".into(), lifecycle: "postinstall".into(), command: Some("node scripts/ensure-spawn-helper.mjs".into()), script: None, reason: None }],
            denied: vec![AllowedScript { package: "@deepseek-ai/dsh-subprocess-local".into(), lifecycle: "postinstall".into(), command: Some("node scripts/should-not-run.mjs".into()), script: None, reason: None }],
        }));
        let data = tempdir().unwrap();
        let pkg_manager = manager(data.path(), address, vec![], HashMap::from([
            ("codex".into(), codex),
            ("badprobe".into(), bad),
            ("dsh".into(), dsh),
        ]));
        let missing = pkg_manager.ensure_engine("codex", false, |_, _| {}).await.unwrap_err();
        assert!(matches!(missing, PackageError::EngineNotInstalled(_)));
        assert!(missing.to_string().contains("engine_not_installed"));
        assert_eq!(gets.load(Ordering::SeqCst), 0);
        assert!(matches!(pkg_manager.ensure_engine("missing", true, |_, _| {}).await, Err(PackageError::EngineNotFound(_))));
        let installed = pkg_manager.ensure_engine("codex", true, |_, _| {}).await.unwrap();
        let entry = installed.entry.clone();
        assert!(entry.ends_with("vendor/triple/bin/codex"));
        assert!(entry.starts_with(data.path().join("engines/codex/0.161.0").join(&key)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&entry).unwrap().permissions().mode() & 0o111, 0o111);
        }
        let version = std::process::Command::new(&entry).arg("--version").output().unwrap();
        assert!(String::from_utf8_lossy(&version.stdout).contains("0.161.0"));
        let gets_after = gets.load(Ordering::SeqCst);
        let heads_after = heads.load(Ordering::SeqCst);
        let again = pkg_manager.ensure_engine("codex", true, |_, _| {}).await.unwrap();
        assert_eq!(again.version, "0.161.0");
        assert_eq!(gets.load(Ordering::SeqCst), gets_after);
        assert_eq!(heads.load(Ordering::SeqCst), heads_after);
        assert!(matches!(pkg_manager.remove_engine("codex"), Err(PackageError::Busy)));
        drop(installed);
        drop(again);
        pkg_manager.remove_engine("codex").unwrap();
        let probe_error = pkg_manager.install_engine("badprobe", |_, _| {}).await.unwrap_err();
        assert!(matches!(probe_error, PackageError::Layout(_)));
        assert!(!data.path().join("engines/badprobe").join("0.161.0").join(&key).join("ready.json").exists());
        let log = data.path().join("script-log");
        let fake_node = data.path().join("fake-node");
        fs::write(&fake_node, format!("#!/bin/sh\nprintf '%s\\n' \"$@\" >> '{}'\n", log.display())).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_node, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _guard = ENV_LOCK.lock().unwrap();
        unsafe { std::env::set_var("WOOHAA3_NODE_BIN", &fake_node) };
        let generated = pkg_manager.install_engine("dsh", |_, _| {}).await.unwrap();
        unsafe { std::env::remove_var("WOOHAA3_NODE_BIN") };
        drop(_guard);
        let source = fs::read_to_string(&generated.entry).unwrap();
        assert!(source.contains("process.argv = [process.argv[0], \"dsh\", ...process.argv.slice(2)];"));
        assert!(source.contains("const { runCli } = await import(new URL(\"./node_modules/@deepseek-ai/dsh/lib/bin.js\", import.meta.url));"));
        assert!(source.contains("await runCli();"));
        let native_path = generated.native_node_path.unwrap();
        assert!(native_path.ends_with("node_modules"));
        assert!(Path::new(&native_path).join("node-addon-require-builtin/package.json").is_file());
        let ran = fs::read_to_string(&log).unwrap();
        assert!(ran.contains("scripts/ensure-spawn-helper.mjs"));
        assert!(!ran.contains("should-not-run"));
        assert!(heads.load(Ordering::SeqCst) <= gets.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn registry_probe_runs_once_for_many_packages() {
        let left = tarball("left", "1.0.0");
        let right = tarball("right", "1.0.0");
        let root = tarball("app", "1.0.0");
        let mut bodies = HashMap::new();
        bodies.insert("/app/-/app-1.0.0.tgz".into(), root.clone());
        bodies.insert("/left/-/left-1.0.0.tgz".into(), left.clone());
        bodies.insert("/right/-/right-1.0.0.tgz".into(), right.clone());
        let heads = Arc::new(AtomicU32::new(0));
        let gets = Arc::new(AtomicU32::new(0));
        let address = serve_mock(MockBodies { by_suffix: bodies, fail_get_prefix: Some("/primary/".into()), heads: heads.clone(), gets: gets.clone() }).await;
        let digest = |bytes: &[u8]| format!("sha512-{}", STANDARD.encode(Sha512::digest(bytes)));
        let mut packages = HashMap::new();
        packages.insert("app@1.0.0".into(), locked("app", "1.0.0", &digest(&root), vec![
            DependencyEdge { name: "left".into(), target: "left@1.0.0".into(), optional: false, peer: false },
            DependencyEdge { name: "right".into(), target: "right@1.0.0".into(), optional: false, peer: false },
        ]));
        packages.insert("left@1.0.0".into(), locked("left", "1.0.0", &digest(&left), vec![]));
        packages.insert("right@1.0.0".into(), locked("right", "1.0.0", &digest(&right), vec![]));
        let engine = engine_with("app", "app", "1.0.0", "node", serde_json::json!({"file":"index.js"}), packages, None);
        let data = tempdir().unwrap();
        let mirrors = vec![format!("http://{address}/mirror/")];
        let pkg_manager = PackageManager::new(PackageStoreConfig { data_dir: data.path().into(), npm_lock_path: None }, RuntimeNpmLock {
            schema_version: 1,
            kind: None,
            registry: RegistryConfig { default: format!("http://{address}/primary/"), mirrors },
            node: NodeConfig { version: "24".into() },
            platforms: vec![platform_key()],
            engines: HashMap::from([("app".into(), engine)]),
        }).unwrap();
        pkg_manager.install_engine("app", |_, _| {}).await.unwrap();
        assert_eq!(heads.load(Ordering::SeqCst), 2, "probe must not scale with package count");
        assert!(gets.load(Ordering::SeqCst) >= 3);
    }

    #[tokio::test]
    async fn probe_local_and_resolve_node() {
        let bytes = tarball("demo", "1.0.0");
        let digest = STANDARD.encode(Sha512::digest(&bytes));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_bytes = bytes.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let body = server_bytes.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await;
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                });
            }
        });

        let package = locked("demo", "1.0.0", &format!("sha512-{digest}"), vec![]);
        let mut packages = HashMap::new();
        packages.insert("demo@1.0.0".into(), package);
        let engine = engine_with("demo", "demo", "1.0.0", "node", serde_json::json!({"file":"index.js"}), packages, None);
        let data = tempdir().unwrap();
        let pkg_manager = manager(data.path(), address, vec![], HashMap::from([(String::from("demo"), engine)]));

        // 1. 未安装时探测
        let probe_before = pkg_manager.probe_local("demo");
        assert_eq!(probe_before.source, "none");
        assert!(!probe_before.available);

        // 2. 安装后探测应为 managed
        pkg_manager.install_engine("demo", |_, _| {}).await.unwrap();
        let probe_after = pkg_manager.probe_local("demo");
        assert_eq!(probe_after.source, "managed");
        assert!(probe_after.available);
        assert_eq!(probe_after.version.as_deref(), Some("1.0.0"));

        // 3. 探测 mock 的 system 程序
        let bin_dir = tempdir().unwrap();
        let mock_cli = bin_dir.path().join("my-custom-cli");
        fs::write(&mock_cli, "#!/bin/sh\necho 3.2.1\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_cli, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _guard = ENV_LOCK.lock().unwrap();
        let old_path = std::env::var_os("PATH").unwrap_or_default();
        let new_path = std::env::join_paths(std::iter::once(bin_dir.path().to_path_buf()).chain(std::env::split_paths(&old_path))).unwrap();
        unsafe { std::env::set_var("PATH", &new_path) };

        let sys_probe = pkg_manager.probe_local("my-custom-cli");
        assert_eq!(sys_probe.source, "system");
        assert!(sys_probe.available);
        assert_eq!(sys_probe.version.as_deref(), Some("3.2.1"));

        // 4. resolve_managed_node 测试
        let fake_node = bin_dir.path().join("mock-node");
        fs::write(&fake_node, "#!/bin/sh\necho node-v20\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_node, fs::Permissions::from_mode(0o755)).unwrap();
        }
        unsafe { std::env::set_var("WOOHAA3_NODE_BIN", &fake_node) };
        assert_eq!(pkg_manager.resolve_managed_node().as_deref(), Some(fake_node.as_path()));
        unsafe { std::env::remove_var("WOOHAA3_NODE_BIN") };
        unsafe { std::env::set_var("PATH", &old_path) };
        drop(_guard);
    }

    #[tokio::test]
    async fn cancellable_install_cleans_staging() {
        let bytes = tarball("demo2", "1.0.0");
        let digest = STANDARD.encode(Sha512::digest(&bytes));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let package = locked("demo2", "1.0.0", &format!("sha512-{digest}"), vec![]);
        let mut packages = HashMap::new();
        packages.insert("demo2@1.0.0".into(), package);
        let engine = engine_with("demo2", "demo2", "1.0.0", "node", serde_json::json!({"file":"index.js"}), packages, None);
        let data = tempdir().unwrap();
        let pkg_manager = manager(data.path(), address, vec![], HashMap::from([(String::from("demo2"), engine)]));

        let cancel = Arc::new(AtomicBool::new(true)); // 一开始就 cancel
        let result = pkg_manager.install_engine_cancellable("demo2", cancel, |_, _| {}).await;
        assert!(matches!(result, Err(PackageError::Cancelled)));

        // 验证没有遗留 staging 目录
        let engines_dir = data.path().join("engines");
        if engines_dir.exists() {
            for entry in fs::read_dir(engines_dir).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                assert!(!name.starts_with(".staging-"), "staging dir must be cleaned on cancel: {name}");
            }
        }
    }
}
