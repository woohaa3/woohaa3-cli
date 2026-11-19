//! Lockfile-driven npm runtime package installer.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use reqwest::{Client, StatusCode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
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
    let cpu = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x64",
        other => other,
    };
    format!("{}-{cpu}", std::env::consts::OS)
}
pub fn platform_key_for(os: &str, cpu: &str) -> String {
    format!("{os}-{cpu}")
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
pub fn extract_tgz(bytes: &[u8], destination: &Path) -> Result<(), PackageError> {
    fs::create_dir_all(destination)?;
    let decoder = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(decoder);
    for item in archive.entries()? {
        let mut entry = item?;
        let entry_path = safe_relative(&entry.path()?.into_owned())?;
        let kind = entry.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() || kind.is_block_special() || kind.is_fifo() {
            return Err(PackageError::Layout(
                "archive links or devices are not permitted".into(),
            ));
        }
        let relative = entry_path.strip_prefix("package").unwrap_or(&entry_path);
        let relative = relative.strip_prefix(Path::new("/")).unwrap_or(relative);
        let out = destination.join(relative);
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
}
#[derive(Debug, Clone)]
pub struct Lease {
    path: PathBuf,
}
impl Drop for Lease {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}
#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub id: String,
    pub installed: bool,
    pub version: Option<String>,
    pub entry: Option<String>,
}
#[derive(Clone)]
pub struct PackageManager {
    pub config: PackageStoreConfig,
    pub lock: RuntimeNpmLock,
    client: Client,
}
impl PackageManager {
    pub fn new(config: PackageStoreConfig, lock: RuntimeNpmLock) -> Result<Self, PackageError> {
        Ok(Self {
            config,
            lock,
            client: Client::builder().build()?,
        })
    }
    fn engine_dir(&self, id: &str) -> PathBuf {
        self.config.data_dir.join("engines").join(id)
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
        let ready = self.engine_dir(id).join("ready.json");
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
    pub async fn install_engine<F>(
        &self,
        id: &str,
        mut progress: F,
    ) -> Result<ReadyRecord, PackageError>
    where
        F: FnMut(u64, u64) + Send,
    {
        let engine = self
            .lock
            .engines
            .get(id)
            .ok_or_else(|| PackageError::EngineNotFound(id.into()))?;
        let plan = plan_layout(engine, &platform_key())?;
        let staging = self
            .config
            .data_dir
            .join("engines")
            .join(format!(".staging-{id}-{}", Uuid::new_v4()));
        fs::create_dir_all(&staging)?;
        fs::create_dir_all(self.config.cache_dir())?;
        let registries = std::iter::once(self.lock.registry.default.clone())
            .chain(self.lock.registry.mirrors.clone())
            .collect::<Vec<_>>();
        let total = plan.placements.len() as u64;
        let mut done = 0;
        for (relative, package_id) in &plan.placements {
            let pkg = engine
                .packages
                .get(package_id)
                .ok_or_else(|| PackageError::MissingDependency(package_id.clone()))?;
            let cache = self.config.cache_dir().join(format!(
                "{}.tgz",
                Sha256::digest(package_id.as_bytes())
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ));
            let bytes = if cache.exists() {
                let cached = fs::read(&cache)?;
                if pkg
                    .integrity
                    .as_deref()
                    .map(|integrity| verify_integrity(&cached, integrity).is_ok())
                    .unwrap_or(true)
                {
                    cached
                } else {
                    let _ = fs::remove_file(&cache);
                    Vec::new()
                }
            } else {
                Vec::new()
            };
            let bytes = if !bytes.is_empty() {
                bytes
            } else {
                let ordered = order_registries_with_client(
                    &registries,
                    &pkg.name,
                    &pkg.version,
                    &self.client,
                )
                .await?;
                let mut fetched = None;
                let mut last_error = None;
                for registry in ordered {
                    let url = match registry_tarball_url(&registry, &pkg.name, &pkg.version) {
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
                    let b = match response.bytes().await {
                        Ok(bytes) => bytes.to_vec(),
                        Err(error) => {
                            last_error = Some(PackageError::Network(error));
                            continue;
                        }
                    };
                    if let Some(integrity) = &pkg.integrity {
                        if let Err(error) = verify_integrity(&b, integrity) {
                            last_error = Some(error);
                            continue;
                        }
                    }
                    fetched = Some(b);
                    break;
                }
                let b =
                    fetched.ok_or_else(|| last_error.unwrap_or(PackageError::IntegrityMismatch))?;
                fs::write(&cache, &b)?;
                b
            };
            if let Some(integrity) = &pkg.integrity {
                verify_integrity(&bytes, integrity)?;
            }
            let target = staging.join(relative);
            fs::create_dir_all(&target)?;
            extract_tgz(&bytes, &target)?;
            done += 1;
            progress(done, total);
        }
        verify_layout(&staging, engine, &plan)?;
        let entry_path = self
            .engine_dir(id)
            .join("node_modules")
            .join(&engine.package)
            .join(
                engine
                    .entry
                    .get("file")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            );
        let record = ReadyRecord {
            schema_version: 1,
            entry: entry_path.to_string_lossy().into_owned(),
            version: engine.version.clone(),
            kind: engine.kind.clone(),
        };
        fs::write(
            staging.join("ready.json"),
            serde_json::to_vec_pretty(&record)?,
        )?;
        let destination = self.engine_dir(id);
        fs::create_dir_all(destination.parent().unwrap())?;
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
            fs::rename(staging, &destination)?;
        }
        Ok(record)
    }
    pub fn verify_engine(&self, id: &str) -> Result<ReadyRecord, PackageError> {
        let dir = self.engine_dir(id);
        let record: ReadyRecord =
            serde_json::from_str(&fs::read_to_string(dir.join("ready.json"))?)?;
        if !Path::new(&record.entry).starts_with(&dir) {
            return Err(PackageError::Layout("entry escapes installation".into()));
        }
        Ok(record)
    }
    pub fn remove_engine(&self, id: &str) -> Result<(), PackageError> {
        let dir = self.engine_dir(id);
        if !Self::live_leases(&dir)?.is_empty() {
            fs::write(dir.join(".release-requested"), b"{}")?;
            return Err(PackageError::Busy);
        }
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        Ok(())
    }
    pub fn acquire_lease(&self, id: &str) -> Result<Lease, PackageError> {
        self.verify_engine(id)?;
        let directory = self.engine_dir(id);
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

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        }
    }

    fn tarball(name: &str, version: &str) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(&mut gzip);
        let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        let mut header = tar::Header::new_gnu();
        header.set_path("package/package.json").unwrap();
        header.set_size(manifest.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        archive.append(&header, manifest.as_bytes()).unwrap();
        let source = b"export default 1;";
        let mut header = tar::Header::new_gnu();
        header.set_path("package/index.js").unwrap();
        header.set_size(source.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        archive.append(&header, &source[..]).unwrap();
        drop(archive);
        gzip.finish().unwrap()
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
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        server_bytes.len()
                    )
                    .into_bytes()
                } else {
                    let mut response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        server_bytes.len()
                    )
                    .into_bytes();
                    response.extend_from_slice(&server_bytes);
                    response
                };
                let _ = stream.write_all(&response).await;
                requests += 1;
            }
        });
        let package = LockedPackage {
            name: "demo".into(),
            version: "1.0.0".into(),
            integrity: Some(format!("sha512-{digest}")),
            dependencies: vec![],
            os: None,
            cpu: None,
            libc: None,
            extra: HashMap::new(),
        };
        let mut packages = HashMap::new();
        packages.insert("demo@1.0.0".into(), package);
        let mut platforms = HashMap::new();
        platforms.insert(
            platform_key(),
            PlatformPackages {
                packages: vec!["demo@1.0.0".into()],
                requests: None,
            },
        );
        let engine = RuntimeEngine {
            id: "demo".into(),
            engine: "demo".into(),
            package: "demo".into(),
            version: "1.0.0".into(),
            kind: "node".into(),
            node: None,
            space_bytes: None,
            entry: serde_json::json!({"file":"index.js"}),
            platforms,
            packages,
        };
        let lock = RuntimeNpmLock {
            schema_version: 1,
            kind: None,
            registry: RegistryConfig {
                default: format!("http://{address}/"),
                mirrors: vec![],
            },
            node: NodeConfig {
                version: "24".into(),
            },
            platforms: vec![platform_key()],
            engines: HashMap::from([(String::from("demo"), engine)]),
        };
        let data = tempdir().unwrap();
        let manager = PackageManager::new(
            PackageStoreConfig {
                data_dir: data.path().into(),
                npm_lock_path: None,
            },
            lock,
        )
        .unwrap();
        manager.install_engine("demo", |_, _| {}).await.unwrap();
        assert!(manager.verify_engine("demo").is_ok());
        let lease = manager.acquire_lease("demo").unwrap();
        assert!(matches!(
            manager.remove_engine("demo"),
            Err(PackageError::Busy)
        ));
        drop(lease);
        manager.remove_engine("demo").unwrap();
        server.abort();
    }
}
