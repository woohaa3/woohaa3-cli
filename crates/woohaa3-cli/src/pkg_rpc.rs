//! `pkg.*` 9 个 JSON-RPC 方法的完整控制面与分发层。
//!
//! 支持的 RPC：
//! - `pkg.list`：列出所有已声明/已知引擎的状态 + 安装进度摘要
//! - `pkg.status`：返回单个引擎已安装状态、版本、路径及在途安装进度
//! - `pkg.ensure`：已装复用，未装且 auto_install 时安装并返回可执行路径与 node_bin
//! - `pkg.install`：支持同步或异步后台安装，更新进度，并发幂等去重
//! - `pkg.cancel`：取消在途安装任务并清理临时 staging
//! - `pkg.verify`：校验已安装引擎完整性与可执行性
//! - `pkg.remove`：先取消在途安装，再删除受管目录
//! - `pkg.probeLocal`：单引擎或全量引擎的本机探活，返回来源、版本与 dsh 的 nodeBin
//! - `pkg.catalogProbe`：6 大内置 Agent CLI 工具目录与本机登录态聚合探测

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;
use woohaa3_pkg::{
    BUILTIN_CATALOG_TOOL_IDS, CatalogInstallStatus, NodeConfig, PackageManager, PackageStoreConfig,
    RegistryConfig, RuntimeNpmLock, managed_engine_id, probe_agent_catalog, resolve_lock_path,
};

/// 全部 9 个 `pkg.*` RPC 方法名
pub const PKG_RPC_METHODS: &[&str] = &[
    "pkg.list",
    "pkg.status",
    "pkg.ensure",
    "pkg.install",
    "pkg.cancel",
    "pkg.verify",
    "pkg.remove",
    "pkg.probeLocal",
    "pkg.catalogProbe",
];

/// 判定是否属于 `pkg.*` RPC 方法
pub fn is_pkg_rpc_method(method: &str) -> bool {
    PKG_RPC_METHODS.contains(&method)
}

fn invalid(msg: impl Into<String>) -> (i32, String) {
    (-32602, msg.into())
}

fn internal(msg: impl Into<String>) -> (i32, String) {
    (-32603, msg.into())
}

fn required_id<'a>(params: &'a Value) -> Result<&'a str, (i32, String)> {
    params
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("parameter `id` is required"))
}

fn optional_str<'a>(params: &'a Value, key: &str) -> Option<&'a str> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// 在途安装任务进度快照
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InflightInstallSnapshot {
    pub id: String,
    pub stage: String,
    pub percent: u32,
    pub message: String,
    pub received: u64,
    pub total: u64,
}

/// 在途安装任务记录
pub struct InflightInstall {
    pub id: String,
    pub stage: String,
    pub percent: u32,
    pub message: String,
    pub received: u64,
    pub total: u64,
    pub cancel: Arc<AtomicBool>,
    #[allow(dead_code)]
    pub started_at: Instant,
    pub done_sender: broadcast::Sender<Result<Value, String>>,
}

/// `pkg.*` 控制面管理器
pub struct PkgRpcController {
    pub state_dir: PathBuf,
    pub default_lock_path: Option<PathBuf>,
    pub default_pkg_dir: Option<PathBuf>,
    pub inflight: Mutex<HashMap<String, Arc<Mutex<InflightInstall>>>>,
}

impl PkgRpcController {
    pub fn new(
        state_dir: PathBuf,
        default_lock_path: Option<PathBuf>,
        default_pkg_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            state_dir,
            default_lock_path,
            default_pkg_dir,
            inflight: Mutex::new(HashMap::new()),
        }
    }

    pub fn get_inflight_snapshot(&self, id: &str) -> Option<InflightInstallSnapshot> {
        let lock = self.inflight.lock().unwrap();
        let item = lock.get(id)?;
        let data = item.lock().unwrap();
        Some(InflightInstallSnapshot {
            id: data.id.clone(),
            stage: data.stage.clone(),
            percent: data.percent,
            message: data.message.clone(),
            received: data.received,
            total: data.total,
        })
    }

    pub fn open_package_manager(
        &self,
        explicit_lock: Option<&Path>,
        explicit_pkg: Option<&Path>,
    ) -> Result<PackageManager, String> {
        let lock_target = explicit_lock.or(self.default_lock_path.as_deref());
        let resolved = if let Some(explicit) = lock_target {
            if !explicit.is_file() {
                return Err(format!("lockfile not found: {}", explicit.display()));
            }
            explicit.to_path_buf()
        } else {
            resolve_lock_path(None, &self.state_dir).ok_or_else(|| {
                format!(
                    "runtime npm lockfile not found under {}",
                    self.state_dir.display()
                )
            })?
        };
        let lock = RuntimeNpmLock::from_path(&resolved).map_err(|e| e.to_string())?;
        let data_dir = explicit_pkg
            .or(self.default_pkg_dir.as_deref())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.state_dir.join("packages"));
        PackageManager::new(
            PackageStoreConfig {
                data_dir,
                npm_lock_path: Some(resolved),
            },
            lock,
        )
        .map_err(|e| e.to_string())
    }

    pub fn open_package_manager_lenient(
        &self,
        explicit_lock: Option<&Path>,
        explicit_pkg: Option<&Path>,
    ) -> Result<PackageManager, String> {
        let lock_target = explicit_lock.or(self.default_lock_path.as_deref());
        if lock_target.is_some() || resolve_lock_path(lock_target, &self.state_dir).is_some() {
            return self.open_package_manager(explicit_lock, explicit_pkg);
        }
        let data_dir = explicit_pkg
            .or(self.default_pkg_dir.as_deref())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| self.state_dir.join("packages"));
        PackageManager::new(
            PackageStoreConfig {
                data_dir,
                npm_lock_path: Some(self.state_dir.join("runtime-npm-lock.json")),
            },
            RuntimeNpmLock {
                schema_version: 1,
                kind: Some("runtime".into()),
                registry: RegistryConfig {
                    default: "https://registry.npmjs.org".into(),
                    mirrors: vec![],
                },
                node: NodeConfig {
                    version: "unknown".into(),
                },
                platforms: vec![],
                engines: HashMap::new(),
            },
        )
        .map_err(|e| e.to_string())
    }
}

/// 分发全部 9 个 `pkg.*` RPC
pub async fn dispatch_pkg_rpc(
    ctrl: &Arc<PkgRpcController>,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String)> {
    match method {
        "pkg.list" => pkg_list(ctrl, params).await,
        "pkg.status" => pkg_status(ctrl, params).await,
        "pkg.ensure" => pkg_ensure(ctrl, params).await,
        "pkg.install" => pkg_install(ctrl, params).await,
        "pkg.cancel" => pkg_cancel(ctrl, params).await,
        "pkg.verify" => pkg_verify(ctrl, params).await,
        "pkg.remove" => pkg_remove(ctrl, params).await,
        "pkg.probeLocal" => pkg_probe_local(ctrl, params).await,
        "pkg.catalogProbe" => pkg_catalog_probe(ctrl, params).await,
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

/// 1. `pkg.list`：列出所有已声明/已知引擎的状态 + 安装进度摘要
async fn pkg_list(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);
    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    let mut engine_ids = manager.list_engines();
    for standard in ["codex", "claude", "dsh", "opencode"] {
        if !engine_ids.contains(&standard.to_string()) {
            engine_ids.push(standard.to_string());
        }
    }
    engine_ids.sort();

    let mut components = Vec::new();
    for id in &engine_ids {
        let inflight = ctrl.get_inflight_snapshot(id);
        let status = manager.status(id).ok();
        let probe = manager.probe_local(id);

        let installed = status.as_ref().map(|s| s.installed).unwrap_or(false);
        let version = status
            .as_ref()
            .and_then(|s| s.version.clone())
            .or_else(|| probe.version.clone());
        let entry = status
            .as_ref()
            .and_then(|s| s.entry.clone())
            .or_else(|| probe.executable_path.clone());

        let (component_status, is_installing, stage, percent, progress, message) =
            if let Some(inf) = inflight {
                (
                    "installing".to_string(),
                    true,
                    Some(inf.stage),
                    Some(inf.percent),
                    Some(json!({
                        "received": inf.received,
                        "total": inf.total,
                    })),
                    Some(inf.message),
                )
            } else if installed {
                (
                    "ready".to_string(),
                    false,
                    None,
                    None,
                    None,
                    None,
                )
            } else {
                (
                    "uninstalled".to_string(),
                    false,
                    None,
                    None,
                    None,
                    None,
                )
            };

        let mut comp = json!({
            "id": id,
            "installed": installed,
            "version": version,
            "entry": entry,
            "source": probe.source,
            "status": component_status,
            "available": probe.available || installed,
            "installing": is_installing,
        });

        if let Some(s) = stage {
            comp["stage"] = json!(s);
        }
        if let Some(p) = percent {
            comp["percent"] = json!(p);
        }
        if let Some(prog) = progress {
            comp["progress"] = prog;
        }
        if let Some(msg) = message {
            comp["message"] = json!(msg);
        }
        if let Some(err) = probe.error {
            comp["error"] = json!(err);
        }

        components.push(comp);
    }

    Ok(json!({
        "available": true,
        "components": components,
    }))
}

/// 2. `pkg.status`：返回单个引擎状态与实时安装进度
async fn pkg_status(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);

    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    let inflight = ctrl.get_inflight_snapshot(id);
    let status = manager.status(id).ok();
    let probe = manager.probe_local(id);

    let installed = status.as_ref().map(|s| s.installed).unwrap_or(false);
    let version = status
        .as_ref()
        .and_then(|s| s.version.clone())
        .or_else(|| probe.version.clone());
    let entry = status
        .as_ref()
        .and_then(|s| s.entry.clone())
        .or_else(|| probe.executable_path.clone());

    let (component_status, is_installing, stage, percent, progress, message) =
        if let Some(inf) = inflight {
            (
                "installing".to_string(),
                true,
                Some(inf.stage),
                Some(inf.percent),
                Some(json!({
                    "received": inf.received,
                    "total": inf.total,
                })),
                Some(inf.message),
            )
        } else if installed {
            ("ready".to_string(), false, None, None, None, None)
        } else {
            ("uninstalled".to_string(), false, None, None, None, None)
        };

    let mut res = json!({
        "id": id,
        "installed": installed,
        "version": version,
        "entry": entry,
        "source": probe.source,
        "status": component_status,
        "available": probe.available || installed,
        "installing": is_installing,
    });

    if let Some(s) = stage {
        res["stage"] = json!(s);
    }
    if let Some(p) = percent {
        res["percent"] = json!(p);
    }
    if let Some(prog) = progress {
        res["progress"] = prog;
    }
    if let Some(msg) = message {
        res["message"] = json!(msg);
    }
    if let Some(err) = probe.error {
        res["error"] = json!(err);
    }

    Ok(res)
}

/// 3. `pkg.ensure`：已装复用，未装且 auto_install 时安装并返回可执行路径与 node_bin
async fn pkg_ensure(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let auto_install = params
        .get("auto_install")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);

    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    // 若已经安装并且有效，直接复用
    if let Ok(record) = manager.verify_engine(id) {
        let entry_path = PathBuf::from(&record.entry);
        if entry_path.is_file() {
            let node_bin = manager.resolve_managed_node();
            let node_bin_str = node_bin.as_ref().map(|p| p.to_string_lossy().into_owned());
            return Ok(json!({
                "id": id,
                "version": record.version,
                "kind": record.kind,
                "entry": record.entry,
                "native_node_path": record.native_node_path,
                "node_bin": node_bin_str,
                "nodeBin": node_bin_str,
            }));
        }
    }

    if !auto_install {
        return Err(invalid(format!("engine `{id}` is not installed")));
    }

    // 执行同步安装流程（支持去重）
    let installed_val = perform_install(
        ctrl,
        id,
        explicit_lock.map(Path::to_path_buf),
        explicit_pkg.map(Path::to_path_buf),
        false,
    )
    .await?;

    let node_bin = manager.resolve_managed_node();
    let node_bin_str = node_bin.as_ref().map(|p| p.to_string_lossy().into_owned());

    let mut res = installed_val;
    if res.get("node_bin").is_none() {
        res["node_bin"] = json!(node_bin_str);
    }
    if res.get("nodeBin").is_none() {
        res["nodeBin"] = json!(node_bin_str);
    }

    Ok(res)
}

/// 4. `pkg.install`：支持同步或异步后台安装，更新进度，并发幂等去重
async fn pkg_install(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let is_async = params
        .get("async")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let explicit_lock = optional_str(params, "lock_path").map(PathBuf::from);
    let explicit_pkg = optional_str(params, "pkg_dir").map(PathBuf::from);

    perform_install(ctrl, id, explicit_lock, explicit_pkg, is_async).await
}

/// 执行安装核心逻辑（去重、进度更新、取消挂接）
async fn perform_install(
    ctrl: &Arc<PkgRpcController>,
    id: &str,
    explicit_lock: Option<PathBuf>,
    explicit_pkg: Option<PathBuf>,
    is_async: bool,
) -> Result<Value, (i32, String)> {
    let mut rx = {
        let mut inflight_map = ctrl.inflight.lock().unwrap();
        if let Some(existing) = inflight_map.get(id) {
            let task = existing.lock().unwrap();
            if is_async {
                return Ok(json!({
                    "id": id,
                    "status": "installing",
                    "stage": task.stage,
                    "percent": task.percent,
                    "deduplicated": true,
                    "ok": true,
                }));
            }
            task.done_sender.subscribe()
        } else {
            let (tx, rx) = broadcast::channel(1);
            let cancel = Arc::new(AtomicBool::new(false));
            let new_task = Arc::new(Mutex::new(InflightInstall {
                id: id.to_string(),
                stage: "resolving".to_string(),
                percent: 0,
                message: "Starting engine installation".to_string(),
                received: 0,
                total: 0,
                cancel: cancel.clone(),
                started_at: Instant::now(),
                done_sender: tx.clone(),
            }));

            inflight_map.insert(id.to_string(), new_task.clone());

            let ctrl_clone = ctrl.clone();
            let id_clone = id.to_string();
            tokio::spawn(async move {
                run_install_loop(
                    ctrl_clone,
                    id_clone,
                    explicit_lock,
                    explicit_pkg,
                    new_task,
                    cancel,
                    tx,
                )
                .await;
            });

            if is_async {
                return Ok(json!({
                    "id": id,
                    "status": "installing",
                    "ok": true,
                }));
            }
            rx
        }
    };

    // 同步等待完成
    match rx.recv().await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => Err(internal(err)),
        Err(e) => Err(internal(format!("install waiter channel failed: {e}"))),
    }
}

async fn run_install_loop(
    ctrl: Arc<PkgRpcController>,
    id: String,
    explicit_lock: Option<PathBuf>,
    explicit_pkg: Option<PathBuf>,
    task: Arc<Mutex<InflightInstall>>,
    cancel: Arc<AtomicBool>,
    tx: broadcast::Sender<Result<Value, String>>,
) {
    let result = async {
        let manager = ctrl
            .open_package_manager(explicit_lock.as_deref(), explicit_pkg.as_deref())
            .map_err(|e| format!("open package manager failed: {e}"))?;

        {
            let mut t = task.lock().unwrap();
            t.stage = "downloading".to_string();
            t.percent = 5;
            t.message = "Downloading packages".to_string();
        }

        let task_for_prog = task.clone();
        let record = manager
            .install_engine_cancellable(
                &id,
                cancel.clone(),
                move |received: u64, total: u64| {
                    if let Ok(mut t) = task_for_prog.lock() {
                        t.received = received;
                        t.total = total;
                        let pct = if total > 0 {
                            10 + (received.min(total) * 80 / total) as u32
                        } else {
                            50
                        };
                        t.percent = pct.min(95);
                        t.stage = "downloading".to_string();
                        t.message = format!("Downloading and extracting ({received}/{total})");
                    }
                },
            )
            .await
            .map_err(|e| e.to_string())?;

        {
            let mut t = task.lock().unwrap();
            t.stage = "done".to_string();
            t.percent = 100;
            t.message = "Engine installed successfully".to_string();
        }

        let node_bin = manager.resolve_managed_node();
        let node_bin_str = node_bin.as_ref().map(|p| p.to_string_lossy().into_owned());

        Ok(json!({
            "id": id,
            "version": record.version,
            "kind": record.kind,
            "entry": record.entry,
            "native_node_path": record.native_node_path,
            "node_bin": node_bin_str,
            "nodeBin": node_bin_str,
            "status": "ready",
            "ok": true,
        }))
    }
    .await;

    // 清理并在完成后广播
    {
        let mut inflight_map = ctrl.inflight.lock().unwrap();
        inflight_map.remove(&id);
    }

    let _ = tx.send(result);
}

/// 5. `pkg.cancel`：触发对应 `inflight` 安装的 `cancel` 标志并返回 `{ cancelled: true/false, id }`
async fn pkg_cancel(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let inflight_map = ctrl.inflight.lock().unwrap();
    if let Some(task) = inflight_map.get(id) {
        let mut t = task.lock().unwrap();
        t.cancel.store(true, Ordering::SeqCst);
        t.stage = "cancelled".to_string();
        t.message = "Installation cancelled by user".to_string();
        Ok(json!({
            "id": id,
            "cancelled": true,
        }))
    } else {
        Ok(json!({
            "id": id,
            "cancelled": false,
        }))
    }
}

/// 6. `pkg.verify`：校验已安装引擎完整性与可执行性
async fn pkg_verify(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);

    let manager = ctrl
        .open_package_manager(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    let record = manager.verify_engine(id).map_err(|e| internal(e.to_string()))?;
    let entry_path = PathBuf::from(&record.entry);
    if !entry_path.is_file() {
        return Err(internal(format!(
            "engine entry file missing: {}",
            entry_path.display()
        )));
    }

    Ok(json!({
        "id": id,
        "valid": true,
        "version": record.version,
        "entry": record.entry,
        "kind": record.kind,
        "native_node_path": record.native_node_path,
    }))
}

/// 7. `pkg.remove`：若存在在途安装先取消，再删除受管目录
async fn pkg_remove(ctrl: &Arc<PkgRpcController>, params: &Value) -> Result<Value, (i32, String)> {
    let id = required_id(params)?;
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);

    // 1. 若存在在途安装先取消
    {
        let inflight_map = ctrl.inflight.lock().unwrap();
        if let Some(task) = inflight_map.get(id) {
            let t = task.lock().unwrap();
            t.cancel.store(true, Ordering::SeqCst);
        }
    }

    // 稍作让步让取消逻辑有机会中断
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // 2. 打开 manager 并删除受管目录
    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    manager.remove_engine(id).map_err(|e| internal(e.to_string()))?;

    Ok(json!({
        "id": id,
        "removed": true,
    }))
}

/// 8. `pkg.probeLocal`：单引擎或全部支持引擎的本机探活，同时返回 `dsh` 的 `nodeBin`
async fn pkg_probe_local(
    ctrl: &Arc<PkgRpcController>,
    params: &Value,
) -> Result<Value, (i32, String)> {
    let explicit_lock = optional_str(params, "lock_path").map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir").map(Path::new);

    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    let node_bin = manager.resolve_managed_node();
    let node_bin_str = node_bin.as_ref().map(|p| p.to_string_lossy().into_owned());

    if let Some(id) = optional_str(params, "id") {
        let probe = manager.probe_local(id);
        let mut res = json!({
            "id": id,
            "available": probe.available,
            "source": probe.source,
            "node_bin": node_bin_str,
            "nodeBin": node_bin_str,
        });
        if let Some(p) = probe.executable_path {
            res["executable_path"] = json!(p);
            res["path"] = json!(p);
        }
        if let Some(v) = probe.version {
            res["version"] = json!(v);
        }
        if let Some(err) = probe.error {
            res["error"] = json!(err);
        }
        return Ok(res);
    }

    // 未指定 id 时，探测全部已知支持引擎
    let mut engine_ids = manager.list_engines();
    for standard in ["codex", "claude", "dsh", "opencode"] {
        if !engine_ids.contains(&standard.to_string()) {
            engine_ids.push(standard.to_string());
        }
    }
    engine_ids.sort();

    let mut results = Vec::new();
    let mut candidates = Vec::new();

    for id in &engine_ids {
        let probe = manager.probe_local(id);
        let mut item = json!({
            "id": id,
            "available": probe.available,
            "source": probe.source,
        });
        if let Some(ref p) = probe.executable_path {
            item["executable_path"] = json!(p);
            item["path"] = json!(p);
            if probe.available {
                candidates.push(json!({
                    "id": id,
                    "path": p,
                    "version": probe.version.as_deref().unwrap_or(""),
                    "source": probe.source,
                }));
            }
        }
        if let Some(ref v) = probe.version {
            item["version"] = json!(v);
        }
        if let Some(ref err) = probe.error {
            item["error"] = json!(err);
        }
        results.push(item);
    }

    Ok(json!({
        "node_bin": node_bin_str,
        "nodeBin": node_bin_str,
        "candidates": candidates,
        "results": results,
    }))
}

/// 9. `pkg.catalogProbe`：6 大内置 Agent CLI 工具目录与本机登录态聚合探测
pub async fn pkg_catalog_probe(
    ctrl: &Arc<PkgRpcController>,
    params: &Value,
) -> Result<Value, (i32, String)> {
    let explicit_lock = optional_str(params, "lock_path")
        .or_else(|| optional_str(params, "lockPath"))
        .map(Path::new);
    let explicit_pkg = optional_str(params, "pkg_dir")
        .or_else(|| optional_str(params, "pkgDir"))
        .map(Path::new);

    let manager = ctrl
        .open_package_manager_lenient(explicit_lock, explicit_pkg)
        .map_err(internal)?;

    let mut install_overrides: HashMap<String, CatalogInstallStatus> = HashMap::new();
    for tool_id in BUILTIN_CATALOG_TOOL_IDS {
        let inflight = ctrl.get_inflight_snapshot(tool_id).or_else(|| {
            managed_engine_id(tool_id).and_then(|engine_id| ctrl.get_inflight_snapshot(engine_id))
        });
        if let Some(inf) = inflight {
            install_overrides.insert(
                (*tool_id).to_string(),
                CatalogInstallStatus {
                    install_state: "installing".to_string(),
                    install_progress: Some(inf.percent),
                    install_error: None,
                },
            );
        }
    }

    let tools = probe_agent_catalog(Some(&manager), &install_overrides);
    Ok(json!({
        "tools": tools,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use flate2::{Compression, write::GzEncoder};
    use sha2::{Digest, Sha512};
    use std::fs;
    use std::time::Duration;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use woohaa3_pkg::platform_key;

    fn make_tarball(name: &str, version: &str) -> Vec<u8> {
        let mut gzip = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(&mut gzip);
        let manifest = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        for (path, content, mode) in [
            ("package.json", manifest.as_bytes(), 0o644),
            ("bin/app", b"#!/bin/sh\necho 1.0.0\n", 0o755),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_path(format!("package/{path}")).unwrap();
            header.set_size(content.len() as u64);
            header.set_mode(mode);
            header.set_cksum();
            archive.append(&header, content).unwrap();
        }
        drop(archive);
        gzip.finish().unwrap()
    }

    async fn start_mock_server(tarball_bytes: Vec<u8>) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { break };
                let body = tarball_bytes.clone();
                tokio::spawn(async move {
                    let mut req = [0u8; 1024];
                    let _ = stream.read(&mut req).await;
                    let text = String::from_utf8_lossy(&req);
                    let resp = if text.starts_with("HEAD") {
                        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes()
                    } else {
                        let mut r = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
                        r.extend_from_slice(&body);
                        r
                    };
                    let _ = stream.write_all(&resp).await;
                });
            }
        });
        (addr, handle)
    }

    fn write_test_lock(path: &Path, port: u16, digest: &str) {
        let key = platform_key();
        let lock_content = format!(
            r#"{{
  "schemaVersion": 1,
  "registry": {{ "default": "http://127.0.0.1:{port}/" }},
  "node": {{ "version": "22.0.0" }},
  "platforms": ["{key}"],
  "engines": {{
    "test-engine": {{
      "id": "test-engine",
      "engine": "test-engine",
      "package": "test-pkg",
      "version": "1.0.0",
      "kind": "executable",
      "entry": {{ "file": "bin/app" }},
      "platforms": {{
        "{key}": {{ "packages": ["test-pkg@1.0.0"] }}
      }},
      "packages": {{
        "test-pkg@1.0.0": {{
          "name": "test-pkg",
          "version": "1.0.0",
          "integrity": "sha512-{digest}",
          "dependencies": []
        }}
      }}
    }}
  }}
}}"#
        );
        fs::write(path, lock_content).unwrap();
    }

    #[tokio::test]
    async fn test_pkg_rpc_lifecycle_and_all_methods() {
        let tgz = make_tarball("test-pkg", "1.0.0");
        let digest = STANDARD.encode(Sha512::digest(&tgz));
        let (addr, server_handle) = start_mock_server(tgz).await;

        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let lock_file = state_dir.join("runtime-npm-lock.json");
        write_test_lock(&lock_file, addr.port(), &digest);

        let ctrl = Arc::new(PkgRpcController::new(
            state_dir.clone(),
            Some(lock_file.clone()),
            Some(state_dir.join("packages")),
        ));

        // 1. pkg.list
        let list_res = dispatch_pkg_rpc(&ctrl, "pkg.list", &json!({})).await.unwrap();
        assert!(list_res.get("components").is_some());
        let comps = list_res["components"].as_array().unwrap();
        assert!(comps.iter().any(|c| c["id"] == "test-engine"));

        // 2. pkg.status (uninstalled)
        let status_res = dispatch_pkg_rpc(&ctrl, "pkg.status", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(status_res["id"], "test-engine");
        assert_eq!(status_res["installed"], false);
        assert_eq!(status_res["status"], "uninstalled");

        // 3. pkg.probeLocal (未安装时)
        let probe_res = dispatch_pkg_rpc(&ctrl, "pkg.probeLocal", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(probe_res["id"], "test-engine");
        assert_eq!(probe_res["source"], "none");
        assert_eq!(probe_res["available"], false);

        // 全量 probeLocal
        let all_probe = dispatch_pkg_rpc(&ctrl, "pkg.probeLocal", &json!({})).await.unwrap();
        assert!(all_probe.get("results").is_some());

        // 4. pkg.install (同步安装)
        let install_res = dispatch_pkg_rpc(&ctrl, "pkg.install", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(install_res["id"], "test-engine");
        assert_eq!(install_res["status"], "ready");

        // 5. pkg.status (已安装)
        let status_after = dispatch_pkg_rpc(&ctrl, "pkg.status", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(status_after["installed"], true);
        assert_eq!(status_after["status"], "ready");

        // 6. pkg.verify
        let verify_res = dispatch_pkg_rpc(&ctrl, "pkg.verify", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(verify_res["valid"], true);
        assert_eq!(verify_res["version"], "1.0.0");

        // 7. pkg.ensure (已装直接复用)
        let ensure_res = dispatch_pkg_rpc(&ctrl, "pkg.ensure", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(ensure_res["id"], "test-engine");
        assert!(ensure_res.get("entry").is_some());

        // 8. pkg.cancel (对不存在在途的任务返回 cancelled: false)
        let cancel_res = dispatch_pkg_rpc(&ctrl, "pkg.cancel", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(cancel_res["cancelled"], false);

        // 9. pkg.remove
        let remove_res = dispatch_pkg_rpc(&ctrl, "pkg.remove", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(remove_res["removed"], true);

        // remove 后再次 status 恢复 uninstalled
        let status_removed = dispatch_pkg_rpc(&ctrl, "pkg.status", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(status_removed["installed"], false);

        // 10. 测试未找到方法
        let not_found = dispatch_pkg_rpc(&ctrl, "pkg.unknown", &json!({})).await;
        assert_eq!(not_found.unwrap_err().0, -32601);

        // 11. 测试缺少 id 参数
        let bad_param = dispatch_pkg_rpc(&ctrl, "pkg.status", &json!({})).await;
        assert_eq!(bad_param.unwrap_err().0, -32602);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_pkg_async_install_and_cancel() {
        // 创建一个故意卡住的 server，用于测试 cancel 中断与异步去重
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_handle = tokio::spawn(async move {
            loop {
                let Ok((_stream, _)) = listener.accept().await else { break };
                // 接受连接但故意不回复，以保持挂起状态
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
        });

        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let lock_file = state_dir.join("runtime-npm-lock.json");
        write_test_lock(&lock_file, addr.port(), "dummy-digest");

        let ctrl = Arc::new(PkgRpcController::new(
            state_dir.clone(),
            Some(lock_file.clone()),
            Some(state_dir.join("packages")),
        ));

        // 异步触发安装
        let async_res = dispatch_pkg_rpc(&ctrl, "pkg.install", &json!({"id": "test-engine", "async": true})).await.unwrap();
        assert_eq!(async_res["status"], "installing");
        assert_eq!(async_res["ok"], true);

        // 重复触发应被幂等去重
        let dedup_res = dispatch_pkg_rpc(&ctrl, "pkg.install", &json!({"id": "test-engine", "async": true})).await.unwrap();
        assert_eq!(dedup_res["deduplicated"], true);

        // 此时查 status 应为 installing
        let stat = dispatch_pkg_rpc(&ctrl, "pkg.status", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(stat["installing"], true);
        assert_eq!(stat["status"], "installing");

        // 触发取消
        let cancel_res = dispatch_pkg_rpc(&ctrl, "pkg.cancel", &json!({"id": "test-engine"})).await.unwrap();
        assert_eq!(cancel_res["cancelled"], true);

        server_handle.abort();
    }

    #[tokio::test]
    async fn test_pkg_catalog_probe_returns_all_six_tools_and_inflight_state() {
        assert!(is_pkg_rpc_method("pkg.catalogProbe"));

        let dir = tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        // Install a mock managed `codex` entry in packages dir + lockfile.
        let key = platform_key();
        let packages_dir = state_dir.join("packages");
        let codex_dir = packages_dir.join("engines/codex/0.161.0").join(&key);
        let codex_bin = codex_dir.join("bin/codex");
        fs::create_dir_all(codex_bin.parent().unwrap()).unwrap();
        fs::write(&codex_bin, "#!/bin/sh\necho 0.161.0\n").unwrap();
        fs::write(
            codex_dir.join("ready.json"),
            serde_json::to_vec_pretty(&json!({
                "schema_version": 1,
                "entry": codex_bin.to_string_lossy(),
                "version": "0.161.0",
                "kind": "executable",
                "platform": key,
            }))
            .unwrap(),
        )
        .unwrap();

        let lock_file = state_dir.join("runtime-npm-lock.json");
        fs::write(
            &lock_file,
            serde_json::to_vec_pretty(&json!({
                "schemaVersion": 1,
                "registry": { "default": "https://registry.npmjs.org/" },
                "node": { "version": "24.0.0" },
                "platforms": [key],
                "engines": {
                    "codex": {
                        "id": "codex",
                        "engine": "codex",
                        "package": "@openai/codex",
                        "version": "0.161.0",
                        "kind": "executable",
                        "entry": { "file": "bin/codex" },
                        "platforms": {},
                        "packages": {}
                    }
                }
            }))
            .unwrap(),
        )
        .unwrap();

        let ctrl = Arc::new(PkgRpcController::new(
            state_dir.clone(),
            Some(lock_file),
            Some(packages_dir),
        ));

        // Simulate an inflight install for engine "dsh" (should surface on "dsh-tui").
        {
            let (tx, _rx) = broadcast::channel(1);
            ctrl.inflight.lock().unwrap().insert(
                "dsh".to_string(),
                Arc::new(Mutex::new(InflightInstall {
                    id: "dsh".to_string(),
                    stage: "downloading".to_string(),
                    percent: 65,
                    message: "Downloading".to_string(),
                    received: 13,
                    total: 20,
                    cancel: Arc::new(AtomicBool::new(false)),
                    started_at: Instant::now(),
                    done_sender: tx,
                })),
            );
        }

        let res = dispatch_pkg_rpc(&ctrl, "pkg.catalogProbe", &json!({}))
            .await
            .unwrap();
        let tools = res["tools"].as_array().expect("tools array expected");
        assert_eq!(tools.len(), 6);

        let tool_ids: Vec<&str> = tools
            .iter()
            .map(|t| t["toolId"].as_str().unwrap())
            .collect();
        assert_eq!(
            tool_ids,
            vec!["codex", "claude", "agy", "opencode", "codebuddy", "dsh-tui"]
        );

        let codex = &tools[0];
        assert_eq!(codex["binarySource"], "managed");
        assert_eq!(codex["version"], "0.161.0");
        assert_eq!(codex["installState"], "installed");
        assert_eq!(codex["installable"], true);
        assert_eq!(codex["supportsProviderInjection"], true);
        assert!(codex.get("authDetected").and_then(Value::as_bool).is_some());

        let dsh_tui = &tools[5];
        assert_eq!(dsh_tui["toolId"], "dsh-tui");
        assert_eq!(dsh_tui["installState"], "installing");
        assert_eq!(dsh_tui["installProgress"], 65);
    }
}
