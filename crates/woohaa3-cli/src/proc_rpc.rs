//! 通用长驻进程监管器 `ProcSupervisor` 与 JSON-RPC `proc.*` 分发。
//!
//! 支持的 RPC：
//! - `proc.ensure`：按 `ProcEnsureParams` 启动或幂等复用受监管子进程；
//! - `proc.stop`：通过进程树治理终止目标进程组并更新状态；
//! - `proc.stopAll`：终止全部活跃受管子进程；
//! - `proc.query`：结合内存与状态库查询进程状态并自动校正；
//! - `proc.events`：增量拉取基于游标的 stdout/stderr/exit 事件；
//! - `proc.list`：列出受管进程（合并内存元数据与持久化记录）。

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{BufRead, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, RwLock as AsyncRwLock};

use crate::ipc::{
    cleanup_stale_endpoint, endpoint_display, IpcEndpoint, IpcListener, MAX_UNIX_SOCKET_PATH_BYTES,
};

use woohaa3_kernel::{now_ms, ProcessRecord, StateStore};
use woohaa3_proc::{
    is_same_process, process_alive, spawn_isolated, terminate_process_group, ProcessIdentity,
};
use woohaa3_protocol::{ProcEnsureParams, ProcQueryResult, ProcRecordView};

/// 单个进程保留的最大事件条数。
const MAX_EVENTS_PER_PROCESS: usize = 5000;

/// 默认优雅退出宽限时间（毫秒）。
const DEFAULT_GRACE_MS: u64 = 1000;

/// 内部错误打包工具。
fn internal<E: ToString>(e: E) -> (i32, String) {
    (-32603, e.to_string())
}

/// 进程事件缓冲条目。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcEvent {
    /// 会话/进程内单调递增游标。
    pub cursor: u64,
    /// 事件类型（`"stdout"`、`"stderr"`、`"exit"`）。
    #[serde(rename = "type")]
    pub event_type: String,
    /// 行正文或退出说明。
    pub data: String,
    /// 触发时间戳（Unix 毫秒）。
    pub timestamp: u64,
}

struct StdioBridge {
    endpoint: IpcEndpoint,
    active_tx: StdMutex<Option<mpsc::UnboundedSender<Vec<u8>>>>,
    pending_out: StdMutex<VecDeque<Vec<u8>>>,
    accept_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

impl StdioBridge {
    fn push_stdout(&self, line_bytes: Vec<u8>) {
        let mut active = self.active_tx.lock().unwrap();
        if let Some(tx) = active.as_ref() {
            if tx.send(line_bytes.clone()).is_ok() {
                return;
            }
            *active = None;
        }
        let mut pending = self.pending_out.lock().unwrap();
        pending.push_back(line_bytes);
        while pending.len() > 2000 {
            pending.pop_front();
        }
    }

    fn shutdown(&self) {
        if let Some(handle) = self.accept_task.lock().unwrap().take() {
            handle.abort();
        }
        *self.active_tx.lock().unwrap() = None;
        let _ = cleanup_stale_endpoint(&self.endpoint);
    }
}

fn resolve_stdio_endpoint(stdio_dir: &std::path::Path, process_id: &str) -> IpcEndpoint {
    let mut hasher = Sha256::new();
    hasher.update(process_id.as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    let short = &hex[..16];
    #[cfg(windows)]
    {
        let _ = stdio_dir;
        IpcEndpoint::NamedPipe(format!(r"\\.\pipe\woohaa3-stdio-{short}"))
    }
    #[cfg(not(windows))]
    {
        let primary = stdio_dir.join(format!("{short}.sock"));
        if primary.to_string_lossy().len() <= MAX_UNIX_SOCKET_PATH_BYTES {
            IpcEndpoint::UnixSocket(primary)
        } else {
            IpcEndpoint::UnixSocket(std::env::temp_dir().join(format!("wh3-io-{short}.sock")))
        }
    }
}

/// 内存受管进程状态。
struct ManagedProcessState {
    process_id: String,
    turn_id: String,
    identity: ProcessIdentity,
    started_at: u64,
    status: RwLock<String>,
    adapter_id: Option<String>,
    owner: Option<String>,
    connection_id: Option<String>,
    kind: String,
    loopback_url: Option<String>,
    stdio_path: Option<String>,
    stdio_bridge: Option<Arc<StdioBridge>>,
    events: RwLock<VecDeque<ProcEvent>>,
    cursor_seq: AtomicU64,
}

impl ManagedProcessState {
    fn to_record_view(&self) -> ProcRecordView {
        let current_status = self.status.read().unwrap().clone();
        ProcRecordView {
            process_id: self.process_id.clone(),
            turn_id: self.turn_id.clone(),
            pid: self.identity.pid as i64,
            pgid: self.identity.pgid as i64,
            boot_id: self.identity.boot_id.clone(),
            started_at: self.started_at,
            status: current_status,
            adapter_id: self.adapter_id.clone(),
            owner: self.owner.clone(),
            connection_id: self.connection_id.clone(),
            kind: Some(self.kind.clone()),
            loopback_url: self.loopback_url.clone(),
            stdio_path: self.stdio_path.clone(),
        }
    }
}

/// 通用长驻进程监管器。
pub struct ProcSupervisor {
    state_store: StateStore,
    boot_id: String,
    stdio_dir: PathBuf,
    processes: AsyncRwLock<HashMap<String, Arc<ManagedProcessState>>>,
}

impl ProcSupervisor {
    /// 创建新的进程监管器。
    pub fn new(state_store: StateStore, boot_id: impl Into<String>) -> Self {
        let boot_id = boot_id.into();
        let stdio_dir = std::env::temp_dir().join(format!("woohaa3-stdio-{boot_id}"));
        Self::with_stdio_dir(state_store, boot_id, stdio_dir)
    }

    /// 使用显式 stdio 端点目录创建进程监管器。
    pub fn with_stdio_dir(
        state_store: StateStore,
        boot_id: impl Into<String>,
        stdio_dir: PathBuf,
    ) -> Self {
        Self {
            state_store,
            boot_id: boot_id.into(),
            stdio_dir,
            processes: AsyncRwLock::new(HashMap::new()),
        }
    }

    /// 关联的底层 SQLite 状态存储。
    pub fn state_store(&self) -> &StateStore {
        &self.state_store
    }

    /// 当前 Supervisor 运行实例的 boot id。
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// 优雅清理全部受管子进程，防止孤儿进程遗留。
    pub async fn shutdown_all(&self) {
        let procs: Vec<Arc<ManagedProcessState>> = {
            let map = self.processes.read().await;
            map.values().cloned().collect()
        };

        for proc in procs {
            let need_kill = {
                let status = proc.status.read().unwrap();
                *status == "running"
            };

            if need_kill {
                let _ = terminate_process_group(
                    proc.identity.pgid,
                    Duration::from_millis(DEFAULT_GRACE_MS),
                );
                if let Some(bridge) = proc.stdio_bridge.as_ref() {
                    bridge.shutdown();
                }
                *proc.status.write().unwrap() = "stopped".to_string();
                let _ = self
                    .state_store
                    .update_process_status(&proc.process_id, "stopped");
            }
        }
    }

    /// `proc.ensure` 实现。
    pub async fn proc_ensure(&self, params: &Value) -> Result<Value, (i32, String)> {
        let ensure_params: ProcEnsureParams = serde_json::from_value(params.clone())
            .map_err(|e| (-32602, format!("invalid proc.ensure params: {e}")))?;

        let process_id = match ensure_params
            .process_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(id) => id.to_string(),
            None => derive_process_id(
                &ensure_params.adapter_id,
                &ensure_params.owner,
                &ensure_params.connection_id,
            ),
        };

        // 1. 尝试幂等复用既有存活进程
        {
            let map = self.processes.read().await;
            if let Some(entry) = map.get(&process_id) {
                let current_status = entry.status.read().unwrap().clone();
                if current_status == "running"
                    && is_same_process(&entry.identity)
                    && process_alive(entry.identity.pid)
                {
                    return serde_json::to_value(entry.to_record_view()).map_err(internal);
                }
            }
        }

        // 2. HTTP 端口与环境变量配置
        let mut loopback_url = None;
        let mut final_env = ensure_params.env.clone();
        let mut final_args = ensure_params.args.clone();

        if ensure_params.kind.eq_ignore_ascii_case("http") {
            let port_min = ensure_params.port_min.unwrap_or(42000);
            let port_max = ensure_params
                .port_max
                .unwrap_or_else(|| port_min.saturating_add(100));

            if port_min > port_max {
                return Err((
                    -32602,
                    format!("invalid port range: port_min ({port_min}) > port_max ({port_max})"),
                ));
            }

            let port = allocate_available_port(port_min, port_max).ok_or_else(|| {
                (
                    -32003,
                    format!("proc-port-exhausted: no free port in {port_min}..={port_max}"),
                )
            })?;

            let port_str = port.to_string();
            loopback_url = Some(format!("http://127.0.0.1:{port}"));
            final_env.insert("PORT".to_string(), port_str.clone());
            final_env.insert("HOST".to_string(), "127.0.0.1".to_string());

            // 替换 args 与 env 中的 {port} 模板；未出现模板且未显式传 --port 时追加 `--port <port>`（对齐 opencode/codebuddy）
            let mut substituted_port_arg = false;
            for arg in &mut final_args {
                if arg.contains("{port}") {
                    *arg = arg.replace("{port}", &port_str);
                    substituted_port_arg = true;
                }
            }
            let has_port_flag = final_args
                .iter()
                .any(|a| a == "--port" || a.starts_with("--port="));
            if !substituted_port_arg && !has_port_flag {
                final_args.push("--port".to_string());
                final_args.push(port_str.clone());
            }
            for val in final_env.values_mut() {
                if val.contains("{port}") {
                    *val = val.replace("{port}", &port_str);
                }
            }
        }

        // 3. 构建并启动子进程（独立进程组 / Windows Job Object）
        let is_stdio = ensure_params.kind.eq_ignore_ascii_case("stdio");
        let mut cmd = Command::new(&ensure_params.command);
        cmd.args(&final_args);
        cmd.envs(&final_env);
        if !ensure_params.cwd.is_empty() {
            cmd.current_dir(&ensure_params.cwd);
        }
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());
        cmd.stdin(if is_stdio {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });

        let (mut child, identity) = spawn_isolated(&mut cmd, &self.boot_id)
            .map_err(|e| (-32000, format!("failed to spawn isolated process: {e}")))?;

        let started_at = now_ms();
        let turn_id = ensure_params.turn_id.unwrap_or_default();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let child_stdin = child.stdin.take();

        // 3b. Stdio 模式：绑定本地 IPC 端点并桥接 stdin/stdout
        let (stdio_path, stdio_bridge) = if is_stdio {
            let endpoint = resolve_stdio_endpoint(&self.stdio_dir, &process_id);
            let _ = cleanup_stale_endpoint(&endpoint);
            let listener = IpcListener::bind(&endpoint)
                .map_err(|e| (-32000, format!("failed to bind stdio endpoint: {e}")))?;
            let bridge = Arc::new(StdioBridge {
                endpoint: endpoint.clone(),
                active_tx: StdMutex::new(None),
                pending_out: StdMutex::new(VecDeque::new()),
                accept_task: StdMutex::new(None),
            });
            let stdin_shared = Arc::new(StdMutex::new(child_stdin));
            let bridge_accept = Arc::clone(&bridge);
            let handle = tokio::spawn(async move {
                while let Ok(stream) = listener.accept().await {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
                    let initial_chunks: Vec<Vec<u8>> = {
                        let mut active = bridge_accept.active_tx.lock().unwrap();
                        *active = Some(tx);
                        let mut pending = bridge_accept.pending_out.lock().unwrap();
                        pending.drain(..).collect()
                    };
                    let writer_task = tokio::spawn(async move {
                        for chunk in initial_chunks {
                            if writer.write_all(&chunk).await.is_err() {
                                return;
                            }
                        }
                        let _ = writer.flush().await;
                        while let Some(chunk) = rx.recv().await {
                            if writer.write_all(&chunk).await.is_err() {
                                break;
                            }
                            let _ = writer.flush().await;
                        }
                    });
                    let stdin_for_conn = Arc::clone(&stdin_shared);
                    let mut buf = [0u8; 8192];
                    loop {
                        match reader.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                let data = &buf[..n];
                                let write_ok = {
                                    let mut guard = stdin_for_conn.lock().unwrap();
                                    if let Some(st) = guard.as_mut() {
                                        st.write_all(data).and_then(|_| st.flush()).is_ok()
                                    } else {
                                        false
                                    }
                                };
                                if !write_ok {
                                    break;
                                }
                            }
                        }
                    }
                    writer_task.abort();
                }
            });
            *bridge.accept_task.lock().unwrap() = Some(handle);
            (Some(endpoint_display(&endpoint)), Some(bridge))
        } else {
            (None, None)
        };

        let state = Arc::new(ManagedProcessState {
            process_id: process_id.clone(),
            turn_id: turn_id.clone(),
            identity: identity.clone(),
            started_at,
            status: RwLock::new("running".to_string()),
            adapter_id: Some(ensure_params.adapter_id),
            owner: Some(ensure_params.owner),
            connection_id: Some(ensure_params.connection_id),
            kind: ensure_params.kind,
            loopback_url,
            stdio_path,
            stdio_bridge,
            events: RwLock::new(VecDeque::new()),
            cursor_seq: AtomicU64::new(0),
        });

        // 4. 后台异步采集 stdout 与 stderr 行
        if let Some(out) = stdout {
            let pid = identity.pid;
            let state_clone = Arc::clone(&state);
            std::thread::Builder::new()
                .name(format!("proc-stdout-{pid}"))
                .spawn(move || {
                    let reader = std::io::BufReader::new(out);
                    for line in reader.lines().map_while(Result::ok) {
                        if let Some(bridge) = state_clone.stdio_bridge.as_ref() {
                            let mut bytes = line.as_bytes().to_vec();
                            bytes.push(b'\n');
                            bridge.push_stdout(bytes);
                        }
                        let cur = state_clone.cursor_seq.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut ev = state_clone.events.write().unwrap();
                        ev.push_back(ProcEvent {
                            cursor: cur,
                            event_type: "stdout".to_string(),
                            data: line,
                            timestamp: now_ms(),
                        });
                        if ev.len() > MAX_EVENTS_PER_PROCESS {
                            ev.pop_front();
                        }
                    }
                })
                .map_err(internal)?;
        }

        if let Some(err) = stderr {
            let pid = identity.pid;
            let state_clone = Arc::clone(&state);
            std::thread::Builder::new()
                .name(format!("proc-stderr-{pid}"))
                .spawn(move || {
                    let reader = std::io::BufReader::new(err);
                    for line in reader.lines().map_while(Result::ok) {
                        let cur = state_clone.cursor_seq.fetch_add(1, Ordering::SeqCst) + 1;
                        let mut ev = state_clone.events.write().unwrap();
                        ev.push_back(ProcEvent {
                            cursor: cur,
                            event_type: "stderr".to_string(),
                            data: line,
                            timestamp: now_ms(),
                        });
                        if ev.len() > MAX_EVENTS_PER_PROCESS {
                            ev.pop_front();
                        }
                    }
                })
                .map_err(internal)?;
        }

        // 5. 进程等待线程：退出时登记 exit 事件并持久化状态
        {
            let pid = identity.pid;
            let state_clone = Arc::clone(&state);
            let proc_id_clone = process_id.clone();
            let state_store = self.state_store.clone();

            std::thread::Builder::new()
                .name(format!("proc-wait-{pid}"))
                .spawn(move || {
                    let exit_status = child.wait();
                    let exit_code = exit_status.ok().and_then(|s| s.code()).unwrap_or(-1);

                    // 只有当当前不是 explicit stopped 时才纠正为 exited
                    {
                        let mut st = state_clone.status.write().unwrap();
                        if *st == "running" {
                            *st = "exited".to_string();
                            let _ = state_store.update_process_status(&proc_id_clone, "exited");
                        }
                    }

                    let cur = state_clone.cursor_seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let mut ev = state_clone.events.write().unwrap();
                    ev.push_back(ProcEvent {
                        cursor: cur,
                        event_type: "exit".to_string(),
                        data: format!("process exited with code {exit_code}"),
                        timestamp: now_ms(),
                    });
                    if ev.len() > MAX_EVENTS_PER_PROCESS {
                        ev.pop_front();
                    }
                })
                .map_err(internal)?;
        }

        // 6. 写入持久化存储
        self.state_store
            .upsert_process(&ProcessRecord {
                process_id: process_id.clone(),
                turn_id,
                pid: identity.pid as i64,
                pgid: identity.pgid as i64,
                boot_id: identity.boot_id.clone(),
                started_at,
                status: "running".to_string(),
            })
            .map_err(internal)?;

        let view = state.to_record_view();
        self.processes.write().await.insert(process_id, state);

        serde_json::to_value(view).map_err(internal)
    }

    /// `proc.stop` 实现。
    pub async fn proc_stop(&self, params: &Value) -> Result<Value, (i32, String)> {
        let process_id = extract_process_id(params)?;
        let grace_ms = extract_grace_ms(params).unwrap_or(DEFAULT_GRACE_MS);

        let managed_opt = {
            let map = self.processes.read().await;
            map.get(&process_id).cloned()
        };

        if let Some(entry) = managed_opt {
            let pgid = entry.identity.pgid;
            let _ = terminate_process_group(pgid, Duration::from_millis(grace_ms));
            if let Some(bridge) = entry.stdio_bridge.as_ref() {
                bridge.shutdown();
            }
            *entry.status.write().unwrap() = "stopped".to_string();

            let cur = entry.cursor_seq.fetch_add(1, Ordering::SeqCst) + 1;
            {
                let mut ev = entry.events.write().unwrap();
                ev.push_back(ProcEvent {
                    cursor: cur,
                    event_type: "exit".to_string(),
                    data: "process stopped by proc.stop".to_string(),
                    timestamp: now_ms(),
                });
                if ev.len() > MAX_EVENTS_PER_PROCESS {
                    ev.pop_front();
                }
            }
        } else if let Ok(Some(record)) = self.state_store.process(&process_id) {
            if record.pgid > 0 && process_alive(record.pid as u32) {
                let _ = terminate_process_group(
                    record.pgid as i32,
                    Duration::from_millis(grace_ms),
                );
            }
        }

        self.state_store
            .update_process_status(&process_id, "stopped")
            .map_err(internal)?;

        Ok(json!({
            "stopped": true,
            "process_id": process_id,
            "processId": process_id,
            "status": "stopped"
        }))
    }

    /// `proc.stopAll` 实现。
    pub async fn proc_stop_all(&self, params: &Value) -> Result<Value, (i32, String)> {
        let grace_ms = extract_grace_ms(params).unwrap_or(DEFAULT_GRACE_MS);
        let procs: Vec<Arc<ManagedProcessState>> = {
            let map = self.processes.read().await;
            map.values().cloned().collect()
        };

        let mut stopped_list = Vec::new();

        for entry in procs {
            let is_alive = {
                let st = entry.status.read().unwrap();
                *st == "running" || process_alive(entry.identity.pid)
            };

            if is_alive {
                let _ = terminate_process_group(
                    entry.identity.pgid,
                    Duration::from_millis(grace_ms),
                );
                if let Some(bridge) = entry.stdio_bridge.as_ref() {
                    bridge.shutdown();
                }
                *entry.status.write().unwrap() = "stopped".to_string();

                let cur = entry.cursor_seq.fetch_add(1, Ordering::SeqCst) + 1;
                {
                    let mut ev = entry.events.write().unwrap();
                    ev.push_back(ProcEvent {
                        cursor: cur,
                        event_type: "exit".to_string(),
                        data: "process stopped by proc.stopAll".to_string(),
                        timestamp: now_ms(),
                    });
                    if ev.len() > MAX_EVENTS_PER_PROCESS {
                        ev.pop_front();
                    }
                }

                let _ = self
                    .state_store
                    .update_process_status(&entry.process_id, "stopped");
                stopped_list.push(entry.process_id.clone());
            }
        }

        Ok(json!({
            "stopped": true,
            "count": stopped_list.len(),
            "processes": stopped_list
        }))
    }

    /// `proc.query` 实现。
    pub async fn proc_query(&self, params: &Value) -> Result<Value, (i32, String)> {
        let process_id = extract_process_id(params)?;

        // 1. 先查内存
        let mem_opt = {
            let map = self.processes.read().await;
            map.get(&process_id).cloned()
        };

        if let Some(entry) = mem_opt {
            let is_alive =
                is_same_process(&entry.identity) && process_alive(entry.identity.pid);
            {
                let mut st = entry.status.write().unwrap();
                if *st == "running" && !is_alive {
                    *st = "exited".to_string();
                    let _ = self.state_store.update_process_status(&process_id, "exited");
                }
            }

            let view = entry.to_record_view();
            let result = ProcQueryResult {
                found: true,
                process: Some(view),
            };
            return serde_json::to_value(result).map_err(internal);
        }

        // 2. 内存没有则查持久化存储
        if let Ok(Some(mut record)) = self.state_store.process(&process_id) {
            let is_alive = process_alive(record.pid as u32);
            if record.status == "running" && !is_alive {
                record.status = "exited".to_string();
                let _ = self.state_store.update_process_status(&process_id, "exited");
            }

            let view = ProcRecordView {
                process_id: record.process_id,
                turn_id: record.turn_id,
                pid: record.pid,
                pgid: record.pgid,
                boot_id: record.boot_id,
                started_at: record.started_at,
                status: record.status,
                adapter_id: None,
                owner: None,
                connection_id: None,
                kind: None,
                loopback_url: None,
                stdio_path: None,
            };

            let result = ProcQueryResult {
                found: true,
                process: Some(view),
            };
            return serde_json::to_value(result).map_err(internal);
        }

        // 3. 不存在
        let result = ProcQueryResult {
            found: false,
            process: None,
        };
        serde_json::to_value(result).map_err(internal)
    }

    /// `proc.events` 实现。
    pub async fn proc_events(&self, params: &Value) -> Result<Value, (i32, String)> {
        let process_id = extract_process_id(params)?;
        let after = params
            .get("after")
            .or_else(|| params.get("since"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let limit = params
            .get("limit")
            .and_then(Value::as_u64)
            .map(|l| l as usize);

        let mem_opt = {
            let map = self.processes.read().await;
            map.get(&process_id).cloned()
        };

        if let Some(entry) = mem_opt {
            let ev_queue = entry.events.read().unwrap();
            let mut list: Vec<ProcEvent> = ev_queue
                .iter()
                .filter(|e| e.cursor > after)
                .cloned()
                .collect();

            if let Some(lim) = limit {
                list.truncate(lim);
            }

            let next_cursor = list.last().map(|e| e.cursor).unwrap_or(after);

            Ok(json!({
                "process_id": process_id,
                "processId": process_id,
                "events": list,
                "cursor": next_cursor,
                "nextCursor": next_cursor
            }))
        } else {
            // 若该进程不在内存中，检查持久化存储
            if self.state_store.process(&process_id).map_err(internal)?.is_some() {
                Ok(json!({
                    "process_id": process_id,
                    "processId": process_id,
                    "events": [],
                    "cursor": after,
                    "nextCursor": after
                }))
            } else {
                Err((-32004, format!("process not found: {process_id}")))
            }
        }
    }

    /// `proc.list` 实现。
    pub async fn proc_list(&self, params: &Value) -> Result<Value, (i32, String)> {
        let filter_status = params
            .get("status")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut views: BTreeMap<String, ProcRecordView> = BTreeMap::new();

        // 1. 内存中进程（校正存活状态）
        {
            let map = self.processes.read().await;
            for (id, entry) in map.iter() {
                let is_alive =
                    is_same_process(&entry.identity) && process_alive(entry.identity.pid);
                {
                    let mut st = entry.status.write().unwrap();
                    if *st == "running" && !is_alive {
                        *st = "exited".to_string();
                        let _ = self.state_store.update_process_status(id, "exited");
                    }
                }
                views.insert(id.clone(), entry.to_record_view());
            }
        }

        // 2. 状态库中补充记录
        let db_records = self
            .state_store
            .list_processes(None)
            .map_err(internal)?;

        for mut record in db_records {
            if !views.contains_key(&record.process_id) {
                let is_alive = process_alive(record.pid as u32);
                if record.status == "running" && !is_alive {
                    record.status = "exited".to_string();
                    let _ = self
                        .state_store
                        .update_process_status(&record.process_id, "exited");
                }
                views.insert(
                    record.process_id.clone(),
                    ProcRecordView {
                        process_id: record.process_id,
                        turn_id: record.turn_id,
                        pid: record.pid,
                        pgid: record.pgid,
                        boot_id: record.boot_id,
                        started_at: record.started_at,
                        status: record.status,
                        adapter_id: None,
                        owner: None,
                        connection_id: None,
                        kind: None,
                        loopback_url: None,
                        stdio_path: None,
                    },
                );
            }
        }

        let mut results: Vec<ProcRecordView> = views.into_values().collect();
        if let Some(status) = filter_status {
            results.retain(|r| r.status.eq_ignore_ascii_case(status));
        }

        Ok(json!({
            "processes": results
        }))
    }
}

/// JSON-RPC `proc.*` 分发总入口。
pub async fn dispatch_proc_rpc(
    supervisor: &Arc<ProcSupervisor>,
    method: &str,
    params: &Value,
) -> Result<Value, (i32, String)> {
    match method {
        "proc.ensure" => supervisor.proc_ensure(params).await,
        "proc.stop" => supervisor.proc_stop(params).await,
        "proc.stopAll" | "proc.stop_all" => supervisor.proc_stop_all(params).await,
        "proc.query" => supervisor.proc_query(params).await,
        "proc.events" => supervisor.proc_events(params).await,
        "proc.list" => supervisor.proc_list(params).await,
        _ => Err((-32601, format!("method not found: {method}"))),
    }
}

/// 从 (adapter_id, owner, connection_id) 派生稳定确定的 sha256 进程标识。
fn derive_process_id(adapter_id: &str, owner: &str, connection_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(adapter_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(owner.as_bytes());
    hasher.update(b"\0");
    hasher.update(connection_id.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// 在指定范围探测可用回环 TCP 端口。
fn allocate_available_port(min: u16, max: u16) -> Option<u16> {
    for port in min..=max {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return Some(port);
        }
    }
    None
}

/// 从 JSON 请求提取 process_id（支持对象 process_id / processId / 派生或纯字符串）。
fn extract_process_id(params: &Value) -> Result<String, (i32, String)> {
    if let Some(s) = params.as_str() {
        if !s.trim().is_empty() {
            return Ok(s.trim().to_string());
        }
    }

    if let Some(obj) = params.as_object() {
        if let Some(id) = obj
            .get("process_id")
            .or_else(|| obj.get("processId"))
            .or_else(|| obj.get("key"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Ok(id.to_string());
        }

        // 尝试按三元组派生
        let adapter_id = obj
            .get("adapter_id")
            .or_else(|| obj.get("adapterId"))
            .and_then(Value::as_str);
        let owner = obj.get("owner").and_then(Value::as_str);
        let connection_id = obj
            .get("connection_id")
            .or_else(|| obj.get("connectionId"))
            .and_then(Value::as_str);

        if let (Some(a), Some(o), Some(c)) = (adapter_id, owner, connection_id) {
            return Ok(derive_process_id(a, o, c));
        }
    }

    Err((-32602, "missing required `process_id` (or `processId`)".to_string()))
}

/// 从参数中提取可选的 grace_ms。
fn extract_grace_ms(params: &Value) -> Option<u64> {
    params
        .get("grace_ms")
        .or_else(|| params.get("graceMs"))
        .and_then(Value::as_u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    fn setup_test_supervisor() -> (tempfile::TempDir, Arc<ProcSupervisor>) {
        let dir = tempdir().expect("tempdir");
        let store = StateStore::open(dir.path()).expect("open store");
        let supervisor = Arc::new(ProcSupervisor::new(store, "test-boot-1"));
        (dir, supervisor)
    }

    #[tokio::test]
    async fn test_derive_process_id_is_stable_and_deterministic() {
        let id1 = derive_process_id("adapter-1", "user-a", "conn-1");
        let id2 = derive_process_id("adapter-1", "user-a", "conn-1");
        let id3 = derive_process_id("adapter-1", "user-b", "conn-1");

        assert_eq!(id1, id2);
        assert_ne!(id1, id3);
        assert_eq!(id1.len(), 64);
    }

    #[tokio::test]
    async fn test_proc_ensure_spawn_query_and_idempotent_reuse() {
        let (_dir, sup) = setup_test_supervisor();

        let ensure_json = json!({
            "adapter_id": "test-adapter",
            "owner": "alice",
            "connection_id": "c1",
            "command": "sleep",
            "args": ["30"],
            "cwd": "",
            "kind": "stdio"
        });

        // 1. 首次 ensure：创建子进程
        let r1 = dispatch_proc_rpc(&sup, "proc.ensure", &ensure_json)
            .await
            .expect("ensure 1 ok");
        let view1: ProcRecordView = serde_json::from_value(r1).expect("view 1");
        assert_eq!(view1.status, "running");
        assert!(view1.pid > 0);
        let pid1 = view1.pid;
        let proc_id = view1.process_id.clone();

        // 2. 幂等复用：同一个进程再次 ensure，应当直接复用
        let r2 = dispatch_proc_rpc(&sup, "proc.ensure", &ensure_json)
            .await
            .expect("ensure 2 ok");
        let view2: ProcRecordView = serde_json::from_value(r2).expect("view 2");
        assert_eq!(view2.pid, pid1);
        assert_eq!(view2.process_id, proc_id);
        assert_eq!(view2.status, "running");

        // 3. proc.query 查询该进程
        let query_json = json!({ "process_id": proc_id });
        let q_val = dispatch_proc_rpc(&sup, "proc.query", &query_json)
            .await
            .expect("query ok");
        let query_res: ProcQueryResult = serde_json::from_value(q_val).expect("query res");
        assert!(query_res.found);
        let q_view = query_res.process.expect("process view");
        assert_eq!(q_view.pid, pid1);
        assert_eq!(q_view.status, "running");

        // 4. 清理子进程
        let stop_json = json!({ "process_id": proc_id, "grace_ms": 100 });
        let stop_val = dispatch_proc_rpc(&sup, "proc.stop", &stop_json)
            .await
            .expect("stop ok");
        assert_eq!(stop_val["stopped"], true);

        // 5. 再次 query，状态变为 stopped 或 exited
        let q_val_after = dispatch_proc_rpc(&sup, "proc.query", &query_json)
            .await
            .expect("query after stop ok");
        let query_res_after: ProcQueryResult =
            serde_json::from_value(q_val_after).expect("query res after");
        assert!(query_res_after.found);
        let status = query_res_after.process.unwrap().status;
        assert!(status == "stopped" || status == "exited");
    }

    #[tokio::test]
    async fn test_proc_events_incremental_cursor() {
        let (_dir, sup) = setup_test_supervisor();

        // 启动一个输出两行标准输出的子进程
        let ensure_json = json!({
            "process_id": "proc-events-test",
            "adapter_id": "test",
            "owner": "alice",
            "connection_id": "c2",
            "command": "sh",
            "args": ["-c", "echo hello_line_1; sleep 0.05; echo hello_line_2; sleep 0.1"],
            "cwd": "",
            "kind": "stdio"
        });

        let _ = dispatch_proc_rpc(&sup, "proc.ensure", &ensure_json)
            .await
            .expect("ensure ok");

        // 等待几毫秒让子进程输出
        tokio::time::sleep(Duration::from_millis(150)).await;

        // 第一次读取：since = 0
        let events_req_1 = json!({ "process_id": "proc-events-test", "after": 0 });
        let ev_val_1 = dispatch_proc_rpc(&sup, "proc.events", &events_req_1)
            .await
            .expect("events 1 ok");

        let events_1 = ev_val_1["events"].as_array().expect("events array");
        assert!(!events_1.is_empty(), "应当采集到至少一行 stdout");

        let c1 = ev_val_1["nextCursor"].as_u64().expect("nextCursor");
        assert!(c1 > 0);

        // 第二次增量读取：after = c1
        let events_req_2 = json!({ "process_id": "proc-events-test", "after": c1 });
        let ev_val_2 = dispatch_proc_rpc(&sup, "proc.events", &events_req_2)
            .await
            .expect("events 2 ok");

        // 增量读取不应重复包含 cursor <= c1 的旧事件
        let events_2 = ev_val_2["events"].as_array().expect("events 2 array");
        for ev in events_2 {
            assert!(ev["cursor"].as_u64().unwrap() > c1);
        }

        // 清理
        let _ = dispatch_proc_rpc(
            &sup,
            "proc.stop",
            &json!({ "process_id": "proc-events-test" }),
        )
        .await;
    }

    #[tokio::test]
    async fn test_proc_http_mode_port_allocation() {
        let (_dir, sup) = setup_test_supervisor();

        let ensure_http = json!({
            "process_id": "proc-http-1",
            "adapter_id": "test-http",
            "owner": "alice",
            "connection_id": "c3",
            "command": "sleep",
            "args": ["10"],
            "cwd": "",
            "kind": "http",
            "port_min": 43100,
            "port_max": 43200
        });

        let r = dispatch_proc_rpc(&sup, "proc.ensure", &ensure_http)
            .await
            .expect("ensure http ok");
        let view: ProcRecordView = serde_json::from_value(r).expect("record view");
        assert!(view.loopback_url.is_some());
        let url = view.loopback_url.unwrap();
        assert!(url.starts_with("http://127.0.0.1:431"));

        let _ = dispatch_proc_rpc(&sup, "proc.stop", &json!({ "process_id": "proc-http-1" })).await;
    }

    #[tokio::test]
    async fn test_proc_list_and_stop_all() {
        let (_dir, sup) = setup_test_supervisor();

        // 启动两个子进程
        let p1 = json!({
            "process_id": "proc-multi-1",
            "adapter_id": "test",
            "owner": "alice",
            "connection_id": "c4",
            "command": "sleep",
            "args": ["20"],
            "cwd": "",
            "kind": "stdio"
        });
        let p2 = json!({
            "process_id": "proc-multi-2",
            "adapter_id": "test",
            "owner": "alice",
            "connection_id": "c5",
            "command": "sleep",
            "args": ["20"],
            "cwd": "",
            "kind": "stdio"
        });

        let _ = dispatch_proc_rpc(&sup, "proc.ensure", &p1).await.expect("p1 ok");
        let _ = dispatch_proc_rpc(&sup, "proc.ensure", &p2).await.expect("p2 ok");

        // proc.list
        let list_val = dispatch_proc_rpc(&sup, "proc.list", &json!({}))
            .await
            .expect("list ok");
        let list = list_val["processes"].as_array().expect("processes list");
        assert!(list.len() >= 2);
        let ids: Vec<&str> = list
            .iter()
            .filter_map(|p| p["process_id"].as_str())
            .collect();
        assert!(ids.contains(&"proc-multi-1"));
        assert!(ids.contains(&"proc-multi-2"));

        // proc.stopAll
        let stop_all_val = dispatch_proc_rpc(&sup, "proc.stopAll", &json!({ "grace_ms": 100 }))
            .await
            .expect("stopAll ok");
        assert_eq!(stop_all_val["stopped"], true);
        assert!(stop_all_val["count"].as_u64().unwrap() >= 2);

        // 确认已终止，无孤儿
        let q1 = dispatch_proc_rpc(&sup, "proc.query", &json!({ "process_id": "proc-multi-1" }))
            .await
            .expect("q1 ok");
        assert!(q1["process"]["status"] == "stopped" || q1["process"]["status"] == "exited");
    }

    #[tokio::test]
    async fn test_supervisor_shutdown_all() {
        let (_dir, sup) = setup_test_supervisor();

        let p = json!({
            "process_id": "proc-shutdown-test",
            "adapter_id": "test",
            "owner": "alice",
            "connection_id": "c6",
            "command": "sleep",
            "args": ["30"],
            "cwd": "",
            "kind": "stdio"
        });

        let res = dispatch_proc_rpc(&sup, "proc.ensure", &p).await.expect("ensure ok");
        let pid = res["pid"].as_u64().unwrap() as u32;
        assert!(process_alive(pid));

        sup.shutdown_all().await;
        // 等待进程退出
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!process_alive(pid));
    }

    #[tokio::test]
    async fn test_proc_stop_cleans_entire_process_tree_no_orphans() {
        let (_dir, sup) = setup_test_supervisor();

        // 启动一个派生后代子进程的进程树
        let p = json!({
            "process_id": "proc-tree-test",
            "adapter_id": "test",
            "owner": "alice",
            "connection_id": "c7",
            "command": "sh",
            "args": ["-c", "sleep 50 & sleep 50 & wait"],
            "cwd": "",
            "kind": "stdio"
        });

        let res = dispatch_proc_rpc(&sup, "proc.ensure", &p).await.expect("ensure ok");
        let pid = res["pid"].as_u64().unwrap() as u32;
        let pgid = res["pgid"].as_i64().unwrap() as i32;
        assert!(process_alive(pid));
        assert!(woohaa3_proc::process_group_has_live_members(pgid));

        // 停止进程组
        let stop_val = dispatch_proc_rpc(
            &sup,
            "proc.stop",
            &json!({ "process_id": "proc-tree-test", "grace_ms": 100 }),
        )
        .await
        .expect("stop ok");
        assert_eq!(stop_val["stopped"], true);

        // 确认整组无孤儿，所有成员均已退出
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(!process_alive(pid));
        assert!(!woohaa3_proc::process_group_has_live_members(pgid));
    }
}
