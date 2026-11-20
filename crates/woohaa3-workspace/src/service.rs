//! 桌面画布工作目录权威服务（`CanvasWorkspacesService`）。
//!
//! 1:1 对齐旧 TypeScript `CanvasWorkspaces` 与 `docs/protocols/workspace-v1.md` 契约：
//! 统一拥有目录租约、严格句柄鉴权、受限文件 I/O、隔离进程组命令执行、增量输出日志、
//! 真实 harness 占用持久保护以及 staging + SHA-256 原子切根迁移。

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, watch};
use uuid::Uuid;

/// JS `Number.MAX_SAFE_INTEGER` (`2^53 - 1`)。
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ASSET_BYTES: u64 = 64 * 1024 * 1024;
const MAX_QUERY_EVENTS: usize = 128;

const ENV_WHITELIST: &[&str] = &[
    "PATH",
    "SystemRoot",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "PATHEXT",
];

// ---------------------------------------------------------------------------
// 错误码与错误类型
// ---------------------------------------------------------------------------

/// `workspace.*` 稳定字符串错误码（对应 `docs/protocols/workspace-v1.md` §8）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WorkspaceServiceErrorCode {
    #[serde(rename = "workspace-unavailable")]
    Unavailable,
    #[serde(rename = "workspace-forbidden")]
    Forbidden,
    #[serde(rename = "workspace-conflict")]
    Conflict,
    #[serde(rename = "workspace-stale")]
    Stale,
    #[serde(rename = "workspace-migrating")]
    Migrating,
    #[serde(rename = "workspace-path-invalid")]
    PathInvalid,
    #[serde(rename = "workspace-io-failed")]
    IoFailed,
    #[serde(rename = "execution-not-found")]
    ExecutionNotFound,
    #[serde(rename = "runtime-missing")]
    RuntimeMissing,
}

impl WorkspaceServiceErrorCode {
    /// 线协议 `error.data.code` 字符串值。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unavailable => "workspace-unavailable",
            Self::Forbidden => "workspace-forbidden",
            Self::Conflict => "workspace-conflict",
            Self::Stale => "workspace-stale",
            Self::Migrating => "workspace-migrating",
            Self::PathInvalid => "workspace-path-invalid",
            Self::IoFailed => "workspace-io-failed",
            Self::ExecutionNotFound => "execution-not-found",
            Self::RuntimeMissing => "runtime-missing",
        }
    }

    /// 线协议 JSON-RPC 数值错误码（`docs/protocols/workspace-v1.md` §8）。
    pub const fn rpc_code(self) -> i32 {
        match self {
            Self::Unavailable => -32002,
            Self::Forbidden | Self::Conflict => -32003,
            Self::ExecutionNotFound => -32005,
            Self::PathInvalid => -32006,
            Self::Stale => -32007,
            Self::Migrating => -32008,
            Self::IoFailed | Self::RuntimeMissing => -32009,
        }
    }
}

impl fmt::Display for WorkspaceServiceErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `CanvasWorkspacesService` 返回的领域错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceServiceError {
    pub code: WorkspaceServiceErrorCode,
    pub message: String,
}

impl WorkspaceServiceError {
    pub fn new(code: WorkspaceServiceErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::Unavailable, msg)
    }

    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::Forbidden, msg)
    }

    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::Conflict, msg)
    }

    pub fn stale(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::Stale, msg)
    }

    pub fn migrating(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::Migrating, msg)
    }

    pub fn path_invalid(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::PathInvalid, msg)
    }

    pub fn io_failed(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::IoFailed, msg)
    }

    pub fn execution_not_found(msg: impl Into<String>) -> Self {
        Self::new(WorkspaceServiceErrorCode::ExecutionNotFound, msg)
    }

    /// 转换为 `dispatch_workspace_rpc` 使用的 `(code, message, data)` 三元组。
    pub fn to_rpc_error(&self) -> (i32, String, Option<Value>) {
        (
            self.code.rpc_code(),
            self.message.clone(),
            Some(serde_json::json!({ "code": self.code.as_str() })),
        )
    }
}

impl fmt::Display for WorkspaceServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WorkspaceServiceError {}

// ---------------------------------------------------------------------------
// 线协议公开类型（camelCase 1:1 对齐 @woohaa3/contracts 与 workspace-v1.md）
// ---------------------------------------------------------------------------

/// 服务初始化配置。
#[derive(Debug, Clone)]
pub struct CanvasWorkspacesOptions {
    pub state_dir: PathBuf,
    pub default_root: PathBuf,
    pub profile_key: String,
    pub protected_paths: Vec<PathBuf>,
}

/// 严格授权句柄（`CanvasWorkspaceHandle`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CanvasWorkspaceHandle {
    pub schema_version: u64,
    pub owner: String,
    pub canvas_id: String,
    pub request_id: String,
    pub directory_key: String,
    pub run_key: String,
    pub generation: u64,
}

/// 画布级身份。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasIdentity {
    pub owner: String,
    pub canvas_id: String,
}

/// 回合级身份。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseIdentity {
    pub owner: String,
    pub canvas_id: String,
    pub request_id: String,
}

/// 租约状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeaseStatus {
    Active,
    Terminal,
    Unknown,
    Cancelled,
}

/// `workspace.release` 允许的结算状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReleaseOutcome {
    Terminal,
    Unknown,
}

/// `workspace.settle` 参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleInput {
    pub owner: String,
    pub canvas_id: String,
    pub request_id: String,
    pub outcome: LeaseStatus,
}

/// `workspace.leases` 返回的脱敏租约视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseSummary {
    pub owner: String,
    pub canvas_id: String,
    pub request_id: String,
    pub status: LeaseStatus,
}

/// 命令执行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutionStatus {
    Queued,
    Running,
    CancelRequested,
    Exited,
    Failed,
    Interrupted,
    Unknown,
}

impl ExecutionStatus {
    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Running | Self::CancelRequested | Self::Unknown
        )
    }
}

/// `WorkspaceExecution` 公开视图。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceExecution {
    pub execution_id: String,
    pub request_id: String,
    pub status: ExecutionStatus,
    pub created_at: String,
    pub updated_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<Option<i32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub cursor: u64,
}

/// 命令输出流类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputStream {
    Stdout,
    Stderr,
}

/// 增量输出事件。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceOutput {
    pub cursor: u64,
    pub stream: OutputStream,
    pub text: String,
}

/// `workspace.execute` 输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceExecuteInput {
    pub operation_id: String,
    pub command: String,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub shell: Option<bool>,
}

/// `workspace.query` 输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceQueryInput {
    pub execution_id: String,
    #[serde(default)]
    pub after: Option<u64>,
}

/// `workspace.query` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceQueryResult {
    pub execution: WorkspaceExecution,
    pub events: Vec<WorkspaceOutput>,
}

/// 目录条目类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkspaceFileKind {
    File,
    Directory,
}

/// `workspace.list` 返回条目。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceFile {
    pub path: String,
    pub kind: WorkspaceFileKind,
    pub size: u64,
}

/// `workspace.read` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceReadResult {
    pub content: String,
    pub hash: String,
}

/// `workspace.assetBytes` 返回（严格对齐旧 `canvas-workspaces.ts`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceAssetBytesResult {
    pub bytes_base64: String,
    pub file_name: String,
}

/// `workspace.write` 的三态 CAS 预期摘要。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ExpectedHash {
    /// 省略 `expectedHash`：不做并发校验，直接覆盖。
    #[default]
    Any,
    /// `expectedHash: null`：要求文件尚不存在。
    MustNotExist,
    /// `expectedHash: "<64 hex>"`：要求当前文件字节 SHA-256 精确匹配。
    MustMatch(String),
}

/// `workspace.write` 输入。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceWriteInput {
    pub path: String,
    pub content: String,
    pub expected_hash: ExpectedHash,
}

/// `workspace.write` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceWriteResult {
    pub hash: String,
}

/// `workspace.clean` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceCleanResult {
    pub removed: Vec<String>,
    pub retained: Vec<String>,
}

/// 迁移阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MigrationPhase {
    Validating,
    WaitingForIdle,
    Copying,
    Verifying,
    Switching,
    Completed,
    Failed,
    Recovering,
    Cancelled,
}

impl MigrationPhase {
    pub const fn is_active(self) -> bool {
        !matches!(self, Self::Completed | Self::Failed | Self::Cancelled)
    }

    pub const fn is_cancellable(self) -> bool {
        matches!(
            self,
            Self::Validating | Self::WaitingForIdle | Self::Copying | Self::Verifying
        )
    }
}

/// 迁移状态记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMigration {
    pub operation_id: String,
    pub source: String,
    pub target: String,
    pub expected_root_revision: u64,
    pub phase: MigrationPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_pending: Option<bool>,
}

/// `workspace.migrate` 输入。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceMigrateInput {
    pub operation_id: String,
    pub target_path: String,
    pub expected_root_revision: u64,
}

/// `workspace.settings` 返回。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanvasWorkspaceSettings {
    pub available: bool,
    pub root_path: String,
    pub root_revision: u64,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<WorkspaceMigration>,
}

// ---------------------------------------------------------------------------
// 严格句柄解码
// ---------------------------------------------------------------------------

/// 严格解码 `CanvasWorkspaceHandle`：拒绝任何额外字段、缺失字段、非法类型或越界值。
pub fn decode_canvas_workspace_handle(value: &Value) -> Option<CanvasWorkspaceHandle> {
    let obj = value.as_object()?;
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "owner",
        "canvasId",
        "requestId",
        "directoryKey",
        "runKey",
        "generation",
    ];
    if obj.len() != FIELDS.len() || obj.keys().any(|k| !FIELDS.contains(&k.as_str())) {
        return None;
    }
    let schema_version = strict_safe_u64(obj.get("schemaVersion")?)?;
    if schema_version != 1 {
        return None;
    }
    let owner = strict_handle_text(obj.get("owner")?)?;
    let canvas_id = strict_handle_text(obj.get("canvasId")?)?;
    let request_id = strict_handle_text(obj.get("requestId")?)?;
    let directory_key = obj.get("directoryKey")?.as_str()?;
    let run_key = obj.get("runKey")?.as_str()?;
    if !is_hex64(directory_key) || !is_hex64(run_key) {
        return None;
    }
    let generation = strict_safe_u64(obj.get("generation")?)?;
    if generation < 1 {
        return None;
    }
    Some(CanvasWorkspaceHandle {
        schema_version,
        owner: owner.to_owned(),
        canvas_id: canvas_id.to_owned(),
        request_id: request_id.to_owned(),
        directory_key: directory_key.to_owned(),
        run_key: run_key.to_owned(),
        generation,
    })
}

fn validate_handle_struct(h: &CanvasWorkspaceHandle) -> bool {
    h.schema_version == 1
        && valid_identity_str(&h.owner)
        && valid_identity_str(&h.canvas_id)
        && valid_identity_str(&h.request_id)
        && is_hex64(&h.directory_key)
        && is_hex64(&h.run_key)
        && h.generation >= 1
        && h.generation <= MAX_SAFE_INTEGER
}

fn strict_safe_u64(v: &Value) -> Option<u64> {
    let n = v.as_u64()?;
    (n <= MAX_SAFE_INTEGER).then_some(n)
}

fn strict_handle_text(v: &Value) -> Option<&str> {
    let s = v.as_str()?;
    valid_identity_str(s).then_some(s)
}

fn valid_identity_str(s: &str) -> bool {
    !s.is_empty() && !s.contains('\0') && s.encode_utf16().count() <= 512
}

/// 校验字符串是否为 64 位小写十六进制摘要。
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------------------
// 持久化内部状态结构
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryEntry {
    owner: String,
    canvas_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LeaseRecord {
    #[serde(default, skip_serializing_if = "is_false")]
    harness_running: bool,
    handle: CanvasWorkspaceHandle,
    status: LeaseStatus,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecutionRecord {
    execution_id: String,
    request_id: String,
    handle: CanvasWorkspaceHandle,
    digest: String,
    status: ExecutionStatus,
    created_at: String,
    updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit_code: Option<Option<i32>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signal: Option<Option<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    cursor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
}

impl ExecutionRecord {
    fn to_view(&self) -> WorkspaceExecution {
        WorkspaceExecution {
            execution_id: self.execution_id.clone(),
            request_id: self.request_id.clone(),
            status: self.status,
            created_at: self.created_at.clone(),
            updated_at: self.updated_at.clone(),
            exit_code: self.exit_code,
            signal: self.signal.clone(),
            error: self.error.clone(),
            cursor: self.cursor,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationPlan {
    inventory: BTreeMap<String, String>,
    published: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    identities: BTreeMap<String, FileIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PersistedState {
    version: u64,
    root_path: String,
    root_revision: u64,
    generation: u64,
    directories: BTreeMap<String, DirectoryEntry>,
    leases: BTreeMap<String, LeaseRecord>,
    executions: BTreeMap<String, ExecutionRecord>,
    migrations: BTreeMap<String, WorkspaceMigration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    migration_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    plans: BTreeMap<String, MigrationPlan>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WorkspaceManifestMarker {
    installation: String,
    owner: String,
    canvas_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MigrationMarker {
    installation: String,
    operation_id: String,
}

#[derive(Debug, Clone, Serialize)]
struct ExecuteDigestPayload<'a> {
    command: &'a str,
    args: &'a [String],
    cwd: &'a str,
    shell: bool,
}

struct TrackedChild {
    pgid: i32,
    done_rx: watch::Receiver<bool>,
    #[cfg(windows)]
    job: Option<Arc<woohaa3_proc::WindowsJobObject>>,
}

struct RuntimeState {
    persisted: PersistedState,
    /// `lease_key -> (refcount, pending_release_outcome)`
    harnesses: HashMap<String, (usize, Option<LeaseStatus>)>,
    children: HashMap<String, TrackedChild>,
    migration_running: bool,
    stopped: bool,
}

struct ServiceInner {
    options: CanvasWorkspacesOptions,
    state_file: PathBuf,
    events_dir: PathBuf,
    installation: String,
    boot_id: String,
    runtime: Mutex<RuntimeState>,
    migration_done: Notify,
}

// ---------------------------------------------------------------------------
// 真实 harness 占用守卫
// ---------------------------------------------------------------------------

/// `attach_harness` 返回的占用守卫。
///
/// 释放计数归零前，对应租约的 `harnessRunning` 持久位不会清除，阻止迁移与清理。
/// 支持显式幂等调用 [`Self::release`]，同时在 [`Drop`] 时自动兜底释放。
pub struct HarnessGuard {
    cwd: PathBuf,
    lease_key: String,
    inner: Arc<ServiceInner>,
    released: AtomicBool,
}

impl HarnessGuard {
    /// 已校验并钉住的画布根目录路径。
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// 幂等释放本次 harness 占用；计数归零时清除 `harnessRunning`、推进延迟的
    /// `release` 结算状态，并尝试唤醒等待中的迁移。
    pub fn release(&self) {
        if self.released.swap(true, Ordering::SeqCst) {
            return;
        }
        let should_resume = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some((count, pending)) = rt.harnesses.get_mut(&self.lease_key) {
                if *count > 1 {
                    *count -= 1;
                    false
                } else {
                    let pending_outcome = *pending;
                    rt.harnesses.remove(&self.lease_key);
                    if let Some(lease) = rt.persisted.leases.get_mut(&self.lease_key) {
                        lease.harness_running = false;
                        if let Some(outcome) = pending_outcome {
                            if lease.status != LeaseStatus::Cancelled {
                                lease.status = outcome;
                            }
                        }
                    }
                    let _ = persist_state(&self.inner.state_file, &rt.persisted);
                    true
                }
            } else {
                false
            }
        };
        if should_resume {
            CanvasWorkspacesService::resume_migration_inner(&self.inner);
        }
    }
}

impl Drop for HarnessGuard {
    fn drop(&mut self) {
        self.release();
    }
}

// ---------------------------------------------------------------------------
// 主服务实现
// ---------------------------------------------------------------------------

/// 桌面画布工作目录权威服务。
#[derive(Clone)]
pub struct CanvasWorkspacesService {
    inner: Arc<ServiceInner>,
}

impl fmt::Debug for CanvasWorkspacesService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanvasWorkspacesService")
            .field("state_file", &self.inner.state_file)
            .field("installation", &self.inner.installation)
            .finish()
    }
}

impl CanvasWorkspacesService {
    /// 打开或初始化画布工作目录服务。
    ///
    /// 若持久状态文件存在：
    /// 1. 严格校验所有字段、版本与哈希（任一损坏即 fail-closed 返回 `workspace-unavailable`，不改写原文件）；
    /// 2. 将所有 `active` / `harnessRunning` 租约及活动 execution 一律降级为 `unknown`；
    /// 3. 恢复中断的迁移，持久化并尝试继续推进。
    pub fn open(options: CanvasWorkspacesOptions) -> Result<Self, WorkspaceServiceError> {
        create_dir_all_0700(&options.state_dir)
            .map_err(|e| WorkspaceServiceError::io_failed(format!("创建状态目录失败：{e}")))?;
        let state_file = options.state_dir.join("canvas-workspaces.json");
        let events_dir = options.state_dir.join("workspace-output");
        create_dir_all_0700(&events_dir)
            .map_err(|e| WorkspaceServiceError::io_failed(format!("创建输出目录失败：{e}")))?;
        let installation = sha256_bytes(options.profile_key.as_bytes());
        let boot_id = woohaa3_proc::read_boot_id().unwrap_or_else(|_| "unknown-boot".to_owned());

        let mut persisted = if state_file.exists() {
            let raw = fs::read_to_string(&state_file).map_err(|_| {
                WorkspaceServiceError::unavailable("工作目录持久状态损坏，保留原文件等待恢复")
            })?;
            let val: Value = serde_json::from_str(&raw).map_err(|_| {
                WorkspaceServiceError::unavailable("工作目录持久状态损坏，保留原文件等待恢复")
            })?;
            validate_persisted_value(&val, &installation)?;
            let mut state: PersistedState = serde_json::from_value(val).map_err(|_| {
                WorkspaceServiceError::unavailable("工作目录持久状态损坏，保留原文件等待恢复")
            })?;
            for e in state.executions.values_mut() {
                if e.status.is_active() {
                    e.status = ExecutionStatus::Unknown;
                    e.error = Some("执行器重启，无法证明原进程终态；不会自动重跑".to_owned());
                }
            }
            for lease in state.leases.values_mut() {
                if lease.status == LeaseStatus::Active || lease.harness_running {
                    lease.status = LeaseStatus::Unknown;
                }
            }
            state
        } else {
            create_dir_all_0700(&options.default_root)
                .map_err(|e| WorkspaceServiceError::io_failed(format!("创建默认根目录失败：{e}")))?;
            let real_root = canonicalize_clean(&options.default_root).map_err(|e| {
                WorkspaceServiceError::unavailable(format!("无法解析默认根目录：{e}"))
            })?;
            PersistedState {
                version: 1,
                root_path: path_to_string(&real_root)?,
                root_revision: 1,
                generation: 1,
                directories: BTreeMap::new(),
                leases: BTreeMap::new(),
                executions: BTreeMap::new(),
                migrations: BTreeMap::new(),
                migration_id: None,
                plans: BTreeMap::new(),
            }
        };

        recover_migration_state(&mut persisted);
        persist_state(&state_file, &persisted)?;

        let inner = Arc::new(ServiceInner {
            options,
            state_file,
            events_dir,
            installation,
            boot_id,
            runtime: Mutex::new(RuntimeState {
                persisted,
                harnesses: HashMap::new(),
                children: HashMap::new(),
                migration_running: false,
                stopped: false,
            }),
            migration_done: Notify::new(),
        });

        Self::resume_migration_inner(&inner);
        Ok(Self { inner })
    }

    // -----------------------------------------------------------------------
    // 9 个目录 / 租约类方法
    // -----------------------------------------------------------------------

    /// 1. `workspace.acquire`
    pub async fn acquire(
        &self,
        input: LeaseIdentity,
    ) -> Result<CanvasWorkspaceHandle, WorkspaceServiceError> {
        let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        if rt.stopped {
            return Err(WorkspaceServiceError::unavailable("执行器正在停止"));
        }
        if !valid_identity_str(&input.owner)
            || !valid_identity_str(&input.canvas_id)
            || !valid_identity_str(&input.request_id)
        {
            return Err(WorkspaceServiceError::forbidden("缺少可信画布回合身份"));
        }

        let lk = lease_key_parts(&input.owner, &input.canvas_id, &input.request_id);
        if let Some(existing) = rt.persisted.leases.get(&lk).cloned() {
            check_handle_locked(&rt.persisted, &existing.handle, false)?;
            return Ok(existing.handle);
        }
        if active_migration(&rt.persisted).is_some() {
            return Err(WorkspaceServiceError::migrating(
                "工作目录正在迁移，请稍后重试",
            ));
        }

        let directory_key =
            directory_key_parts(&self.inner.installation, &input.owner, &input.canvas_id);
        let run_key = run_key_parts(&input.owner, &input.request_id);
        let handle = CanvasWorkspaceHandle {
            schema_version: 1,
            owner: input.owner.clone(),
            canvas_id: input.canvas_id.clone(),
            request_id: input.request_id.clone(),
            directory_key: directory_key.clone(),
            run_key: run_key.clone(),
            generation: rt.persisted.generation,
        };

        let root_path = PathBuf::from(&rt.persisted.root_path);
        if !root_path.exists()
            || canonicalize_clean(&root_path).ok().as_deref() != Some(root_path.as_path())
        {
            return Err(WorkspaceServiceError::unavailable(
                "工作目录位置不可用或已变更",
            ));
        }

        let base = root_path.join(&directory_key);
        let manifest = base.join(".woohaa-workspace.json");
        match fs::symlink_metadata(&base) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || !manifest.exists() {
                    return Err(WorkspaceServiceError::conflict("工作目录归属不明"));
                }
                let raw = fs::read_to_string(&manifest)
                    .map_err(|_| WorkspaceServiceError::conflict("工作目录归属不明"))?;
                let marker: WorkspaceManifestMarker = serde_json::from_str(&raw)
                    .map_err(|_| WorkspaceServiceError::conflict("工作目录归属不明"))?;
                if marker.installation != self.inner.installation
                    || marker.owner != input.owner
                    || marker.canvas_id != input.canvas_id
                {
                    return Err(WorkspaceServiceError::conflict("工作目录已属于其他主体"));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_dir_0700(&base)
                    .map_err(|err| WorkspaceServiceError::io_failed(err.to_string()))?;
                let marker = WorkspaceManifestMarker {
                    installation: self.inner.installation.clone(),
                    owner: input.owner.clone(),
                    canvas_id: input.canvas_id.clone(),
                };
                let data = serde_json::to_vec(&marker)
                    .map_err(|err| WorkspaceServiceError::io_failed(err.to_string()))?;
                write_new_0600(&manifest, &data)
                    .map_err(|err| WorkspaceServiceError::io_failed(err.to_string()))?;
            }
            Err(e) => {
                return Err(WorkspaceServiceError::io_failed(e.to_string()));
            }
        }

        for relative in [
            "shared".to_owned(),
            format!("runs/{run_key}"),
            format!("runs/{run_key}/drafts"),
            format!("runs/{run_key}/media-staging"),
        ] {
            let target = resolve_path_locked(&rt.persisted, &handle, &relative, true, false)?;
            create_dir_all_0700(&target)
                .map_err(|err| WorkspaceServiceError::io_failed(err.to_string()))?;
        }

        rt.persisted.directories.insert(
            directory_key,
            DirectoryEntry {
                owner: input.owner,
                canvas_id: input.canvas_id,
            },
        );
        rt.persisted.leases.insert(
            lk,
            LeaseRecord {
                harness_running: false,
                handle: handle.clone(),
                status: LeaseStatus::Active,
            },
        );
        persist_state(&self.inner.state_file, &rt.persisted)?;
        Ok(handle)
    }

    /// 2. `workspace.lookup`
    pub fn lookup(
        &self,
        input: &LeaseIdentity,
    ) -> Result<CanvasWorkspaceHandle, WorkspaceServiceError> {
        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        let lk = lease_key_parts(&input.owner, &input.canvas_id, &input.request_id);
        let lease = rt
            .persisted
            .leases
            .get(&lk)
            .ok_or_else(|| WorkspaceServiceError::forbidden("回合未取得工作目录授权"))?;
        check_handle_locked(&rt.persisted, &lease.handle, false)?;
        Ok(lease.handle.clone())
    }

    /// 3. `workspace.settle`
    pub async fn settle(&self, input: SettleInput) -> Result<(), WorkspaceServiceError> {
        let to_stop: Vec<(CanvasWorkspaceHandle, String)> = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            let lk = lease_key_parts(&input.owner, &input.canvas_id, &input.request_id);
            let current_gen = rt.persisted.generation;
            let has_mem_harness = rt.harnesses.contains_key(&lk);
            let Some(lease) = rt.persisted.leases.get_mut(&lk) else {
                return Ok(());
            };
            if lease.handle.generation != current_gen {
                return Ok(());
            }
            if input.outcome == LeaseStatus::Active
                && !matches!(lease.status, LeaseStatus::Active | LeaseStatus::Unknown)
            {
                return Err(WorkspaceServiceError::forbidden("终态回合不可重新授权"));
            }
            // 重启后的 daemon 无法证明旧原生 harness/子进程已退出。
            if lease.harness_running && !has_mem_harness {
                lease.status = LeaseStatus::Unknown;
                persist_state(&self.inner.state_file, &rt.persisted)?;
                return Ok(());
            }
            lease.status = input.outcome;
            let lease_handle = lease.handle.clone();
            if input.outcome == LeaseStatus::Cancelled {
                if let Some((_, pending)) = rt.harnesses.get_mut(&lk) {
                    *pending = None;
                }
            }
            persist_state(&self.inner.state_file, &rt.persisted)?;
            if input.outcome == LeaseStatus::Cancelled {
                rt.persisted
                    .executions
                    .values()
                    .filter(|e| lease_key(&e.handle) == lk && e.status.is_active())
                    .map(|e| (lease_handle.clone(), e.execution_id.clone()))
                    .collect()
            } else {
                Vec::new()
            }
        };

        for (handle, exec_id) in to_stop {
            let _ = self.stop(&handle, &exec_id).await;
        }
        Self::resume_migration_inner(&self.inner);
        Ok(())
    }

    /// 4. `workspace.leases`
    pub fn leases(&self) -> Vec<LeaseSummary> {
        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        rt.persisted
            .leases
            .values()
            .map(|l| LeaseSummary {
                owner: l.handle.owner.clone(),
                canvas_id: l.handle.canvas_id.clone(),
                request_id: l.handle.request_id.clone(),
                status: l.status,
            })
            .collect()
    }

    /// 5. `workspace.settings`
    pub fn settings(&self) -> CanvasWorkspaceSettings {
        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        let migration = current_migration(&rt.persisted).cloned().map(|mut m| {
            let has_unknown_lease = rt
                .persisted
                .leases
                .values()
                .any(|l| l.status == LeaseStatus::Unknown);
            let has_unknown_exec = rt
                .persisted
                .executions
                .values()
                .any(|e| e.status == ExecutionStatus::Unknown);
            if m.phase == MigrationPhase::WaitingForIdle && (has_unknown_lease || has_unknown_exec)
            {
                m.error = Some(
                    "存在状态未知的回合或进程，无法确认已排空；请先核对任务状态，或取消本次迁移。"
                        .to_owned(),
                );
            }
            m
        });
        CanvasWorkspaceSettings {
            available: true,
            root_path: rt.persisted.root_path.clone(),
            root_revision: rt.persisted.root_revision,
            generation: rt.persisted.generation,
            migration,
        }
    }

    /// 6. `workspace.location`
    pub fn location(&self, input: &CanvasIdentity) -> Result<String, WorkspaceServiceError> {
        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        let key = directory_key_parts(&self.inner.installation, &input.owner, &input.canvas_id);
        if !rt.persisted.directories.contains_key(&key) {
            return Err(WorkspaceServiceError::unavailable("该画布尚未创建工作目录"));
        }
        path_to_string(&Path::new(&rt.persisted.root_path).join(key))
    }

    /// 7. `workspace.clean`
    pub async fn clean(
        &self,
        input: &CanvasIdentity,
    ) -> Result<WorkspaceCleanResult, WorkspaceServiceError> {
        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        if active_migration(&rt.persisted).is_some() {
            return Err(WorkspaceServiceError::migrating("工作目录正在迁移"));
        }
        let dir_key =
            directory_key_parts(&self.inner.installation, &input.owner, &input.canvas_id);
        if !rt.persisted.directories.contains_key(&dir_key) {
            return Err(WorkspaceServiceError::unavailable("该画布尚未创建工作目录"));
        }

        let root_path = PathBuf::from(&rt.persisted.root_path);
        let directory = root_path.join(&dir_key);
        let runs_dir = directory.join("runs");

        for target in [&root_path, &directory, &runs_dir] {
            let meta = fs::symlink_metadata(target).map_err(|_| {
                WorkspaceServiceError::path_invalid("清理目录已被替换为链接")
            })?;
            if meta.file_type().is_symlink()
                || canonicalize_clean(target).ok().as_deref() != Some(target.as_path())
            {
                return Err(WorkspaceServiceError::path_invalid(
                    "清理目录已被替换为链接",
                ));
            }
        }

        // 受 protectedPaths 防护：确保目标画布目录不与 stateDir / protectedPaths 重叠。
        ensure_not_protected(&directory, &self.inner.options)?;

        let dir_has_harness = rt.persisted.leases.values().any(|l| {
            l.handle.directory_key == dir_key
                && (l.harness_running || rt.harnesses.contains_key(&lease_key(&l.handle)))
        });

        let mut removed = Vec::new();
        let mut retained = Vec::new();

        for (lk, lease) in &rt.persisted.leases {
            let h = &lease.handle;
            if h.owner != input.owner || h.canvas_id != input.canvas_id {
                continue;
            }
            let has_active_exec = rt
                .persisted
                .executions
                .values()
                .any(|e| lease_key(&e.handle) == *lk && e.status.is_active());
            if dir_has_harness
                || !matches!(lease.status, LeaseStatus::Terminal | LeaseStatus::Cancelled)
                || has_active_exec
            {
                retained.push(h.run_key.clone());
                continue;
            }
            let target = runs_dir.join(&h.run_key);
            let meta = match fs::symlink_metadata(&target) {
                Ok(m) => m,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    retained.push(h.run_key.clone());
                    continue;
                }
            };
            if meta.file_type().is_symlink()
                || ensure_not_protected(&target, &self.inner.options).is_err()
            {
                retained.push(h.run_key.clone());
                continue;
            }
            match fs::remove_dir_all(&target) {
                Ok(()) => removed.push(h.run_key.clone()),
                Err(_) => retained.push(h.run_key.clone()),
            }
        }

        Ok(WorkspaceCleanResult { removed, retained })
    }

    /// 8. `workspace.migrate`
    pub async fn migrate(
        &self,
        input: WorkspaceMigrateInput,
    ) -> Result<WorkspaceMigration, WorkspaceServiceError> {
        if input.operation_id.is_empty()
            || input.operation_id.contains('\0')
            || input.operation_id.encode_utf16().count() > 256
            || input.target_path.is_empty()
            || input.target_path.contains('\0')
            || !Path::new(&input.target_path).is_absolute()
        {
            return Err(WorkspaceServiceError::path_invalid(
                "迁移需要操作身份和绝对目录路径",
            ));
        }
        let canonical = resolve_canonical_target(Path::new(&input.target_path))?;
        let canonical_str = path_to_string(&canonical)?;

        let migration = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some(previous) = rt.persisted.migrations.get(&input.operation_id) {
                if previous.target != canonical_str
                    || previous.expected_root_revision != input.expected_root_revision
                {
                    return Err(WorkspaceServiceError::conflict("同一迁移身份对应不同输入"));
                }
                return Ok(previous.clone());
            }
            if input.expected_root_revision != rt.persisted.root_revision
                || active_migration(&rt.persisted).is_some()
                || rt.migration_running
            {
                return Err(WorkspaceServiceError::conflict("根位置版本已变化或已有迁移"));
            }

            let current_root = PathBuf::from(&rt.persisted.root_path);
            if canonical != current_root {
                if path_inside(&current_root, &canonical) || path_inside(&canonical, &current_root)
                {
                    return Err(WorkspaceServiceError::path_invalid("新旧根目录不能互相包含"));
                }
                ensure_not_protected(&canonical, &self.inner.options)?;
            }

            let phase = if canonical == current_root {
                MigrationPhase::Completed
            } else {
                MigrationPhase::WaitingForIdle
            };
            let migration = WorkspaceMigration {
                operation_id: input.operation_id.clone(),
                source: rt.persisted.root_path.clone(),
                target: canonical_str,
                expected_root_revision: input.expected_root_revision,
                phase,
                error: None,
                cleanup_pending: None,
            };
            rt.persisted
                .migrations
                .insert(input.operation_id.clone(), migration.clone());
            rt.persisted.migration_id = Some(input.operation_id);
            persist_state(&self.inner.state_file, &rt.persisted)?;
            migration
        };

        Self::resume_migration_inner(&self.inner);
        Ok(migration)
    }

    /// 9. `workspace.cancelMigration`
    pub async fn cancel_migration(
        &self,
        operation_id: &str,
    ) -> Result<WorkspaceMigration, WorkspaceServiceError> {
        let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        let m = rt
            .persisted
            .migrations
            .get_mut(operation_id)
            .ok_or_else(|| WorkspaceServiceError::conflict("迁移不存在"))?;
        if m.phase.is_cancellable() {
            m.phase = MigrationPhase::Cancelled;
            let result = m.clone();
            persist_state(&self.inner.state_file, &rt.persisted)?;
            return Ok(result);
        }
        Ok(m.clone())
    }

    // -----------------------------------------------------------------------
    // 内部方法：attach_harness
    // -----------------------------------------------------------------------

    /// 内部方法：将画布根目录钉住，直到真实 harness 退出。
    ///
    /// - 持久化 `harnessRunning: true` 与内存引用计数；
    /// - 若已有 `harnessRunning: true` 但无内存计数（重启遗留），返回 `workspace-unavailable`；
    /// - 计数归零时清除 `harnessRunning` 并唤醒等待中的迁移。
    pub fn attach_harness(
        &self,
        handle: &CanvasWorkspaceHandle,
    ) -> Result<HarnessGuard, WorkspaceServiceError> {
        let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        check_handle_locked(&rt.persisted, handle, false)?;
        let key = lease_key(handle);
        let has_mem = rt.harnesses.contains_key(&key);
        let cwd = canvas_directory(&rt.persisted, handle);
        {
            let lease = rt
                .persisted
                .leases
                .get_mut(&key)
                .ok_or_else(|| WorkspaceServiceError::forbidden("工作目录授权不匹配"))?;
            if lease.harness_running && !has_mem {
                return Err(WorkspaceServiceError::unavailable("前次 harness 尚未确认退出"));
            }
            lease.harness_running = true;
        }
        persist_state(&self.inner.state_file, &rt.persisted)?;
        let entry = rt.harnesses.entry(key.clone()).or_insert((0, None));
        entry.0 += 1;
        Ok(HarnessGuard {
            cwd,
            lease_key: key,
            inner: Arc::clone(&self.inner),
            released: AtomicBool::new(false),
        })
    }

    // -----------------------------------------------------------------------
    // 10 个句柄类方法
    // -----------------------------------------------------------------------

    /// 10. `workspace.release`
    ///
    /// 若真实 harness 仍在运行（`harnessRunning` / `attach_harness` 计数 > 0），
    /// 保持 `active`/`unknown` 直到 harness 退出。
    pub async fn release(
        &self,
        handle: &CanvasWorkspaceHandle,
        outcome: ReleaseOutcome,
    ) -> Result<(), WorkspaceServiceError> {
        let target_status = match outcome {
            ReleaseOutcome::Terminal => LeaseStatus::Terminal,
            ReleaseOutcome::Unknown => LeaseStatus::Unknown,
        };
        {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            check_handle_locked(&rt.persisted, handle, true)?;
            let key = lease_key(handle);
            let mem_active = rt.harnesses.get(&key).is_some_and(|(count, _)| *count > 0);
            let harness_running = rt
                .persisted
                .leases
                .get(&key)
                .is_some_and(|l| l.harness_running);

            if harness_running && !mem_active {
                // 重启后残留的 harnessRunning：无法证明已退出，必须保持 unknown。
                if let Some(lease) = rt.persisted.leases.get_mut(&key) {
                    lease.status = LeaseStatus::Unknown;
                }
                persist_state(&self.inner.state_file, &rt.persisted)?;
                return Ok(());
            }

            if mem_active || harness_running {
                // 真实 harness 仍在运行：不得提前进入 terminal。
                match target_status {
                    LeaseStatus::Terminal => {
                        if let Some((_, pending)) = rt.harnesses.get_mut(&key) {
                            *pending = Some(LeaseStatus::Terminal);
                        }
                        if let Some(lease) = rt.persisted.leases.get_mut(&key) {
                            if lease.status != LeaseStatus::Unknown {
                                lease.status = LeaseStatus::Active;
                            }
                        }
                    }
                    LeaseStatus::Unknown => {
                        if let Some((_, pending)) = rt.harnesses.get_mut(&key) {
                            *pending = Some(LeaseStatus::Unknown);
                        }
                        if let Some(lease) = rt.persisted.leases.get_mut(&key) {
                            lease.status = LeaseStatus::Unknown;
                        }
                    }
                    _ => {}
                }
                persist_state(&self.inner.state_file, &rt.persisted)?;
                return Ok(());
            }

            if let Some(lease) = rt.persisted.leases.get_mut(&key) {
                lease.status = target_status;
            }
            persist_state(&self.inner.state_file, &rt.persisted)?;
        }

        Self::resume_migration_inner(&self.inner);
        Ok(())
    }

    /// 11. `workspace.cancel`
    pub async fn cancel(&self, handle: &CanvasWorkspaceHandle) -> Result<(), WorkspaceServiceError> {
        let to_stop: Vec<String> = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            check_handle_locked(&rt.persisted, handle, true)?;
            let key = lease_key(handle);
            if let Some(lease) = rt.persisted.leases.get_mut(&key) {
                lease.status = LeaseStatus::Cancelled;
            }
            if let Some((_, pending)) = rt.harnesses.get_mut(&key) {
                *pending = None;
            }
            persist_state(&self.inner.state_file, &rt.persisted)?;
            rt.persisted
                .executions
                .values()
                .filter(|e| lease_key(&e.handle) == key && e.status.is_active())
                .map(|e| e.execution_id.clone())
                .collect()
        };

        for exec_id in to_stop {
            let _ = self.stop(handle, &exec_id).await;
        }
        Self::resume_migration_inner(&self.inner);
        Ok(())
    }

    /// 12. `workspace.list`
    pub async fn list(
        &self,
        handle: &CanvasWorkspaceHandle,
        relative: Option<&str>,
    ) -> Result<Vec<WorkspaceFile>, WorkspaceServiceError> {
        let rel = relative.unwrap_or(".");
        let target = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            resolve_path_locked(&rt.persisted, handle, rel, false, true)?
        };

        let entries = fs::read_dir(&target)
            .map_err(|e| WorkspaceServiceError::io_failed(format!("读取目录失败：{e}")))?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|e| WorkspaceServiceError::io_failed(format!("遍历目录失败：{e}")))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(".woohaa") {
                continue;
            }
            let meta = match fs::symlink_metadata(entry.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
                continue;
            }
            let kind = if meta.is_dir() {
                WorkspaceFileKind::Directory
            } else {
                WorkspaceFileKind::File
            };
            out.push(WorkspaceFile {
                path: posix_join(rel, name_str),
                kind,
                size: meta.len(),
            });
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(out)
    }

    /// 13. `workspace.assetBytes`
    pub async fn asset_bytes(
        &self,
        handle: &CanvasWorkspaceHandle,
        relative: &str,
    ) -> Result<WorkspaceAssetBytesResult, WorkspaceServiceError> {
        let target = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            resolve_path_locked(&rt.persisted, handle, relative, false, true)?
        };
        let mut file = open_readonly_nofollow(&target)?;
        let meta = file
            .metadata()
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        if !meta.is_file() || meta.len() > MAX_ASSET_BYTES {
            return Err(WorkspaceServiceError::io_failed(
                "资产导入需要不超过 64 MiB 的普通文件",
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        if bytes.len() as u64 > MAX_ASSET_BYTES {
            return Err(WorkspaceServiceError::io_failed(
                "资产导入需要不超过 64 MiB 的普通文件",
            ));
        }
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| WorkspaceServiceError::path_invalid("文件名无效"))?
            .to_owned();
        Ok(WorkspaceAssetBytesResult {
            bytes_base64: base64::engine::general_purpose::STANDARD.encode(&bytes),
            file_name,
        })
    }

    /// 14. `workspace.read`
    pub async fn read(
        &self,
        handle: &CanvasWorkspaceHandle,
        relative: &str,
    ) -> Result<WorkspaceReadResult, WorkspaceServiceError> {
        let target = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            resolve_path_locked(&rt.persisted, handle, relative, false, true)?
        };
        let mut file = open_readonly_nofollow(&target)?;
        let meta = file
            .metadata()
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        if !meta.is_file() || meta.len() > MAX_READ_BYTES {
            return Err(WorkspaceServiceError::io_failed(
                "需要不超过 4 MiB 的普通文件，请使用脚本处理或分片",
            ));
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.read_to_end(&mut bytes)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        if bytes.len() as u64 > MAX_READ_BYTES {
            return Err(WorkspaceServiceError::io_failed(
                "需要不超过 4 MiB 的普通文件，请使用脚本处理或分片",
            ));
        }
        let digest = sha256_bytes(&bytes);
        let content = String::from_utf8_lossy(&bytes).into_owned();
        Ok(WorkspaceReadResult {
            content,
            hash: digest,
        })
    }

    /// 15. `workspace.mkdir`
    pub async fn mkdir(
        &self,
        handle: &CanvasWorkspaceHandle,
        relative: &str,
    ) -> Result<(), WorkspaceServiceError> {
        let target = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            resolve_path_locked(&rt.persisted, handle, relative, true, true)?
        };
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                return Ok(());
            }
            return Err(WorkspaceServiceError::path_invalid("目标已存在且不是目录"));
        }
        create_dir_all_0700(&target)
            .map_err(|e| WorkspaceServiceError::io_failed(format!("创建目录失败：{e}")))
    }

    /// 16. `workspace.write`
    pub async fn write(
        &self,
        handle: &CanvasWorkspaceHandle,
        input: WorkspaceWriteInput,
    ) -> Result<WorkspaceWriteResult, WorkspaceServiceError> {
        if let ExpectedHash::MustMatch(ref h) = input.expected_hash {
            if !is_hex64(h) {
                return Err(WorkspaceServiceError::forbidden("预期摘要格式无效"));
            }
        }
        let target = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            resolve_path_locked(&rt.persisted, handle, &input.path, true, true)?
        };

        if !matches!(input.expected_hash, ExpectedHash::Any) {
            let before = match fs::symlink_metadata(&target) {
                Ok(_) => {
                    let mut file = open_readonly_nofollow(&target)?;
                    if !file
                        .metadata()
                        .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?
                        .is_file()
                    {
                        return Err(WorkspaceServiceError::path_invalid("目标不是普通文件"));
                    }
                    Some(
                        sha256_reader(&mut file)
                            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?,
                    )
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(WorkspaceServiceError::io_failed(e.to_string())),
            };
            let matched = match (&input.expected_hash, before.as_deref()) {
                (ExpectedHash::MustNotExist, None) => true,
                (ExpectedHash::MustMatch(exp), Some(actual)) => exp == actual,
                _ => false,
            };
            if !matched {
                return Err(WorkspaceServiceError::conflict("文件已被其他操作修改"));
            }
        }

        if let Some(parent) = target.parent() {
            create_dir_all_0700(parent)
                .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        }
        let file_name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| WorkspaceServiceError::path_invalid("无效目标文件名"))?;
        let temp_path = target.with_file_name(format!("{file_name}.{}.tmp", Uuid::new_v4()));
        let write_res = (|| -> io::Result<()> {
            write_new_0600(&temp_path, input.content.as_bytes())?;
            fs::rename(&temp_path, &target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&temp_path);
            return Err(WorkspaceServiceError::io_failed(format!(
                "写入文件失败：{err}"
            )));
        }
        Ok(WorkspaceWriteResult {
            hash: sha256_bytes(input.content.as_bytes()),
        })
    }

    /// 17. `workspace.execute`
    pub async fn execute(
        &self,
        handle: &CanvasWorkspaceHandle,
        input: WorkspaceExecuteInput,
    ) -> Result<WorkspaceExecution, WorkspaceServiceError> {
        if input.operation_id.is_empty()
            || input.operation_id.contains('\0')
            || input.operation_id.encode_utf16().count() > 256
            || input.command.is_empty()
            || input.command.contains('\0')
            || input
                .args
                .as_ref()
                .is_some_and(|args| args.iter().any(|a| a.contains('\0')))
        {
            return Err(WorkspaceServiceError::conflict("命令或操作身份无效"));
        }

        let effective_args = input.args.unwrap_or_default();
        let effective_cwd = input
            .cwd
            .unwrap_or_else(|| format!("runs/{}", handle.run_key));
        let effective_shell = input.shell.unwrap_or(false);

        let lk = lease_key(handle);
        let execution_id = sha256_json(&[&lk, &input.operation_id]);
        let digest = sha256_json(&ExecuteDigestPayload {
            command: &input.command,
            args: &effective_args,
            cwd: &effective_cwd,
            shell: effective_shell,
        });

        let cwd = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            check_handle_locked(&rt.persisted, handle, false)?;
            if let Some(prior) = rt.persisted.executions.get(&execution_id) {
                if prior.digest != digest {
                    return Err(WorkspaceServiceError::conflict("同一操作身份对应不同命令"));
                }
                return Ok(prior.to_view());
            }
            let resolved_cwd =
                resolve_path_locked(&rt.persisted, handle, &effective_cwd, false, true)?;
            if !resolved_cwd.is_dir() {
                return Err(WorkspaceServiceError::path_invalid("工作目录不存在或不是目录"));
            }
            let now = now_iso8601();
            let rec = ExecutionRecord {
                execution_id: execution_id.clone(),
                request_id: handle.request_id.clone(),
                handle: handle.clone(),
                digest,
                status: ExecutionStatus::Queued,
                created_at: now.clone(),
                updated_at: now,
                exit_code: None,
                signal: None,
                error: None,
                cursor: 0,
                pid: None,
            };
            rt.persisted.executions.insert(execution_id.clone(), rec);
            persist_state(&self.inner.state_file, &rt.persisted)?;
            resolved_cwd
        };

        let mut cmd = build_isolated_command(&input.command, &effective_args, &cwd, effective_shell);
        let spawned = woohaa3_proc::ManagedProcess::spawn(&mut cmd, &self.inner.boot_id);

        let mut managed = match spawned {
            Ok(m) => m,
            Err(err) => {
                let err_msg = match &err {
                    woohaa3_proc::ProcError::Io(io_err)
                        if io_err.kind() == io::ErrorKind::NotFound =>
                    {
                        "runtime-missing".to_owned()
                    }
                    _ => err.to_string(),
                };
                let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
                let view = if let Some(rec) = rt.persisted.executions.get_mut(&execution_id) {
                    rec.status = ExecutionStatus::Failed;
                    rec.error = Some(err_msg);
                    rec.updated_at = now_iso8601();
                    rec.to_view()
                } else {
                    return Err(WorkspaceServiceError::io_failed("执行记录丢失"));
                };
                persist_state(&self.inner.state_file, &rt.persisted)?;
                return Ok(view);
            }
        };

        let identity = managed.identity().clone();
        #[cfg(windows)]
        let job = managed.job().cloned();

        let stdout = managed.child_mut().stdout.take();
        let stderr = managed.child_mut().stderr.take();
        let (done_tx, done_rx) = watch::channel(false);

        let persist_result = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some(rec) = rt.persisted.executions.get_mut(&execution_id) {
                rec.pid = Some(identity.pid);
                rec.status = ExecutionStatus::Running;
                rec.updated_at = now_iso8601();
            }
            rt.children.insert(
                execution_id.clone(),
                TrackedChild {
                    pgid: identity.pgid,
                    done_rx: done_rx.clone(),
                    #[cfg(windows)]
                    job,
                },
            );
            let res = persist_state(&self.inner.state_file, &rt.persisted);
            let view = rt
                .persisted
                .executions
                .get(&execution_id)
                .map(ExecutionRecord::to_view);
            (res, view)
        };

        let output_failed = Arc::new(AtomicBool::new(false));
        let stdout_handle = stdout.map(|pipe| {
            spawn_output_reader(
                Arc::clone(&self.inner),
                execution_id.clone(),
                identity.pgid,
                OutputStream::Stdout,
                pipe,
                Arc::clone(&output_failed),
            )
        });
        let stderr_handle = stderr.map(|pipe| {
            spawn_output_reader(
                Arc::clone(&self.inner),
                execution_id.clone(),
                identity.pgid,
                OutputStream::Stderr,
                pipe,
                Arc::clone(&output_failed),
            )
        });

        let inner_for_wait = Arc::clone(&self.inner);
        let exec_id_for_wait = execution_id.clone();
        let (mut child, _) = managed.into_parts();
        std::thread::spawn(move || {
            let wait_res = child.wait();
            // 立即清理可能继承了管道的后台孙进程，避免管道读取永久阻塞。
            let _ = force_kill_group(identity.pgid);

            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }

            let drained = wait_group_drained(identity.pgid, Duration::from_secs(2));
            let (exit_code, signal_name, wait_err) = match wait_res {
                Ok(status) => (status.code(), exit_status_signal(&status), None),
                Err(e) => (None, None, Some(e.to_string())),
            };

            {
                let mut rt = inner_for_wait
                    .runtime
                    .lock()
                    .expect("workspace mutex poisoned");
                if let Some(rec) = rt.persisted.executions.get_mut(&exec_id_for_wait) {
                    if let Some(werr) = wait_err {
                        if rec.error.is_none() {
                            rec.error = Some(werr);
                        }
                    }
                    let was_cancel = rec.status == ExecutionStatus::CancelRequested;
                    rec.exit_code = Some(exit_code);
                    rec.signal = Some(signal_name);
                    rec.updated_at = now_iso8601();

                    let mut final_status = if !drained {
                        rec.error = Some("仍有无法确认终态的子进程".to_owned());
                        ExecutionStatus::Unknown
                    } else if was_cancel {
                        ExecutionStatus::Failed
                    } else if rec.error.is_none() && exit_code == Some(0) {
                        ExecutionStatus::Exited
                    } else {
                        ExecutionStatus::Failed
                    };

                    rec.status = final_status;
                    if let Err(err) = persist_state(&inner_for_wait.state_file, &rt.persisted) {
                        final_status = ExecutionStatus::Unknown;
                        if let Some(rec) = rt.persisted.executions.get_mut(&exec_id_for_wait) {
                            rec.status = final_status;
                            rec.error = Some(format!("保存执行终态失败：{err}"));
                        }
                    }
                }
                rt.children.remove(&exec_id_for_wait);
            }

            let _ = done_tx.send(true);
            CanvasWorkspacesService::resume_migration_inner(&inner_for_wait);
        });

        match persist_result {
            (Ok(()), Some(view)) => Ok(view),
            (Err(err), _) => {
                {
                    let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
                    if let Some(rec) = rt.persisted.executions.get_mut(&execution_id) {
                        rec.error = Some(format!("保存启动状态失败：{err}"));
                    }
                }
                let _ = self.stop(handle, &execution_id).await;
                Err(err)
            }
            (Ok(()), None) => Err(WorkspaceServiceError::io_failed("执行记录丢失")),
        }
    }

    /// 18. `workspace.query`
    pub async fn query(
        &self,
        handle: &CanvasWorkspaceHandle,
        input: WorkspaceQueryInput,
    ) -> Result<WorkspaceQueryResult, WorkspaceServiceError> {
        let after = input.after.unwrap_or(0);
        if after > MAX_SAFE_INTEGER {
            return Err(WorkspaceServiceError::conflict("输出游标非法"));
        }
        let view = {
            let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            check_handle_locked(&rt.persisted, handle, true)?;
            let e = rt
                .persisted
                .executions
                .get(&input.execution_id)
                .ok_or_else(|| {
                    WorkspaceServiceError::execution_not_found("执行不存在或无权访问")
                })?;
            if lease_key(&e.handle) != lease_key(handle) {
                return Err(WorkspaceServiceError::execution_not_found(
                    "执行不存在或无权访问",
                ));
            }
            e.to_view()
        };

        let file_path = self
            .inner
            .events_dir
            .join(format!("{}.jsonl", view.execution_id));
        let mut events = Vec::new();
        if file_path.exists() {
            let file = File::open(&file_path)
                .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
            let reader = BufReader::new(file);
            for line_res in reader.lines() {
                let Ok(line) = line_res else {
                    break;
                };
                if line.is_empty() {
                    continue;
                }
                let Ok(event) = serde_json::from_str::<WorkspaceOutput>(&line) else {
                    // 崩溃可能留下半截尾行；立即停止，绝不伪造事件。
                    break;
                };
                if event.cursor > after {
                    events.push(event);
                }
                if events.len() >= MAX_QUERY_EVENTS {
                    break;
                }
            }
        }
        Ok(WorkspaceQueryResult {
            execution: view,
            events,
        })
    }

    /// 19. `workspace.stop`
    pub async fn stop(
        &self,
        handle: &CanvasWorkspaceHandle,
        execution_id: &str,
    ) -> Result<WorkspaceExecution, WorkspaceServiceError> {
        let _ = self
            .query(
                handle,
                WorkspaceQueryInput {
                    execution_id: execution_id.to_owned(),
                    after: None,
                },
            )
            .await?;

        enum StopAction {
            WaitInactive(Option<watch::Receiver<bool>>),
            ReturnImmediate(Result<WorkspaceExecution, WorkspaceServiceError>),
            KillAndWait(i32, watch::Receiver<bool>),
        }

        let action = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            let is_active = rt
                .persisted
                .executions
                .get(execution_id)
                .is_some_and(|e| e.status.is_active());
            let tracked = rt.children.get(execution_id).map(|c| (c.pgid, c.done_rx.clone()));

            if !is_active {
                StopAction::WaitInactive(tracked.map(|(_, rx)| rx))
            } else if let Some((pgid, rx)) = tracked {
                if let Some(rec) = rt.persisted.executions.get_mut(execution_id) {
                    rec.status = ExecutionStatus::CancelRequested;
                }
                if let Err(err) = persist_state(&self.inner.state_file, &rt.persisted) {
                    if let Some(rec) = rt.persisted.executions.get_mut(execution_id) {
                        rec.error = Some(format!("保存停止状态失败：{err}"));
                    }
                }
                StopAction::KillAndWait(pgid, rx)
            } else {
                // 重启后无受管子进程记录：绝不对未验证 PID 发信号。
                StopAction::ReturnImmediate(
                    rt.persisted
                        .executions
                        .get(execution_id)
                        .map(ExecutionRecord::to_view)
                        .ok_or_else(|| {
                            WorkspaceServiceError::execution_not_found("执行不存在或无权访问")
                        }),
                )
            }
        };

        match action {
            StopAction::ReturnImmediate(res) => return res,
            StopAction::WaitInactive(done_rx) => {
                if let Some(mut rx) = done_rx {
                    let _ = rx.wait_for(|&d| d).await;
                }
            }
            StopAction::KillAndWait(pgid_to_kill, mut done_rx) => {
                let _ = tokio::task::spawn_blocking(move || {
                    woohaa3_proc::terminate_process_group(pgid_to_kill, Duration::ZERO)
                })
                .await;
                let _ = done_rx.wait_for(|&d| d).await;
            }
        }

        let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
        rt.persisted
            .executions
            .get(execution_id)
            .map(ExecutionRecord::to_view)
            .ok_or_else(|| WorkspaceServiceError::execution_not_found("执行不存在或无权访问"))
    }

    /// 优雅关闭：标记 `stopped`，停止所有受管子进程并等待在途迁移任务结束。
    pub async fn close(&self) {
        let to_stop: Vec<(CanvasWorkspaceHandle, String)> = {
            let mut rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
            rt.stopped = true;
            rt.persisted
                .executions
                .values()
                .filter(|e| rt.children.contains_key(&e.execution_id))
                .map(|e| (e.handle.clone(), e.execution_id.clone()))
                .collect()
        };
        for (h, exec_id) in to_stop {
            let _ = self.stop(&h, &exec_id).await;
        }
        loop {
            let notified = self.inner.migration_done.notified();
            let running = {
                let rt = self.inner.runtime.lock().expect("workspace mutex poisoned");
                rt.migration_running
            };
            if !running {
                break;
            }
            notified.await;
        }
    }

    // -----------------------------------------------------------------------
    // 迁移调度与执行（staging + SHA-256 + 原子切根 + 源清理）
    // -----------------------------------------------------------------------

    fn resume_migration_inner(inner: &Arc<ServiceInner>) {
        enum Action {
            None,
            Cleanup(String),
            CopyAndSwitch(String),
        }

        let action = {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            if rt.stopped || rt.migration_running {
                Action::None
            } else if let Some(m) = current_migration(&rt.persisted).cloned() {
                if m.phase == MigrationPhase::Completed && m.cleanup_pending == Some(true) {
                    rt.migration_running = true;
                    Action::Cleanup(m.operation_id)
                } else if m.phase.is_active() && !is_busy(&rt) {
                    rt.migration_running = true;
                    Action::CopyAndSwitch(m.operation_id)
                } else {
                    Action::None
                }
            } else {
                Action::None
            }
        };

        match action {
            Action::None => {}
            Action::Cleanup(op_id) => {
                let inner_c = Arc::clone(inner);
                spawn_background(async move {
                    let inner_blocking = Arc::clone(&inner_c);
                    let _ = tokio::task::spawn_blocking(move || {
                        cleanup_source_blocking(&inner_blocking, &op_id);
                    })
                    .await;
                    finish_migration_task(&inner_c);
                });
            }
            Action::CopyAndSwitch(op_id) => {
                let inner_c = Arc::clone(inner);
                spawn_background(async move {
                    let inner_blocking = Arc::clone(&inner_c);
                    let _ = tokio::task::spawn_blocking(move || {
                        copy_and_switch_blocking(&inner_blocking, &op_id);
                    })
                    .await;
                    finish_migration_task(&inner_c);
                });
            }
        }
    }
}

fn finish_migration_task(inner: &Arc<ServiceInner>) {
    {
        let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
        rt.migration_running = false;
    }
    inner.migration_done.notify_waiters();
}

fn spawn_background<F>(fut: F)
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(fut);
            }
        });
    }
}

fn copy_and_switch_blocking(inner: &Arc<ServiceInner>, op_id: &str) {
    let (source_str, target_str, dir_keys) = {
        let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
        let stopped = rt.stopped;
        let Some(m) = rt.persisted.migrations.get_mut(op_id) else {
            return;
        };
        if m.phase == MigrationPhase::Cancelled || stopped {
            return;
        }
        m.phase = MigrationPhase::Copying;
        let src = m.source.clone();
        let tgt = m.target.clone();
        let keys: Vec<String> = rt.persisted.directories.keys().cloned().collect();
        if let Err(err) = persist_state(&inner.state_file, &rt.persisted) {
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                m.phase = MigrationPhase::Failed;
                m.error = Some(err.message);
            }
            let _ = persist_state(&inner.state_file, &rt.persisted);
            return;
        }
        (src, tgt, keys)
    };

    let source = PathBuf::from(&source_str);
    let target = PathBuf::from(&target_str);
    let staging = target.join(format!(
        ".woohaa-migrate-{}-{}",
        inner.installation,
        sha256_bytes(op_id.as_bytes())
    ));
    let marker_path = staging.join(".woohaa-migration.json");

    let is_owned = || -> bool {
        let Ok(meta) = fs::symlink_metadata(&staging) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        let Ok(raw) = fs::read_to_string(&marker_path) else {
            return false;
        };
        let Ok(v) = serde_json::from_str::<MigrationMarker>(&raw) else {
            return false;
        };
        v.installation == inner.installation && v.operation_id == op_id
    };

    let is_cancelled = || -> bool {
        let rt = inner.runtime.lock().expect("workspace mutex poisoned");
        rt.stopped
            || rt
                .persisted
                .migrations
                .get(op_id)
                .is_some_and(|m| m.phase == MigrationPhase::Cancelled)
    };

    let mut created = false;
    let outcome: Result<(), WorkspaceServiceError> = (|| {
        create_dir_all_0700(&target)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        if canonicalize_clean(&target).ok().as_deref() != Some(target.as_path()) {
            return Err(WorkspaceServiceError::path_invalid(
                "目标位置在迁移期间发生变化",
            ));
        }
        for key in &dir_keys {
            if fs::symlink_metadata(target.join(key)).is_ok() {
                return Err(WorkspaceServiceError::conflict("目标已有冲突画布目录"));
            }
        }
        if fs::symlink_metadata(&staging).is_ok() {
            if !is_owned() {
                return Err(WorkspaceServiceError::conflict(
                    "目标含归属不明的迁移暂存目录，已保留",
                ));
            }
            fs::remove_dir_all(&staging)
                .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        }
        create_dir_0700(&staging).map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        let marker = MigrationMarker {
            installation: inner.installation.clone(),
            operation_id: op_id.to_owned(),
        };
        let marker_bytes = serde_json::to_vec(&marker)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        write_new_0600(&marker_path, &marker_bytes)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        created = true;

        let before = inventory_sync(&source, &dir_keys)?;
        {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            rt.persisted.plans.insert(
                op_id.to_owned(),
                MigrationPlan {
                    inventory: before.clone(),
                    published: Vec::new(),
                    identities: BTreeMap::new(),
                },
            );
            persist_state(&inner.state_file, &rt.persisted)?;
        }

        for key in &dir_keys {
            if is_cancelled() {
                return Ok(());
            }
            copy_dir_strict(&source.join(key), &staging.join(key))?;
        }
        if is_cancelled() {
            return Ok(());
        }

        {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            let stopped = rt.stopped;
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                if m.phase == MigrationPhase::Cancelled || stopped {
                    return Ok(());
                }
                m.phase = MigrationPhase::Verifying;
            }
            persist_state(&inner.state_file, &rt.persisted)?;
        }

        let copied = inventory_sync(&staging, &dir_keys)?;
        let after = inventory_sync(&source, &dir_keys)?;
        if before != copied || before != after {
            return Err(WorkspaceServiceError::conflict(
                "复制校验失败或源文件被外部修改",
            ));
        }
        if is_cancelled() {
            return Ok(());
        }

        flush_tree(&staging)?;

        {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            let stopped = rt.stopped;
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                if m.phase == MigrationPhase::Cancelled || stopped {
                    return Ok(());
                }
                m.phase = MigrationPhase::Switching;
            }
            persist_state(&inner.state_file, &rt.persisted)?;
        }

        for key in &dir_keys {
            let dst = target.join(key);
            if fs::symlink_metadata(&dst).is_ok() {
                return Err(WorkspaceServiceError::conflict("目标目录在迁移时出现冲突"));
            }
            let src_staged = staging.join(key);
            let meta = fs::symlink_metadata(&src_staged)
                .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
            let id = file_identity(&meta);
            {
                let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
                if let Some(plan) = rt.persisted.plans.get_mut(op_id) {
                    plan.identities.insert(key.clone(), id);
                    plan.published.push(key.clone());
                }
                persist_state(&inner.state_file, &rt.persisted)?;
            }
            fs::rename(&src_staged, &dst)
                .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        }

        flush_directory(&staging)?;
        flush_directory(&target)?;
        if let Some(parent) = target.parent() {
            flush_directory(parent)?;
        }

        {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            let old_root = rt.persisted.root_path.clone();
            let old_rev = rt.persisted.root_revision;
            let old_gen = rt.persisted.generation;

            rt.persisted.root_path = target_str.clone();
            rt.persisted.root_revision += 1;
            rt.persisted.generation += 1;
            let expected_new_rev = rt.persisted.root_revision;
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                m.phase = MigrationPhase::Completed;
                m.cleanup_pending = Some(true);
            }
            if let Err(err) = persist_state(&inner.state_file, &rt.persisted) {
                let committed_on_disk = fs::read_to_string(&inner.state_file)
                    .ok()
                    .and_then(|s| serde_json::from_str::<PersistedState>(&s).ok())
                    .is_some_and(|disk| {
                        disk.root_path == target_str && disk.root_revision == expected_new_rev
                    });
                if !committed_on_disk {
                    rt.persisted.root_path = old_root;
                    rt.persisted.root_revision = old_rev;
                    rt.persisted.generation = old_gen;
                    if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                        m.phase = MigrationPhase::Switching;
                        m.cleanup_pending = None;
                    }
                    return Err(err);
                }
            }
        }

        cleanup_source_blocking(inner, op_id);
        Ok(())
    })();

    if let Err(err) = outcome {
        let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
        if rt.persisted.root_path != target_str {
            let rollback_err = rollback_published_locked(&mut rt.persisted, op_id).err();
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                if let Some(rerr) = rollback_err {
                    m.error = Some(rerr.message);
                }
                m.phase = MigrationPhase::Failed;
                if m.error.is_none() {
                    m.error = Some(err.message);
                }
            }
        } else if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
            if m.error.is_none() {
                m.error = Some(err.message);
            }
        }
        let _ = persist_state(&inner.state_file, &rt.persisted);
    }

    if created && is_owned() {
        let _ = fs::remove_dir_all(&staging);
    }

    let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
    if rt.stopped {
        if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
            if m.phase.is_active() {
                m.phase = MigrationPhase::WaitingForIdle;
                let _ = persist_state(&inner.state_file, &rt.persisted);
            }
        }
    }
}

fn cleanup_source_blocking(inner: &Arc<ServiceInner>, op_id: &str) {
    let (source_str, dir_keys, plan_opt) = {
        let rt = inner.runtime.lock().expect("workspace mutex poisoned");
        let Some(m) = rt.persisted.migrations.get(op_id) else {
            return;
        };
        (
            m.source.clone(),
            rt.persisted.directories.keys().cloned().collect::<Vec<_>>(),
            rt.persisted.plans.get(op_id).cloned(),
        )
    };

    let Some(plan) = plan_opt else {
        let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
        if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
            m.error = Some("缺少清理校验记录，保留旧副本".to_owned());
        }
        let _ = persist_state(&inner.state_file, &rt.persisted);
        return;
    };

    let source = PathBuf::from(&source_str);
    for key in &dir_keys {
        let src_dir = source.join(key);
        if fs::symlink_metadata(&src_dir).is_err() {
            continue;
        }
        let expected = filter_inventory_for_key(&plan.inventory, key);
        let actual = match inventory_sync(&source, std::slice::from_ref(key)) {
            Ok(inv) => inv,
            Err(err) => {
                let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
                if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                    m.error = Some(err.message);
                }
                let _ = persist_state(&inner.state_file, &rt.persisted);
                return;
            }
        };
        if actual != expected {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                m.error = Some("旧副本被外部修改，已保留；当前生效位置仍为新目录".to_owned());
            }
            let _ = persist_state(&inner.state_file, &rt.persisted);
            return;
        }
        if let Err(err) = fs::remove_dir_all(&src_dir) {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
                m.error = Some(err.to_string());
            }
            let _ = persist_state(&inner.state_file, &rt.persisted);
            return;
        }
    }

    let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
    if let Some(m) = rt.persisted.migrations.get_mut(op_id) {
        m.cleanup_pending = Some(false);
        m.error = None;
    }
    let _ = persist_state(&inner.state_file, &rt.persisted);
}

fn recover_migration_state(state: &mut PersistedState) {
    let Some(op_id) = state.migration_id.clone() else {
        return;
    };
    let Some(m) = state.migrations.get(&op_id).cloned() else {
        return;
    };
    if !m.phase.is_active() {
        return;
    }
    if state.root_path == m.target {
        if let Some(m) = state.migrations.get_mut(&op_id) {
            m.phase = MigrationPhase::Completed;
            m.cleanup_pending = Some(true);
        }
        return;
    }
    if matches!(
        m.phase,
        MigrationPhase::Copying
            | MigrationPhase::Verifying
            | MigrationPhase::Switching
            | MigrationPhase::Recovering
    ) {
        match rollback_published_locked(state, &op_id) {
            Ok(()) => {
                if let Some(m) = state.migrations.get_mut(&op_id) {
                    m.phase = MigrationPhase::WaitingForIdle;
                }
            }
            Err(err) => {
                if let Some(m) = state.migrations.get_mut(&op_id) {
                    m.phase = MigrationPhase::Failed;
                    m.error = Some(err.message);
                }
            }
        }
    }
}

fn rollback_published_locked(
    state: &mut PersistedState,
    op_id: &str,
) -> Result<(), WorkspaceServiceError> {
    let Some(m) = state.migrations.get(op_id).cloned() else {
        return Ok(());
    };
    let Some(plan) = state.plans.get(op_id).cloned() else {
        return Ok(());
    };
    let target_root = PathBuf::from(&m.target);
    for key in &plan.published {
        let target_dir = target_root.join(key);
        let meta = match fs::symlink_metadata(&target_dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(WorkspaceServiceError::io_failed(e.to_string())),
        };
        let actual_id = file_identity(&meta);
        let recorded_id = plan.identities.get(key).copied();
        if recorded_id != Some(actual_id) || meta.file_type().is_symlink() {
            return Err(WorkspaceServiceError::conflict(
                "目标副本归属无法证明；保留源目录与冲突目录",
            ));
        }
        let expected = filter_inventory_for_key(&plan.inventory, key);
        let actual = inventory_sync(&target_root, std::slice::from_ref(key))?;
        if actual != expected {
            return Err(WorkspaceServiceError::conflict(
                "未提交的目标副本已被外部修改；源位置保留，请处理冲突后重试",
            ));
        }
        fs::remove_dir_all(&target_dir)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    }
    if let Some(plan_mut) = state.plans.get_mut(op_id) {
        plan_mut.published.clear();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 子进程输出读取与进程组清理辅助
// ---------------------------------------------------------------------------

fn build_isolated_command(
    command: &str,
    args: &[String],
    cwd: &Path,
    shell: bool,
) -> Command {
    let mut cmd = if shell {
        #[cfg(windows)]
        {
            let joined = if args.is_empty() {
                command.to_owned()
            } else {
                std::iter::once(command)
                    .chain(args.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let mut c = Command::new("cmd.exe");
            c.args(["/d", "/s", "/c", &joined]);
            c
        }
        #[cfg(not(windows))]
        {
            let joined = if args.is_empty() {
                command.to_owned()
            } else {
                std::iter::once(command)
                    .chain(args.iter().map(String::as_str))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            let mut c = Command::new("/bin/sh");
            c.args(["-c", &joined]);
            c
        }
    } else {
        let mut c = Command::new(command);
        c.args(args);
        c
    };

    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();

    for key in ENV_WHITELIST {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

fn spawn_output_reader<R: Read + Send + 'static>(
    inner: Arc<ServiceInner>,
    execution_id: String,
    pgid: i32,
    stream: OutputStream,
    mut pipe: R,
    output_failed: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let mut buf = [0u8; 8192];
        let mut decoder = Utf8StreamDecoder::default();
        loop {
            match pipe.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let text = decoder.push(&buf[..n]);
                    if !text.is_empty() {
                        append_output_chunk(
                            &inner,
                            &execution_id,
                            pgid,
                            stream,
                            text,
                            &output_failed,
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        let trailing = decoder.finish();
        if !trailing.is_empty() {
            append_output_chunk(
                &inner,
                &execution_id,
                pgid,
                stream,
                trailing,
                &output_failed,
            );
        }
    })
}

fn append_output_chunk(
    inner: &Arc<ServiceInner>,
    execution_id: &str,
    pgid: i32,
    stream: OutputStream,
    text: String,
    output_failed: &AtomicBool,
) {
    if text.is_empty() || output_failed.load(Ordering::SeqCst) {
        return;
    }
    let write_res: Result<(), String> = (|| {
        let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
        let Some(rec) = rt.persisted.executions.get_mut(execution_id) else {
            return Ok(());
        };
        let next_cursor = rec.cursor + 1;
        let event = WorkspaceOutput {
            cursor: next_cursor,
            stream,
            text,
        };
        let line = serde_json::to_string(&event).map_err(|e| e.to_string())?;
        let file_path = inner.events_dir.join(format!("{execution_id}.jsonl"));
        append_line_0600_fsync(&file_path, &line).map_err(|e| e.to_string())?;
        rec.cursor = next_cursor;
        persist_state(&inner.state_file, &rt.persisted).map_err(|e| e.to_string())?;
        Ok(())
    })();

    if let Err(err) = write_res {
        output_failed.store(true, Ordering::SeqCst);
        {
            let mut rt = inner.runtime.lock().expect("workspace mutex poisoned");
            if let Some(rec) = rt.persisted.executions.get_mut(execution_id) {
                rec.error = Some(format!("保存执行输出失败：{err}"));
            }
        }
        let _ = force_kill_group(pgid);
    }
}

fn force_kill_group(pgid: i32) -> Result<(), woohaa3_proc::ProcError> {
    if pgid <= 0 {
        return Ok(());
    }
    #[cfg(unix)]
    {
        let ret = unsafe { libc::kill(-(pgid as libc::pid_t), libc::SIGKILL) };
        if ret == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(woohaa3_proc::ProcError::Signal {
            signal: libc::SIGKILL,
            pgid,
            source: err,
        })
    }
    #[cfg(not(unix))]
    {
        match woohaa3_proc::terminate_process_group(pgid, Duration::ZERO) {
            Ok(_) | Err(woohaa3_proc::ProcError::GroupNotFound(_)) => Ok(()),
            Err(e) => Err(e),
        }
    }
}

fn wait_group_drained(pgid: i32, timeout: Duration) -> bool {
    if pgid <= 0 {
        return true;
    }
    let deadline = Instant::now() + timeout;
    loop {
        if !woohaa3_proc::process_group_has_live_members(pgid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
fn exit_status_signal(status: &std::process::ExitStatus) -> Option<String> {
    use std::os::unix::process::ExitStatusExt;
    status.signal().map(|sig| match sig {
        libc::SIGHUP => "SIGHUP".to_owned(),
        libc::SIGINT => "SIGINT".to_owned(),
        libc::SIGQUIT => "SIGQUIT".to_owned(),
        libc::SIGABRT => "SIGABRT".to_owned(),
        libc::SIGKILL => "SIGKILL".to_owned(),
        libc::SIGSEGV => "SIGSEGV".to_owned(),
        libc::SIGPIPE => "SIGPIPE".to_owned(),
        libc::SIGTERM => "SIGTERM".to_owned(),
        other => format!("SIG{other}"),
    })
}

#[cfg(not(unix))]
fn exit_status_signal(_status: &std::process::ExitStatus) -> Option<String> {
    None
}

/// 增量 UTF-8 解码器（等价 Node.js `StringDecoder("utf8")`），避免多字节字符跨块截断。
#[derive(Default)]
struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    fn push(&mut self, chunk: &[u8]) -> String {
        self.pending.extend_from_slice(chunk);
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        out.push_str(
                            std::str::from_utf8(&self.pending[..valid_up_to])
                                .expect("validated UTF-8 prefix"),
                        );
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid_up_to + invalid_len);
                        }
                        None => {
                            // 尾部是不完整的多字节序列，保留到下一个 chunk。
                            self.pending.drain(..valid_up_to);
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    fn finish(&mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let s = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        s
    }
}

// ---------------------------------------------------------------------------
// 校验、路径解析与持久化辅助
// ---------------------------------------------------------------------------

fn validate_persisted_value(val: &Value, installation: &str) -> Result<(), WorkspaceServiceError> {
    let fail = || WorkspaceServiceError::unavailable("工作目录持久状态损坏，保留原文件等待恢复");
    let obj = val.as_object().ok_or_else(fail)?;
    if strict_safe_u64(obj.get("version").ok_or_else(fail)?) != Some(1) {
        return Err(fail());
    }
    let root_path = obj.get("rootPath").and_then(Value::as_str).ok_or_else(fail)?;
    if root_path.contains('\0') || !Path::new(root_path).is_absolute() {
        return Err(fail());
    }
    if strict_safe_u64(obj.get("rootRevision").ok_or_else(fail)?).unwrap_or(0) < 1 {
        return Err(fail());
    }
    if strict_safe_u64(obj.get("generation").ok_or_else(fail)?).unwrap_or(0) < 1 {
        return Err(fail());
    }
    let directories = obj
        .get("directories")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    let leases = obj
        .get("leases")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    let executions = obj
        .get("executions")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;
    let migrations = obj
        .get("migrations")
        .and_then(Value::as_object)
        .ok_or_else(fail)?;

    let identity_ok = |h: &CanvasWorkspaceHandle| -> bool {
        is_hex64(&h.directory_key)
            && h.directory_key == directory_key_parts(installation, &h.owner, &h.canvas_id)
            && h.run_key == run_key_parts(&h.owner, &h.request_id)
    };

    for (dir_key, entry) in directories {
        let eobj = entry.as_object().ok_or_else(fail)?;
        let owner = eobj.get("owner").and_then(Value::as_str).ok_or_else(fail)?;
        let canvas_id = eobj
            .get("canvasId")
            .and_then(Value::as_str)
            .ok_or_else(fail)?;
        if !is_hex64(dir_key) || *dir_key != directory_key_parts(installation, owner, canvas_id) {
            return Err(fail());
        }
    }

    for (lk, entry) in leases {
        let lobj = entry.as_object().ok_or_else(fail)?;
        let handle =
            decode_canvas_workspace_handle(lobj.get("handle").ok_or_else(fail)?).ok_or_else(fail)?;
        if !identity_ok(&handle) || *lk != lease_key(&handle) {
            return Err(fail());
        }
        let status = lobj.get("status").and_then(Value::as_str).ok_or_else(fail)?;
        if !matches!(status, "active" | "terminal" | "unknown" | "cancelled") {
            return Err(fail());
        }
        if let Some(hr) = lobj.get("harnessRunning") {
            if !hr.is_boolean() {
                return Err(fail());
            }
        }
    }

    for (exec_id, entry) in executions {
        let eobj = entry.as_object().ok_or_else(fail)?;
        if !is_hex64(exec_id) {
            return Err(fail());
        }
        if eobj.get("executionId").and_then(Value::as_str) != Some(exec_id.as_str()) {
            return Err(fail());
        }
        let digest = eobj.get("digest").and_then(Value::as_str).ok_or_else(fail)?;
        if !is_hex64(digest) {
            return Err(fail());
        }
        let handle =
            decode_canvas_workspace_handle(eobj.get("handle").ok_or_else(fail)?).ok_or_else(fail)?;
        if !identity_ok(&handle) {
            return Err(fail());
        }
        if eobj.get("requestId").and_then(Value::as_str) != Some(handle.request_id.as_str()) {
            return Err(fail());
        }
        let status = eobj.get("status").and_then(Value::as_str).ok_or_else(fail)?;
        if !matches!(
            status,
            "queued" | "running" | "cancel-requested" | "exited" | "failed" | "interrupted" | "unknown"
        ) {
            return Err(fail());
        }
        if strict_safe_u64(eobj.get("cursor").ok_or_else(fail)?).is_none() {
            return Err(fail());
        }
    }

    for (op_id, entry) in migrations {
        let mobj = entry.as_object().ok_or_else(fail)?;
        if mobj.get("operationId").and_then(Value::as_str) != Some(op_id.as_str()) {
            return Err(fail());
        }
        let source = mobj.get("source").and_then(Value::as_str).ok_or_else(fail)?;
        let target = mobj.get("target").and_then(Value::as_str).ok_or_else(fail)?;
        if source.contains('\0')
            || target.contains('\0')
            || !Path::new(source).is_absolute()
            || !Path::new(target).is_absolute()
        {
            return Err(fail());
        }
        let phase = mobj.get("phase").and_then(Value::as_str).ok_or_else(fail)?;
        if !matches!(
            phase,
            "validating"
                | "waiting-for-idle"
                | "copying"
                | "verifying"
                | "switching"
                | "completed"
                | "failed"
                | "recovering"
                | "cancelled"
        ) {
            return Err(fail());
        }
        if strict_safe_u64(mobj.get("expectedRootRevision").ok_or_else(fail)?).unwrap_or(0) < 1 {
            return Err(fail());
        }
    }

    if let Some(mid) = obj.get("migrationId") {
        let mid_str = mid.as_str().ok_or_else(fail)?;
        if !migrations.contains_key(mid_str) {
            return Err(fail());
        }
    }

    if let Some(plans_val) = obj.get("plans") {
        let plans = plans_val.as_object().ok_or_else(fail)?;
        for (op_id, pval) in plans {
            if !migrations.contains_key(op_id) {
                return Err(fail());
            }
            let pobj = pval.as_object().ok_or_else(fail)?;
            let inv = pobj
                .get("inventory")
                .and_then(Value::as_object)
                .ok_or_else(fail)?;
            let published = pobj
                .get("published")
                .and_then(Value::as_array)
                .ok_or_else(fail)?;
            for item in published {
                let k = item.as_str().ok_or_else(fail)?;
                if !is_hex64(k) || !directories.contains_key(k) {
                    return Err(fail());
                }
            }
            for (rel, digest_val) in inv {
                let digest = digest_val.as_str().ok_or_else(fail)?;
                if Path::new(rel).is_absolute()
                    || rel.contains('\0')
                    || rel.split(['/', '\\']).any(|seg| seg == "..")
                    || (digest != "directory" && !is_hex64(digest))
                {
                    return Err(fail());
                }
            }
            if let Some(ids_val) = pobj.get("identities") {
                let ids = ids_val.as_object().ok_or_else(fail)?;
                for (dk, id_val) in ids {
                    let id_obj = id_val.as_object().ok_or_else(fail)?;
                    if !is_hex64(dk)
                        || id_obj.get("dev").and_then(Value::as_u64).is_none()
                        || id_obj.get("ino").and_then(Value::as_u64).is_none()
                    {
                        return Err(fail());
                    }
                }
            }
        }
    }

    Ok(())
}

fn check_handle_locked(
    state: &PersistedState,
    h: &CanvasWorkspaceHandle,
    allow_terminal: bool,
) -> Result<(), WorkspaceServiceError> {
    if !validate_handle_struct(h) {
        return Err(WorkspaceServiceError::forbidden("工作目录授权格式无效"));
    }
    let lk = lease_key(h);
    let lease = state
        .leases
        .get(&lk)
        .ok_or_else(|| WorkspaceServiceError::forbidden("工作目录授权不匹配"))?;
    if lease.handle != *h {
        return Err(WorkspaceServiceError::forbidden("工作目录授权不匹配"));
    }
    if h.generation != state.generation {
        return Err(WorkspaceServiceError::stale("工作目录位置已改变"));
    }
    if !allow_terminal && lease.status != LeaseStatus::Active {
        return Err(WorkspaceServiceError::forbidden("回合工作目录授权已结束"));
    }
    let root = Path::new(&state.root_path);
    if !root.exists() || canonicalize_clean(root).ok().as_deref() != Some(root) {
        return Err(WorkspaceServiceError::unavailable(
            "工作目录位置不可用或已变更",
        ));
    }
    let base = canvas_directory(state, h);
    let meta = fs::symlink_metadata(&base)
        .map_err(|_| WorkspaceServiceError::path_invalid("画布目录已被替换或指向链接"))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || canonicalize_clean(&base).ok().as_deref() != Some(base.as_path())
    {
        return Err(WorkspaceServiceError::path_invalid(
            "画布目录已被替换或指向链接",
        ));
    }
    Ok(())
}

fn resolve_path_locked(
    state: &PersistedState,
    h: &CanvasWorkspaceHandle,
    relative: &str,
    missing: bool,
    authorized: bool,
) -> Result<PathBuf, WorkspaceServiceError> {
    if authorized {
        check_handle_locked(state, h, false)?;
    }
    if relative.contains('\0')
        || Path::new(relative).is_absolute()
        || relative.starts_with('/')
        || has_windows_drive_prefix(relative)
        || relative.contains('\\')
        || relative.contains(':')
    {
        return Err(WorkspaceServiceError::path_invalid("需要画布内相对路径"));
    }

    let parts: Vec<&str> = relative.split('/').filter(|p| !p.is_empty()).collect();
    if parts.iter().any(|p| *p == ".." || p.starts_with(".woohaa")) {
        return Err(WorkspaceServiceError::path_invalid("路径不在可用工作目录内"));
    }

    let base = canvas_directory(state, h);
    let mut target = base.clone();
    for part in &parts {
        if *part != "." {
            target.push(part);
        }
    }
    if !path_inside(&base, &target) {
        return Err(WorkspaceServiceError::path_invalid("路径超出画布目录"));
    }

    let mut current = base.clone();
    for part in &parts {
        if *part == "." {
            continue;
        }
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (!meta.is_dir() && !meta.is_file())
                    || canonicalize_clean(&current)
                        .map(|real| !path_inside(&base, &real))
                        .unwrap_or(true)
                {
                    return Err(WorkspaceServiceError::path_invalid(
                        "不允许链接或特殊文件路径",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if missing {
                    continue;
                }
                return Err(WorkspaceServiceError::io_failed(format!("路径不存在：{e}")));
            }
            Err(e) => return Err(WorkspaceServiceError::io_failed(e.to_string())),
        }
    }

    Ok(target)
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

fn current_migration(state: &PersistedState) -> Option<&WorkspaceMigration> {
    state
        .migration_id
        .as_deref()
        .and_then(|id| state.migrations.get(id))
}

fn active_migration(state: &PersistedState) -> Option<&WorkspaceMigration> {
    current_migration(state).filter(|m| m.phase.is_active())
}

fn is_busy(rt: &RuntimeState) -> bool {
    !rt.harnesses.is_empty()
        || rt.persisted.leases.values().any(|l| {
            l.harness_running || matches!(l.status, LeaseStatus::Active | LeaseStatus::Unknown)
        })
        || rt.persisted.executions.values().any(|e| e.status.is_active())
}

fn canvas_directory(state: &PersistedState, h: &CanvasWorkspaceHandle) -> PathBuf {
    Path::new(&state.root_path).join(&h.directory_key)
}

fn directory_key_parts(installation: &str, owner: &str, canvas_id: &str) -> String {
    sha256_json(&[installation, owner, canvas_id])
}

fn run_key_parts(owner: &str, request_id: &str) -> String {
    sha256_json(&[owner, request_id])
}

fn lease_key_parts(owner: &str, canvas_id: &str, request_id: &str) -> String {
    sha256_json(&[owner, canvas_id, request_id])
}

fn lease_key(h: &CanvasWorkspaceHandle) -> String {
    lease_key_parts(&h.owner, &h.canvas_id, &h.request_id)
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_lower(&hasher.finalize())
}

fn sha256_json<T: Serialize + ?Sized>(val: &T) -> String {
    let json = serde_json::to_string(val).expect("serializing primitive JSON never fails");
    sha256_bytes(json.as_bytes())
}

fn sha256_reader<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_lower(&hasher.finalize()))
}

fn hex_lower(bytes: &[u8]) -> String {
    const TABLE: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(TABLE[(b >> 4) as usize] as char);
        out.push(TABLE[(b & 0x0f) as usize] as char);
    }
    out
}

fn posix_join(base: &str, name: &str) -> String {
    let mut segs: Vec<&str> = base
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    segs.push(name);
    segs.join("/")
}

fn path_inside(root: &Path, target: &Path) -> bool {
    target == root || target.starts_with(root)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn resolve_canonical_target(target: &Path) -> Result<PathBuf, WorkspaceServiceError> {
    let normalized = lexical_normalize(target);
    let mut ancestor = normalized.clone();
    let mut tail_parts = Vec::new();
    while !ancestor.exists() {
        let Some(name) = ancestor.file_name() else {
            return Err(WorkspaceServiceError::path_invalid("无法解析目标目录"));
        };
        tail_parts.push(name.to_os_string());
        let Some(parent) = ancestor.parent() else {
            return Err(WorkspaceServiceError::path_invalid("无法解析目标目录"));
        };
        if parent == ancestor {
            return Err(WorkspaceServiceError::path_invalid("无法解析目标目录"));
        }
        ancestor = parent.to_path_buf();
    }
    let mut real = canonicalize_clean(&ancestor)
        .map_err(|_| WorkspaceServiceError::path_invalid("无法解析目标目录"))?;
    for part in tail_parts.into_iter().rev() {
        real.push(part);
    }
    Ok(real)
}

fn ensure_not_protected(
    candidate: &Path,
    options: &CanvasWorkspacesOptions,
) -> Result<(), WorkspaceServiceError> {
    let cand_norm = if candidate.exists() {
        canonicalize_clean(candidate).unwrap_or_else(|_| lexical_normalize(candidate))
    } else {
        resolve_canonical_target(candidate).unwrap_or_else(|_| lexical_normalize(candidate))
    };

    for protected in std::iter::once(&options.state_dir).chain(options.protected_paths.iter()) {
        let resolved = if protected.exists() {
            canonicalize_clean(protected).unwrap_or_else(|_| lexical_normalize(protected))
        } else {
            lexical_normalize(protected)
        };
        if path_inside(&resolved, &cand_norm) || path_inside(&cand_norm, &resolved) {
            return Err(WorkspaceServiceError::path_invalid(
                "目标位置与应用运行数据重叠",
            ));
        }
    }
    Ok(())
}

fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    let real = fs::canonicalize(path)?;
    #[cfg(windows)]
    {
        if let Some(s) = real.to_str() {
            if let Some(stripped) = s.strip_prefix(r"\\?\") {
                return Ok(PathBuf::from(stripped));
            }
        }
    }
    Ok(real)
}

fn path_to_string(path: &Path) -> Result<String, WorkspaceServiceError> {
    path.to_str()
        .map(ToOwned::to_owned)
        .ok_or_else(|| WorkspaceServiceError::path_invalid("路径包含非 UTF-8 字符"))
}

fn filter_inventory_for_key(
    inventory: &BTreeMap<String, String>,
    key: &str,
) -> BTreeMap<String, String> {
    let dir_entry = format!("{key}/");
    inventory
        .iter()
        .filter(|(p, _)| *p == &dir_entry || p.starts_with(&dir_entry))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn inventory_sync(
    root: &Path,
    keys: &[String],
) -> Result<BTreeMap<String, String>, WorkspaceServiceError> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|_| WorkspaceServiceError::path_invalid("迁移目录已被替换为链接"))?;
    if root_meta.file_type().is_symlink()
        || canonicalize_clean(root).ok().as_deref() != Some(root)
    {
        return Err(WorkspaceServiceError::path_invalid("迁移目录已被替换为链接"));
    }

    let mut output = BTreeMap::new();
    let mut sorted_keys = keys.to_vec();
    sorted_keys.sort();
    for key in sorted_keys {
        walk_inventory(root, &key, &mut output)?;
    }
    Ok(output)
}

fn walk_inventory(
    root: &Path,
    relative: &str,
    output: &mut BTreeMap<String, String>,
) -> Result<(), WorkspaceServiceError> {
    let full = root.join(relative);
    let meta = fs::symlink_metadata(&full)
        .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    if meta.file_type().is_symlink() || (!meta.is_file() && !meta.is_dir()) {
        return Err(WorkspaceServiceError::path_invalid(
            "受管目录包含链接或特殊文件，迁移已停止",
        ));
    }
    if meta.is_file() {
        let mut f = open_readonly_nofollow(&full)?;
        let digest = sha256_reader(&mut f)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        output.insert(relative.to_owned(), digest);
    } else {
        output.insert(format!("{relative}/"), "directory".to_owned());
        let mut names = Vec::new();
        for entry in fs::read_dir(&full)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?
        {
            let entry = entry.map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| WorkspaceServiceError::path_invalid("文件名包含非 UTF-8 字符"))?;
            names.push(name);
        }
        names.sort();
        for name in names {
            let child_rel = format!("{relative}/{name}");
            walk_inventory(root, &child_rel, output)?;
        }
    }
    Ok(())
}

fn copy_dir_strict(src: &Path, dst: &Path) -> Result<(), WorkspaceServiceError> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
        return Err(WorkspaceServiceError::path_invalid(
            "受管目录包含链接或特殊文件，迁移已停止",
        ));
    }
    if meta.is_dir() {
        create_dir_0700(dst).map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        for entry in fs::read_dir(src)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?
        {
            let entry = entry.map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
            let name = entry.file_name();
            copy_dir_strict(&src.join(&name), &dst.join(&name))?;
        }
    } else {
        let mut reader = open_readonly_nofollow(src)?;
        let mut writer = open_create_new_0600(dst)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        io::copy(&mut reader, &mut writer)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    }
    Ok(())
}

fn flush_tree(root: &Path) -> Result<(), WorkspaceServiceError> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    if meta.file_type().is_symlink() || (!meta.is_dir() && !meta.is_file()) {
        return Err(WorkspaceServiceError::path_invalid(
            "暂存目录包含链接或特殊文件",
        ));
    }
    if meta.is_dir() {
        for entry in fs::read_dir(root)
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?
        {
            let entry = entry.map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
            flush_tree(&entry.path())?;
        }
    }
    if meta.is_file() || cfg!(not(windows)) {
        let f = File::open(root).map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        f.sync_all()
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    }
    Ok(())
}

fn flush_directory(root: &Path) -> Result<(), WorkspaceServiceError> {
    #[cfg(not(windows))]
    {
        let f = File::open(root).map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
        f.sync_all()
            .map_err(|e| WorkspaceServiceError::io_failed(e.to_string()))?;
    }
    #[cfg(windows)]
    {
        let _ = root;
    }
    Ok(())
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity { dev: 0, ino: 0 }
}

fn persist_state(state_file: &Path, state: &PersistedState) -> Result<(), WorkspaceServiceError> {
    let bytes = serde_json::to_vec(state)
        .map_err(|e| WorkspaceServiceError::io_failed(format!("序列化状态失败：{e}")))?;
    let file_name = state_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("canvas-workspaces.json");
    let temp = state_file.with_file_name(format!("{file_name}.{}.tmp", Uuid::new_v4()));
    let res = (|| -> io::Result<()> {
        let mut f = open_create_new_0600(&temp)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&temp, state_file)?;
        #[cfg(not(windows))]
        if let Some(parent) = state_file.parent() {
            let dir = File::open(parent)?;
            dir.sync_all()?;
        }
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&temp);
        return Err(WorkspaceServiceError::io_failed(format!(
            "持久化工作目录状态失败：{err}"
        )));
    }
    Ok(())
}

fn open_readonly_nofollow(path: &Path) -> Result<File, WorkspaceServiceError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return WorkspaceServiceError::path_invalid("不允许链接或特殊文件路径");
        }
        WorkspaceServiceError::io_failed(e.to_string())
    })
}

fn open_create_new_0600(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_new_0600(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = open_create_new_0600(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

fn append_line_0600_fsync(path: &Path, line: &str) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(line.as_bytes())?;
    f.write_all(b"\n")?;
    f.sync_all()
}

fn create_dir_0700(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn create_dir_all_0700(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

/// 生成 UTC ISO-8601 时间戳（`YYYY-MM-DDTHH:MM:SS.mmmZ`）。
fn now_iso8601() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant 的无溢出公历日期换算（`days` 为自 1970-01-01 起的 UTC 天数）。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

/// 供测试或外部调用方做严格参数对象字段白名单校验时复用。
pub fn validate_allowed_fields<'a>(
    value: &'a Value,
    allowed: &[&str],
) -> Result<&'a Map<String, Value>, WorkspaceServiceError> {
    let obj = value
        .as_object()
        .ok_or_else(|| WorkspaceServiceError::forbidden("工作目录请求格式无效"))?;
    if obj.keys().any(|k| !allowed.contains(&k.as_str())) {
        return Err(WorkspaceServiceError::forbidden("工作目录请求格式无效"));
    }
    Ok(obj)
}
