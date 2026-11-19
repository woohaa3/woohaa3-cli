//! Canvas 工作租约：`<global_root>/.leases.json`。
//!
//! 租约把"某个 holder 正在某个 canvas 的某个 run 上工作"这件事**持久化**下来，
//! 并用 `generation` 做 fencing：generation 落后于账本已知最新值的请求会被判定为
//! stale（[`WorkspaceError::StaleGeneration`]），从而拒绝已被替换的旧进程继续写入。
//!
//! 写入方式为原子 temp-file + rename（见 [`crate::fsx::write_atomic`]），因此
//! 崩溃或并发读都不会看到半截 JSON。

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::{WorkspaceError, WorkspaceResult};
use crate::fsx;

/// 当前租约账本 schema 版本。
pub const LEASE_STORE_SCHEMA_VERSION: u32 = 1;

/// 租约状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    /// 生效中。
    Active,
    /// 已释放。
    Released,
}

/// 一条持久化租约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// 租约 id（uuid v4 simple）。
    pub lease_id: String,
    /// canvas owner。
    pub owner: String,
    /// canvas id。
    pub canvas_id: String,
    /// 该租约服务的 run。
    pub run_key: String,
    /// canvas generation（fencing 依据）。
    pub generation: u64,
    /// 持有者标识（进程 / agent id）。
    pub holder: String,
    /// 当前状态。
    pub state: LeaseState,
    /// 获取时间（Unix 毫秒）。
    pub acquired_at_unix_ms: u64,
    /// 过期时间（Unix 毫秒），`None` 表示不过期。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// 释放时间（Unix 毫秒）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at_unix_ms: Option<u64>,
}

impl Lease {
    /// 在 `now_ms` 时刻是否仍生效（状态为 Active 且未过期）。
    pub fn is_active_at(&self, now_ms: u64) -> bool {
        self.state == LeaseState::Active
            && self
                .expires_at_unix_ms
                .is_none_or(|expires| expires > now_ms)
    }

    /// 在 `now_ms` 时刻是否已过期。
    pub fn is_expired_at(&self, now_ms: u64) -> bool {
        self.expires_at_unix_ms
            .is_some_and(|expires| expires <= now_ms)
    }

    /// generation 是否落后于 `current_generation`。
    pub fn is_stale(&self, current_generation: u64) -> bool {
        self.generation < current_generation
    }
}

/// 获取租约的请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRequest {
    /// canvas owner。
    pub owner: String,
    /// canvas id。
    pub canvas_id: String,
    /// run key。
    pub run_key: String,
    /// 请求的 generation。
    pub generation: u64,
    /// 持有者标识。
    #[serde(default)]
    pub holder: String,
    /// 相对 TTL（毫秒）；`None` 表示不过期。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_ms: Option<u64>,
}

impl LeaseRequest {
    /// 构造请求（`holder` 默认为空串）。
    pub fn new(
        owner: impl Into<String>,
        canvas_id: impl Into<String>,
        run_key: impl Into<String>,
        generation: u64,
    ) -> Self {
        Self {
            owner: owner.into(),
            canvas_id: canvas_id.into(),
            run_key: run_key.into(),
            generation,
            holder: String::new(),
            ttl_ms: None,
        }
    }

    /// 设置 holder。
    pub fn with_holder(mut self, holder: impl Into<String>) -> Self {
        self.holder = holder.into();
        self
    }

    /// 设置 TTL（毫秒）。
    pub fn with_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.ttl_ms = Some(ttl_ms);
        self
    }
}

/// `.leases.json` 的落盘结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseStore {
    /// schema 版本。
    #[serde(default = "default_store_version")]
    pub version: u32,
    /// 所有租约（含已释放的历史记录）。
    #[serde(default)]
    pub leases: Vec<Lease>,
}

impl Default for LeaseStore {
    fn default() -> Self {
        Self {
            version: LEASE_STORE_SCHEMA_VERSION,
            leases: Vec::new(),
        }
    }
}

fn default_store_version() -> u32 {
    LEASE_STORE_SCHEMA_VERSION
}

impl LeaseStore {
    /// 返回 `now_ms` 时刻仍生效的租约（保持落盘顺序）。
    pub fn active_leases(&self, now_ms: u64) -> Vec<Lease> {
        self.leases
            .iter()
            .filter(|lease| lease.is_active_at(now_ms))
            .cloned()
            .collect()
    }

    /// 某个 canvas 上出现过的最大 generation（包含已释放 / 已过期租约，保证单调）。
    pub fn latest_generation(&self, owner: &str, canvas_id: &str) -> Option<u64> {
        self.leases
            .iter()
            .filter(|lease| lease.owner == owner && lease.canvas_id == canvas_id)
            .map(|lease| lease.generation)
            .max()
    }

    /// 按 id 查租约。
    pub fn find(&self, lease_id: &str) -> Option<&Lease> {
        self.leases.iter().find(|lease| lease.lease_id == lease_id)
    }

    /// 查找同一 (owner, canvas, run, generation) 且仍生效的租约（用于幂等 acquire）。
    pub fn find_active_equivalent(&self, request: &LeaseRequest, now_ms: u64) -> Option<&Lease> {
        self.leases.iter().find(|lease| {
            lease.owner == request.owner
                && lease.canvas_id == request.canvas_id
                && lease.run_key == request.run_key
                && lease.generation == request.generation
                && lease.is_active_at(now_ms)
        })
    }
}

/// 当前 Unix 毫秒时间戳。
pub fn now_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

/// 读取租约账本；文件不存在时返回空账本。
pub fn read_store(path: &Path) -> WorkspaceResult<LeaseStore> {
    match std::fs::read(path) {
        Ok(bytes) => {
            serde_json::from_slice(&bytes).map_err(|source| WorkspaceError::InvalidLeaseStore {
                path: path.to_path_buf(),
                detail: source.to_string(),
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(LeaseStore::default()),
        Err(err) => Err(WorkspaceError::io(path, err)),
    }
}

/// 原子写入租约账本。
pub fn write_store(path: &Path, store: &LeaseStore) -> WorkspaceResult<()> {
    let mut bytes =
        serde_json::to_vec_pretty(store).map_err(|source| WorkspaceError::json(path, source))?;
    bytes.push(b'\n');
    fsx::write_atomic(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease(generation: u64, state: LeaseState) -> Lease {
        Lease {
            lease_id: format!("l-{generation}"),
            owner: "acct".into(),
            canvas_id: "cv".into(),
            run_key: "run".into(),
            generation,
            holder: "agent-1".into(),
            state,
            acquired_at_unix_ms: 1_000,
            expires_at_unix_ms: None,
            released_at_unix_ms: None,
        }
    }

    #[test]
    fn active_and_expired_are_distinguished() {
        let active = lease(1, LeaseState::Active);
        assert!(active.is_active_at(2_000));
        assert!(!active.is_expired_at(2_000));

        let mut expiring = active.clone();
        expiring.expires_at_unix_ms = Some(1_500);
        assert!(expiring.is_active_at(1_000));
        assert!(expiring.is_expired_at(2_000));
        assert!(!expiring.is_active_at(2_000));

        let released = lease(1, LeaseState::Released);
        assert!(!released.is_active_at(1_000));
    }

    #[test]
    fn stale_generation_is_detected() {
        assert!(lease(1, LeaseState::Active).is_stale(2));
        assert!(!lease(2, LeaseState::Active).is_stale(2));
        assert!(!lease(3, LeaseState::Active).is_stale(2));
    }

    #[test]
    fn store_latest_generation_is_monotonic_over_released_leases() {
        let mut store = LeaseStore::default();
        store.leases.push(lease(3, LeaseState::Released));
        store.leases.push(lease(1, LeaseState::Active));
        assert_eq!(store.latest_generation("acct", "cv"), Some(3));
        assert_eq!(store.latest_generation("acct", "other"), None);
        assert_eq!(store.active_leases(u64::MAX).len(), 1);
    }

    #[test]
    fn store_round_trips_and_reports_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(".leases.json");
        assert_eq!(read_store(&path).unwrap(), LeaseStore::default());

        let mut store = LeaseStore::default();
        store.leases.push(lease(1, LeaseState::Active));
        write_store(&path, &store).unwrap();
        assert_eq!(read_store(&path).unwrap(), store);

        std::fs::write(&path, b"{not json").unwrap();
        assert!(matches!(
            read_store(&path).unwrap_err(),
            WorkspaceError::InvalidLeaseStore { .. }
        ));
    }

    #[test]
    fn find_active_equivalent_matches_identity() {
        let mut store = LeaseStore::default();
        store.leases.push(lease(4, LeaseState::Active));
        let request = LeaseRequest::new("acct", "cv", "run", 4);
        assert!(store.find_active_equivalent(&request, 2_000).is_some());

        let different_run = LeaseRequest::new("acct", "cv", "run-2", 4);
        assert!(
            store
                .find_active_equivalent(&different_run, 2_000)
                .is_none()
        );
    }
}
