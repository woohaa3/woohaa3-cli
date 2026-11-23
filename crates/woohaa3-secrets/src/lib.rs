//! `woohaa3-secrets` — 统一加密 Provider 配置与 API 凭据金库（`credentials-v1`）。
//!
//! 关键安全不变量：
//! - 所有密钥静态以 AES-256-GCM 加密落盘至 `<state_dir>/credentials.sqlite`（目录 `0700`、文件 `0600`）；
//! - AAD 绑定 `(id, credential_epoch)`，防止密文在不同记录或不同版本之间被替换；
//! - 对外公开视图 [`CredentialRecordView`] 不含任何明文字段；[`ResolvedSecret`] 的 `Debug`
//!   实现自动脱敏，确保日志与错误中不泄露明文密钥。

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

const CREDENTIALS_DB_NAME: &str = "credentials.sqlite";
const MASTER_KEY_FILE_NAME: &str = "master.key";
const MASTER_KEY_ENV: &str = "WOOHAA3_SECRET_MASTER_KEY";
const DISABLE_KEYCHAIN_ENV: &str = "WOOHAA3_SECRET_DISABLE_KEYCHAIN";
const KEYCHAIN_SERVICE: &str = "ai.woohaa3.cli.secrets.v1";
const KEYCHAIN_ACCOUNT: &str = "master-key";

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("invalid credential input: {0}")]
    InvalidInput(String),
    #[error("secret storage io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("secret sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("secret json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("secret encryption/decryption failed: {0}")]
    Crypto(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialEndpoint {
    pub protocol: String,
    pub base_url: String,
}

/// 公开视图：绝不包含明文 `apiKey`。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CredentialRecordView {
    pub id: String,
    pub scope: String,
    pub kind: String,
    pub provider_id: String,
    pub name: String,
    pub endpoints: Vec<CredentialEndpoint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_model: Option<String>,
    pub enabled: bool,
    pub credential_configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked_key: Option<String>,
    pub config_revision: i64,
    pub credential_epoch: i64,
    #[serde(default)]
    pub metadata: Value,
    pub created_at: String,
    pub updated_at: String,
}

/// 仅供进程内部解封使用；`Debug` 自动脱敏。
#[derive(Clone)]
pub struct ResolvedSecret {
    pub view: CredentialRecordView,
    api_key: String,
}

impl ResolvedSecret {
    pub fn api_key(&self) -> &str {
        &self.api_key
    }
}

impl fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("view", &self.view)
            .field("api_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListCredentialsFilter {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub include_disabled: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveCredentialInput {
    pub id: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub endpoints: Option<Vec<CredentialEndpoint>>,
    #[serde(default)]
    pub default_model: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    #[serde(default)]
    pub metadata: Option<Value>,
}

impl fmt::Debug for SaveCredentialInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SaveCredentialInput")
            .field("id", &self.id)
            .field("scope", &self.scope)
            .field("kind", &self.kind)
            .field("provider_id", &self.provider_id)
            .field("name", &self.name)
            .field("endpoints", &self.endpoints)
            .field("default_model", &self.default_model)
            .field("enabled", &self.enabled)
            .field("api_key", &self.api_key.as_ref().map(|_| "[REDACTED]"))
            .field("clear_api_key", &self.clear_api_key)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportLegacyInput {
    pub source_id: String,
    pub source_hash: String,
    #[serde(default)]
    pub overwrite_existing: bool,
    #[serde(default)]
    pub entries: Vec<SaveCredentialInput>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportLegacyResult {
    pub imported: usize,
    pub skipped: usize,
    pub already_migrated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MasterKeySource {
    Env,
    OsKeychain,
    StateKeyFile(PathBuf),
    Explicit,
}

pub struct CredentialVault {
    conn: Mutex<Connection>,
    master_key: [u8; 32],
    key_source: MasterKeySource,
    db_path: PathBuf,
}

impl fmt::Debug for CredentialVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialVault")
            .field("db_path", &self.db_path)
            .field("key_source", &self.key_source)
            .field("master_key", &"[REDACTED]")
            .finish()
    }
}

impl CredentialVault {
    /// 打开或初始化 `<state_dir>/credentials.sqlite`。
    pub fn open(state_dir: &Path) -> Result<Self, SecretError> {
        ensure_private_dir(state_dir)?;
        let (master_key, key_source) = resolve_or_create_master_key(state_dir)?;
        Self::open_internal(state_dir, master_key, key_source)
    }

    /// 使用显式 32 字节主密钥打开（测试或调用方托管主密钥）。
    pub fn open_with_master_key(state_dir: &Path, master_key: [u8; 32]) -> Result<Self, SecretError> {
        ensure_private_dir(state_dir)?;
        Self::open_internal(state_dir, master_key, MasterKeySource::Explicit)
    }

    fn open_internal(
        state_dir: &Path,
        master_key: [u8; 32],
        key_source: MasterKeySource,
    ) -> Result<Self, SecretError> {
        let db_path = state_dir.join(CREDENTIALS_DB_NAME);
        let conn = Connection::open(&db_path)?;
        set_private_file_perms(&db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS provider_credentials (
               id TEXT PRIMARY KEY,
               scope TEXT NOT NULL DEFAULT 'site',
               kind TEXT NOT NULL DEFAULT 'api',
               provider_id TEXT NOT NULL DEFAULT '',
               name TEXT NOT NULL DEFAULT '',
               endpoints_json TEXT NOT NULL DEFAULT '[]',
               default_model TEXT,
               enabled INTEGER NOT NULL DEFAULT 1,
               config_revision INTEGER NOT NULL DEFAULT 1,
               credential_epoch INTEGER NOT NULL DEFAULT 0,
               key_fingerprint TEXT,
               masked_key TEXT,
               ciphertext_blob BLOB,
               nonce_blob BLOB,
               metadata_json TEXT NOT NULL DEFAULT '{}',
               created_at TEXT NOT NULL,
               updated_at TEXT NOT NULL,
               removed_at TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_provider_credentials_provider_id
               ON provider_credentials(provider_id);
             CREATE TABLE IF NOT EXISTS credential_migrations (
               source_id TEXT PRIMARY KEY,
               source_hash TEXT NOT NULL,
               migrated_at TEXT NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
            master_key,
            key_source,
            db_path,
        })
    }

    pub fn key_source(&self) -> &MasterKeySource {
        &self.key_source
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn list(&self, filter: &ListCredentialsFilter) -> Result<Vec<CredentialRecordView>, SecretError> {
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let include_disabled = filter.include_disabled.unwrap_or(true);
        let mut stmt = conn.prepare(
            "SELECT id, scope, kind, provider_id, name, endpoints_json, default_model,
                    enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                    ciphertext_blob IS NOT NULL, metadata_json, created_at, updated_at
             FROM provider_credentials
             WHERE removed_at IS NULL
             ORDER BY scope ASC, provider_id ASC, name ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_view)?;
        let mut out = Vec::new();
        for row in rows {
            let view = row?;
            if let Some(scope) = filter.scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if view.scope != scope {
                    continue;
                }
            }
            if let Some(pid) = filter
                .provider_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if view.provider_id != pid {
                    continue;
                }
            }
            if !include_disabled && !view.enabled {
                continue;
            }
            out.push(view);
        }
        Ok(out)
    }

    pub fn get(&self, id: &str) -> Result<Option<CredentialRecordView>, SecretError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let conn = self.conn.lock().expect("vault mutex poisoned");
        conn.query_row(
            "SELECT id, scope, kind, provider_id, name, endpoints_json, default_model,
                    enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                    ciphertext_blob IS NOT NULL, metadata_json, created_at, updated_at
             FROM provider_credentials
             WHERE id = ?1 AND removed_at IS NULL",
            params![trimmed],
            row_to_view,
        )
        .optional()
        .map_err(SecretError::from)
    }

    pub fn get_by_provider_id(
        &self,
        provider_id: &str,
        scope: Option<&str>,
    ) -> Result<Option<CredentialRecordView>, SecretError> {
        let pid = provider_id.trim();
        if pid.is_empty() {
            return Ok(None);
        }
        let conn = self.conn.lock().expect("vault mutex poisoned");
        if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            conn.query_row(
                "SELECT id, scope, kind, provider_id, name, endpoints_json, default_model,
                        enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                        ciphertext_blob IS NOT NULL, metadata_json, created_at, updated_at
                 FROM provider_credentials
                 WHERE provider_id = ?1 AND scope = ?2 AND removed_at IS NULL
                 ORDER BY updated_at DESC LIMIT 1",
                params![pid, sc],
                row_to_view,
            )
            .optional()
            .map_err(SecretError::from)
        } else {
            conn.query_row(
                "SELECT id, scope, kind, provider_id, name, endpoints_json, default_model,
                        enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                        ciphertext_blob IS NOT NULL, metadata_json, created_at, updated_at
                 FROM provider_credentials
                 WHERE provider_id = ?1 AND removed_at IS NULL
                 ORDER BY CASE WHEN scope = 'site' THEN 0 ELSE 1 END, updated_at DESC LIMIT 1",
                params![pid],
                row_to_view,
            )
            .optional()
            .map_err(SecretError::from)
        }
    }

    pub fn save(&self, input: SaveCredentialInput) -> Result<CredentialRecordView, SecretError> {
        let id = input.id.trim().to_string();
        if id.is_empty() {
            return Err(SecretError::InvalidInput("id 不能为空".to_string()));
        }
        let now = now_iso8601();
        let conn = self.conn.lock().expect("vault mutex poisoned");

        let existing: Option<ExistingRow> = conn
            .query_row(
                "SELECT scope, kind, provider_id, name, endpoints_json, default_model,
                        enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                        ciphertext_blob, nonce_blob, metadata_json, created_at, removed_at
                 FROM provider_credentials WHERE id = ?1",
                params![id],
                |row| {
                    Ok(ExistingRow {
                        scope: row.get(0)?,
                        kind: row.get(1)?,
                        provider_id: row.get(2)?,
                        name: row.get(3)?,
                        endpoints_json: row.get(4)?,
                        default_model: row.get(5)?,
                        enabled: row.get::<_, i64>(6)? != 0,
                        config_revision: row.get(7)?,
                        credential_epoch: row.get(8)?,
                        key_fingerprint: row.get(9)?,
                        masked_key: row.get(10)?,
                        ciphertext_blob: row.get(11)?,
                        nonce_blob: row.get(12)?,
                        metadata_json: row.get(13)?,
                        created_at: row.get(14)?,
                        removed_at: row.get(15)?,
                    })
                },
            )
            .optional()?;

        let is_revived = existing
            .as_ref()
            .and_then(|e| e.removed_at.as_ref())
            .is_some();
        let prev = existing.as_ref();

        let scope = normalize_scope(
            input
                .scope
                .as_deref()
                .or_else(|| prev.map(|p| p.scope.as_str()))
                .unwrap_or("site"),
        )?;
        let kind = input
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| prev.map(|p| p.kind.clone()))
            .unwrap_or_else(|| "api".to_string());
        let provider_id = input
            .provider_id
            .as_deref()
            .map(str::trim)
            .map(str::to_string)
            .or_else(|| prev.map(|p| p.provider_id.clone()))
            .unwrap_or_else(|| id.strip_prefix("provider:").unwrap_or(&id).to_string());
        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| prev.map(|p| p.name.clone()).filter(|s| !s.is_empty()))
            .unwrap_or_else(|| {
                if !provider_id.is_empty() {
                    provider_id.clone()
                } else {
                    id.clone()
                }
            });
        let endpoints: Vec<CredentialEndpoint> = match input.endpoints {
            Some(list) => normalize_endpoints(list)?,
            None => match prev {
                Some(p) if !is_revived => serde_json::from_str(&p.endpoints_json).unwrap_or_default(),
                _ => Vec::new(),
            },
        };
        let default_model = match input.default_model {
            Some(m) => {
                let trimmed = m.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => prev.filter(|_| !is_revived).and_then(|p| p.default_model.clone()),
        };
        let enabled = input
            .enabled
            .unwrap_or_else(|| prev.filter(|_| !is_revived).map(|p| p.enabled).unwrap_or(true));
        let metadata = match input.metadata {
            Some(v) => v,
            None => prev
                .filter(|_| !is_revived)
                .and_then(|p| serde_json::from_str(&p.metadata_json).ok())
                .unwrap_or_else(|| Value::Object(serde_json::Map::new())),
        };
        let config_revision = prev.map(|p| p.config_revision + 1).unwrap_or(1);
        let created_at = prev
            .filter(|_| !is_revived)
            .map(|p| p.created_at.clone())
            .unwrap_or_else(|| now.clone());

        let new_api_key = input
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (credential_epoch, key_fingerprint, masked_key, ciphertext_blob, nonce_blob) =
            if input.clear_api_key {
                let epoch = prev.map(|p| p.credential_epoch + 1).unwrap_or(1);
                (epoch, None, None, None, None)
            } else if let Some(plain) = new_api_key {
                let epoch = prev.map(|p| p.credential_epoch + 1).unwrap_or(1);
                let (ct, nonce) = encrypt_secret(&self.master_key, &id, epoch, plain)?;
                (
                    epoch,
                    Some(fingerprint_secret(plain)),
                    Some(mask_secret(plain)),
                    Some(ct),
                    Some(nonce),
                )
            } else if let Some(p) = prev.filter(|_| !is_revived) {
                (
                    p.credential_epoch,
                    p.key_fingerprint.clone(),
                    p.masked_key.clone(),
                    p.ciphertext_blob.clone(),
                    p.nonce_blob.clone(),
                )
            } else {
                (0, None, None, None, None)
            };

        let endpoints_json = serde_json::to_string(&endpoints)?;
        let metadata_json = serde_json::to_string(&metadata)?;
        let credential_configured = ciphertext_blob.is_some();

        conn.execute(
            "INSERT INTO provider_credentials (
                id, scope, kind, provider_id, name, endpoints_json, default_model,
                enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                ciphertext_blob, nonce_blob, metadata_json, created_at, updated_at, removed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, NULL)
             ON CONFLICT(id) DO UPDATE SET
                scope = excluded.scope,
                kind = excluded.kind,
                provider_id = excluded.provider_id,
                name = excluded.name,
                endpoints_json = excluded.endpoints_json,
                default_model = excluded.default_model,
                enabled = excluded.enabled,
                config_revision = excluded.config_revision,
                credential_epoch = excluded.credential_epoch,
                key_fingerprint = excluded.key_fingerprint,
                masked_key = excluded.masked_key,
                ciphertext_blob = excluded.ciphertext_blob,
                nonce_blob = excluded.nonce_blob,
                metadata_json = excluded.metadata_json,
                created_at = excluded.created_at,
                updated_at = excluded.updated_at,
                removed_at = NULL",
            params![
                id,
                scope,
                kind,
                provider_id,
                name,
                endpoints_json,
                default_model,
                if enabled { 1 } else { 0 },
                config_revision,
                credential_epoch,
                key_fingerprint,
                masked_key,
                ciphertext_blob,
                nonce_blob,
                metadata_json,
                created_at,
                now,
            ],
        )?;

        Ok(CredentialRecordView {
            id,
            scope,
            kind,
            provider_id,
            name,
            endpoints,
            default_model,
            enabled,
            credential_configured,
            key_fingerprint,
            masked_key,
            config_revision,
            credential_epoch,
            metadata,
            created_at,
            updated_at: now,
        })
    }

    pub fn delete(&self, id: &str) -> Result<bool, SecretError> {
        let trimmed = id.trim();
        if trimmed.is_empty() {
            return Ok(false);
        }
        let now = now_iso8601();
        let conn = self.conn.lock().expect("vault mutex poisoned");
        let affected = conn.execute(
            "UPDATE provider_credentials
             SET ciphertext_blob = NULL,
                 nonce_blob = NULL,
                 key_fingerprint = NULL,
                 masked_key = NULL,
                 enabled = 0,
                 credential_epoch = credential_epoch + 1,
                 updated_at = ?2,
                 removed_at = ?2
             WHERE id = ?1 AND removed_at IS NULL",
            params![trimmed, now],
        )?;
        Ok(affected > 0)
    }

    /// 进程内解封密钥：按精确 `id`、`provider:<id>` 或 `provider_id` 查找。
    pub fn resolve_secret(&self, id_or_provider: &str) -> Result<Option<ResolvedSecret>, SecretError> {
        let key = id_or_provider.trim();
        if key.is_empty() {
            return Ok(None);
        }
        let prefixed = if key.starts_with("provider:") {
            key.to_string()
        } else {
            format!("provider:{key}")
        };
        let stripped = key.strip_prefix("provider:").unwrap_or(key);

        let conn = self.conn.lock().expect("vault mutex poisoned");
        let row: Option<(CredentialRecordView, Option<Vec<u8>>, Option<Vec<u8>>)> = conn
            .query_row(
                "SELECT id, scope, kind, provider_id, name, endpoints_json, default_model,
                        enabled, config_revision, credential_epoch, key_fingerprint, masked_key,
                        ciphertext_blob IS NOT NULL, metadata_json, created_at, updated_at,
                        ciphertext_blob, nonce_blob
                 FROM provider_credentials
                 WHERE removed_at IS NULL
                   AND (id = ?1 OR id = ?2 OR provider_id = ?3)
                 ORDER BY CASE
                     WHEN id = ?1 THEN 0
                     WHEN id = ?2 THEN 1
                     WHEN scope = 'site' THEN 2
                     ELSE 3
                 END, updated_at DESC
                 LIMIT 1",
                params![key, prefixed, stripped],
                |row| {
                    let view = row_to_view(row)?;
                    let ct: Option<Vec<u8>> = row.get(16)?;
                    let nonce: Option<Vec<u8>> = row.get(17)?;
                    Ok((view, ct, nonce))
                },
            )
            .optional()?;

        let Some((view, ct, nonce)) = row else {
            return Ok(None);
        };
        let (Some(ct), Some(nonce)) = (ct, nonce) else {
            return Ok(None);
        };
        let api_key = decrypt_secret(&self.master_key, &view.id, view.credential_epoch, &ct, &nonce)?;
        Ok(Some(ResolvedSecret { view, api_key }))
    }

    /// 按协议优先级解析端点与密钥（例如终端注入优先 `responses`/`messages`/`chat-completions`）。
    pub fn resolve_endpoint_and_secret(
        &self,
        id_or_provider: &str,
        preferred_protocols: &[&str],
    ) -> Result<Option<(ResolvedSecret, Option<String>, Option<String>)>, SecretError> {
        let Some(resolved) = self.resolve_secret(id_or_provider)? else {
            return Ok(None);
        };
        let mut matched: Option<&CredentialEndpoint> = None;
        for wanted in preferred_protocols {
            if let Some(ep) = resolved
                .view
                .endpoints
                .iter()
                .find(|ep| ep.protocol.eq_ignore_ascii_case(wanted))
            {
                matched = Some(ep);
                break;
            }
        }
        if matched.is_none() {
            matched = resolved.view.endpoints.first();
        }
        let protocol = matched.map(|ep| ep.protocol.clone());
        let base_url = matched.map(|ep| ep.base_url.clone());
        Ok(Some((resolved, protocol, base_url)))
    }

    /// 一次性幂等导入旧宿主存储的凭据。
    pub fn import_legacy(&self, input: ImportLegacyInput) -> Result<ImportLegacyResult, SecretError> {
        let source_id = input.source_id.trim();
        let source_hash = input.source_hash.trim();
        if source_id.is_empty() || source_hash.is_empty() {
            return Err(SecretError::InvalidInput(
                "sourceId 与 sourceHash 不能为空".to_string(),
            ));
        }

        {
            let conn = self.conn.lock().expect("vault mutex poisoned");
            let existing_hash: Option<String> = conn
                .query_row(
                    "SELECT source_hash FROM credential_migrations WHERE source_id = ?1",
                    params![source_id],
                    |row| row.get(0),
                )
                .optional()?;
            if existing_hash.as_deref() == Some(source_hash) && !input.overwrite_existing {
                return Ok(ImportLegacyResult {
                    imported: 0,
                    skipped: input.entries.len(),
                    already_migrated: true,
                });
            }
        }

        let mut imported = 0usize;
        let mut skipped = 0usize;
        for entry in input.entries {
            let entry_id = entry.id.trim().to_string();
            if entry_id.is_empty() {
                skipped += 1;
                continue;
            }
            if !input.overwrite_existing {
                if let Some(current) = self.get(&entry_id)? {
                    if current.credential_configured {
                        skipped += 1;
                        continue;
                    }
                }
            }
            self.save(entry)?;
            imported += 1;
        }

        let now = now_iso8601();
        let conn = self.conn.lock().expect("vault mutex poisoned");
        conn.execute(
            "INSERT INTO credential_migrations (source_id, source_hash, migrated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(source_id) DO UPDATE SET
               source_hash = excluded.source_hash,
               migrated_at = excluded.migrated_at",
            params![source_id, source_hash, now],
        )?;

        Ok(ImportLegacyResult {
            imported,
            skipped,
            already_migrated: false,
        })
    }
}

struct ExistingRow {
    scope: String,
    kind: String,
    provider_id: String,
    name: String,
    endpoints_json: String,
    default_model: Option<String>,
    enabled: bool,
    config_revision: i64,
    credential_epoch: i64,
    key_fingerprint: Option<String>,
    masked_key: Option<String>,
    ciphertext_blob: Option<Vec<u8>>,
    nonce_blob: Option<Vec<u8>>,
    metadata_json: String,
    created_at: String,
    removed_at: Option<String>,
}

fn row_to_view(row: &rusqlite::Row<'_>) -> rusqlite::Result<CredentialRecordView> {
    let endpoints_json: String = row.get(5)?;
    let metadata_json: String = row.get(13)?;
    let endpoints: Vec<CredentialEndpoint> =
        serde_json::from_str(&endpoints_json).unwrap_or_default();
    let metadata: Value =
        serde_json::from_str(&metadata_json).unwrap_or_else(|_| Value::Object(Default::default()));
    Ok(CredentialRecordView {
        id: row.get(0)?,
        scope: row.get(1)?,
        kind: row.get(2)?,
        provider_id: row.get(3)?,
        name: row.get(4)?,
        endpoints,
        default_model: row.get(6)?,
        enabled: row.get::<_, i64>(7)? != 0,
        config_revision: row.get(8)?,
        credential_epoch: row.get(9)?,
        key_fingerprint: row.get(10)?,
        masked_key: row.get(11)?,
        credential_configured: row.get::<_, i64>(12)? != 0,
        metadata,
        created_at: row.get(14)?,
        updated_at: row.get(15)?,
    })
}

fn normalize_scope(raw: &str) -> Result<String, SecretError> {
    match raw.trim() {
        "site" => Ok("site".to_string()),
        "personal" => Ok("personal".to_string()),
        other => Err(SecretError::InvalidInput(format!(
            "scope 必须为 site 或 personal，收到 `{other}`"
        ))),
    }
}

fn normalize_endpoints(
    list: Vec<CredentialEndpoint>,
) -> Result<Vec<CredentialEndpoint>, SecretError> {
    let mut out = Vec::with_capacity(list.len());
    for ep in list {
        let protocol = ep.protocol.trim().to_string();
        let base_url = ep.base_url.trim().trim_end_matches('/').to_string();
        if protocol.is_empty() || base_url.is_empty() {
            continue;
        }
        out.push(CredentialEndpoint { protocol, base_url });
    }
    Ok(out)
}

fn aad_bytes(id: &str, epoch: i64) -> Vec<u8> {
    format!("woohaa3-secrets-v1:{id}:{epoch}").into_bytes()
}

fn encrypt_secret(
    master_key: &[u8; 32],
    id: &str,
    epoch: i64,
    plaintext: &str,
) -> Result<(Vec<u8>, Vec<u8>), SecretError> {
    let unbound = UnboundKey::new(&AES_256_GCM, master_key)
        .map_err(|_| SecretError::Crypto("invalid AES-256-GCM key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let rng = SystemRandom::new();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes)
        .map_err(|_| SecretError::Crypto("failed to generate random nonce".to_string()))?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = plaintext.as_bytes().to_vec();
    let aad = Aad::from(aad_bytes(id, epoch));
    key.seal_in_place_append_tag(nonce, aad, &mut in_out)
        .map_err(|_| SecretError::Crypto("AEAD seal failed".to_string()))?;
    Ok((in_out, nonce_bytes.to_vec()))
}

fn decrypt_secret(
    master_key: &[u8; 32],
    id: &str,
    epoch: i64,
    ciphertext: &[u8],
    nonce_bytes: &[u8],
) -> Result<String, SecretError> {
    if nonce_bytes.len() != 12 {
        return Err(SecretError::Crypto("invalid nonce length".to_string()));
    }
    let unbound = UnboundKey::new(&AES_256_GCM, master_key)
        .map_err(|_| SecretError::Crypto("invalid AES-256-GCM key".to_string()))?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(nonce_bytes);
    let nonce = Nonce::assume_unique_for_key(nonce_arr);
    let mut buf = ciphertext.to_vec();
    let aad = Aad::from(aad_bytes(id, epoch));
    let plain = key
        .open_in_place(nonce, aad, &mut buf)
        .map_err(|_| SecretError::Crypto("AEAD authentication failed".to_string()))?;
    String::from_utf8(plain.to_vec())
        .map_err(|_| SecretError::Crypto("decrypted secret is not valid UTF-8".to_string()))
}

pub fn fingerprint_secret(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"woohaa3-secret-fp-v1:");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    encode_hex(&digest[..8])
}

pub fn mask_secret(secret: &str) -> String {
    let trimmed = secret.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() <= 6 {
        return "****".to_string();
    }
    let prefix: String = chars[..3].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{prefix}****{suffix}")
}

fn resolve_or_create_master_key(state_dir: &Path) -> Result<([u8; 32], MasterKeySource), SecretError> {
    if let Ok(raw) = std::env::var(MASTER_KEY_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok((parse_or_derive_master_key(trimmed), MasterKeySource::Env));
        }
    }

    let keychain_disabled = std::env::var(DISABLE_KEYCHAIN_ENV)
        .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
        .unwrap_or(false);
    if !keychain_disabled {
        if let Some(key) = try_os_keychain_key(state_dir) {
            return Ok((key, MasterKeySource::OsKeychain));
        }
    }

    let key_file = state_dir.join(MASTER_KEY_FILE_NAME);
    if key_file.exists() {
        let content = fs::read_to_string(&key_file)?;
        let trimmed = content.trim();
        if !trimmed.is_empty() {
            set_private_file_perms(&key_file)?;
            return Ok((
                parse_or_derive_master_key(trimmed),
                MasterKeySource::StateKeyFile(key_file),
            ));
        }
    }

    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| SecretError::Crypto("failed to generate master key".to_string()))?;
    let hex_key = encode_hex(&bytes);
    write_private_file(&key_file, format!("{hex_key}\n").as_bytes())?;
    Ok((bytes, MasterKeySource::StateKeyFile(key_file)))
}

fn parse_or_derive_master_key(raw: &str) -> [u8; 32] {
    if let Some(bytes) = decode_hex_32(raw) {
        return bytes;
    }
    if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(raw) {
        if decoded.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&decoded);
            return out;
        }
    }
    let mut hasher = Sha256::new();
    hasher.update(b"woohaa3-secrets-master-v1:");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest[..32]);
    out
}

fn try_os_keychain_key(_state_dir: &Path) -> Option<[u8; 32]> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let account = format!("{KEYCHAIN_ACCOUNT}:{}", fingerprint_secret(&_state_dir.to_string_lossy()));
        if let Ok(output) = Command::new("/usr/bin/security")
            .args(["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", &account, "-w"])
            .output()
        {
            if output.status.success() {
                if let Ok(text) = String::from_utf8(output.stdout) {
                    let trimmed = text.trim();
                    if !trimmed.is_empty() {
                        return Some(parse_or_derive_master_key(trimmed));
                    }
                }
            }
        }
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        if rng.fill(&mut bytes).is_ok() {
            let hex_key = encode_hex(&bytes);
            if let Ok(status) = Command::new("/usr/bin/security")
                .args([
                    "add-generic-password",
                    "-U",
                    "-s",
                    KEYCHAIN_SERVICE,
                    "-a",
                    &account,
                    "-w",
                    &hex_key,
                ])
                .status()
            {
                if status.success() {
                    return Some(bytes);
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT);
        None
    }
}

fn ensure_private_dir(dir: &Path) -> Result<(), SecretError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn set_private_file_perms(path: &Path) -> Result<(), SecretError> {
    #[cfg(unix)]
    if path.exists() {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), SecretError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    fs::write(path, bytes)?;
    set_private_file_perms(path)?;
    Ok(())
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn now_iso8601() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let (y, m, d, hh, mm, ss) = unix_secs_to_utc(secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{millis:03}Z")
}

fn unix_secs_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hh = (rem / 3600) as u32;
    let mm = ((rem % 3600) / 60) as u32;
    let ss = (rem % 60) as u32;
    // Howard Hinnant's civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d, hh, mm, ss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_master_key() -> [u8; 32] {
        [0x42u8; 32]
    }

    #[test]
    fn save_encrypts_on_disk_redacts_views_and_resolves_in_memory() {
        let dir = tempdir().unwrap();
        let vault = CredentialVault::open_with_master_key(dir.path(), test_master_key()).unwrap();
        let secret = "sk-tokenhub-super-secret-plaintext-99887766";

        let saved = vault
            .save(SaveCredentialInput {
                id: "provider:tokenhub".to_string(),
                scope: Some("site".to_string()),
                kind: Some("api".to_string()),
                provider_id: Some("tokenhub".to_string()),
                name: Some("TokenHub".to_string()),
                endpoints: Some(vec![
                    CredentialEndpoint {
                        protocol: "provider:tokenhub".to_string(),
                        base_url: "https://tokenhub.tencentmaas.com/".to_string(),
                    },
                    CredentialEndpoint {
                        protocol: "chat-completions".to_string(),
                        base_url: "https://tokenhub.tencentmaas.com/v1".to_string(),
                    },
                ]),
                default_model: Some("deepseek-v4.1-flash".to_string()),
                enabled: Some(true),
                api_key: Some(secret.to_string()),
                clear_api_key: false,
                metadata: None,
            })
            .unwrap();

        assert!(saved.credential_configured);
        assert_eq!(saved.credential_epoch, 1);
        assert_eq!(saved.config_revision, 1);
        assert_eq!(saved.masked_key.as_deref(), Some("sk-****7766"));
        assert!(saved.key_fingerprint.is_some());

        // Write-only invariant: serialized view never leaks plaintext.
        let view_json = serde_json::to_string(&saved).unwrap();
        assert!(!view_json.contains(secret));

        // On-disk SQLite file must never contain plaintext secret bytes.
        let raw_db = fs::read(vault.db_path()).unwrap();
        assert!(
            !raw_db.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "plaintext secret must never appear on disk in credentials.sqlite"
        );

        // Process-internal resolution decrypts accurately and redacts Debug.
        let (resolved, proto, base_url) = vault
            .resolve_endpoint_and_secret("tokenhub", &["chat-completions", "responses"])
            .unwrap()
            .expect("secret should resolve by provider id");
        assert_eq!(resolved.api_key(), secret);
        assert_eq!(proto.as_deref(), Some("chat-completions"));
        assert_eq!(base_url.as_deref(), Some("https://tokenhub.tencentmaas.com/v1"));
        assert!(!format!("{resolved:?}").contains(secret));

        // Updating name without passing apiKey keeps ciphertext & epoch intact.
        let updated = vault
            .save(SaveCredentialInput {
                id: "provider:tokenhub".to_string(),
                scope: None,
                kind: None,
                provider_id: None,
                name: Some("TokenHub CN".to_string()),
                endpoints: None,
                default_model: None,
                enabled: None,
                api_key: None,
                clear_api_key: false,
                metadata: None,
            })
            .unwrap();
        assert_eq!(updated.name, "TokenHub CN");
        assert_eq!(updated.credential_epoch, 1);
        assert_eq!(updated.config_revision, 2);
        assert_eq!(
            vault.resolve_secret("provider:tokenhub").unwrap().unwrap().api_key(),
            secret
        );

        // Delete wipes ciphertext immediately.
        assert!(vault.delete("provider:tokenhub").unwrap());
        assert!(vault.get("provider:tokenhub").unwrap().is_none());
        assert!(vault.resolve_secret("provider:tokenhub").unwrap().is_none());
    }

    #[test]
    fn aad_binding_prevents_ciphertext_swap_between_records() {
        let dir = tempdir().unwrap();
        let vault = CredentialVault::open_with_master_key(dir.path(), test_master_key()).unwrap();
        vault
            .save(SaveCredentialInput {
                id: "provider:a".to_string(),
                scope: Some("site".to_string()),
                kind: None,
                provider_id: Some("a".to_string()),
                name: Some("A".to_string()),
                endpoints: None,
                default_model: None,
                enabled: Some(true),
                api_key: Some("sk-secret-alpha-123456".to_string()),
                clear_api_key: false,
                metadata: None,
            })
            .unwrap();
        vault
            .save(SaveCredentialInput {
                id: "provider:b".to_string(),
                scope: Some("site".to_string()),
                kind: None,
                provider_id: Some("b".to_string()),
                name: Some("B".to_string()),
                endpoints: None,
                default_model: None,
                enabled: Some(true),
                api_key: Some("sk-secret-beta-654321".to_string()),
                clear_api_key: false,
                metadata: None,
            })
            .unwrap();

        // Tamper: copy provider:a ciphertext & nonce into provider:b
        {
            let conn = vault.conn.lock().unwrap();
            let (ct, nonce): (Vec<u8>, Vec<u8>) = conn
                .query_row(
                    "SELECT ciphertext_blob, nonce_blob FROM provider_credentials WHERE id = 'provider:a'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            conn.execute(
                "UPDATE provider_credentials SET ciphertext_blob = ?1, nonce_blob = ?2 WHERE id = 'provider:b'",
                params![ct, nonce],
            )
            .unwrap();
        }

        let err = vault.resolve_secret("provider:b").unwrap_err();
        assert!(matches!(err, SecretError::Crypto(_)));
    }

    #[test]
    fn import_legacy_is_idempotent_and_never_clobbers_existing_configured_keys() {
        let dir = tempdir().unwrap();
        let vault = CredentialVault::open_with_master_key(dir.path(), test_master_key()).unwrap();

        // Pre-existing newer key configured directly in CLI vault
        vault
            .save(SaveCredentialInput {
                id: "provider:litellm".to_string(),
                scope: Some("site".to_string()),
                kind: None,
                provider_id: Some("litellm".to_string()),
                name: Some("LiteLLM".to_string()),
                endpoints: None,
                default_model: None,
                enabled: Some(true),
                api_key: Some("sk-new-key-from-cli".to_string()),
                clear_api_key: false,
                metadata: None,
            })
            .unwrap();

        let payload = ImportLegacyInput {
            source_id: "legacy-host-settings-v1".to_string(),
            source_hash: "abc123".to_string(),
            overwrite_existing: false,
            entries: vec![
                SaveCredentialInput {
                    id: "provider:litellm".to_string(),
                    scope: Some("site".to_string()),
                    kind: None,
                    provider_id: Some("litellm".to_string()),
                    name: Some("LiteLLM".to_string()),
                    endpoints: None,
                    default_model: None,
                    enabled: Some(true),
                    api_key: Some("sk-old-legacy-key".to_string()),
                    clear_api_key: false,
                    metadata: None,
                },
                SaveCredentialInput {
                    id: "provider:tokenhub".to_string(),
                    scope: Some("site".to_string()),
                    kind: None,
                    provider_id: Some("tokenhub".to_string()),
                    name: Some("TokenHub".to_string()),
                    endpoints: Some(vec![CredentialEndpoint {
                        protocol: "chat-completions".to_string(),
                        base_url: "https://tokenhub.tencentmaas.com/v1".to_string(),
                    }]),
                    default_model: None,
                    enabled: Some(true),
                    api_key: Some("sk-legacy-tokenhub".to_string()),
                    clear_api_key: false,
                    metadata: None,
                },
            ],
        };

        let first = vault.import_legacy(payload.clone()).unwrap();
        assert_eq!(
            first,
            ImportLegacyResult {
                imported: 1,
                skipped: 1,
                already_migrated: false
            }
        );
        // Newer CLI key must NOT be overwritten
        assert_eq!(
            vault.resolve_secret("provider:litellm").unwrap().unwrap().api_key(),
            "sk-new-key-from-cli"
        );
        // Legacy TokenHub key imported
        assert_eq!(
            vault.resolve_secret("provider:tokenhub").unwrap().unwrap().api_key(),
            "sk-legacy-tokenhub"
        );

        // Re-running with same source_hash is a no-op
        let second = vault.import_legacy(payload).unwrap();
        assert!(second.already_migrated);
        assert_eq!(second.imported, 0);
    }
}
