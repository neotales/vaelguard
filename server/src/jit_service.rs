//! Durable, cancellation-resistant JIT issuance and idempotent recovery.
//! The service keeps no KEK, source credential, or issued credential cache.
#![allow(clippy::missing_errors_doc, clippy::too_many_lines)]
use crate::{pki_ssh_signer::role_policy, vault_state::VaultServerState};
use async_trait::async_trait;
use std::sync::{Arc, RwLock};
use vaelguard_core::{
    ActorKind, AuditOutcome, Id, StoreError, Timestamp, VaultAuditInput, floor_micros,
};
use vaelguard_jit::{
    JitCredential, JitError, TargetConfig, TargetProvider,
    cloud::{
        CloudDriver, CloudHttpRequest, CloudHttpResponse, CloudTokenExchanger,
        ReqwestTokenExchanger,
    },
    db::{DbDriver, DbExecutor, DbStatement, PoolExecutor},
    vm::VmDriver,
};
use vaelguard_pki::SshSignRequest;
use vaelguard_store::ext::{
    jit::{JitLease, JitStore, JitTarget},
    pki::{SshCa, SshCert, SshRole},
};
use vaelx_laravel_dbapi::{DbapiConfig, DbapiConnectionConfig, DbapiManager};
use zeroize::Zeroizing;

/// Non-secret per-issuance narrowing. The public key is never a private key.
#[derive(Clone, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssueOptions {
    /// Desired lifetime; cannot widen an approved request.
    pub ttl_secs: u64,
    /// Single-use approval.
    pub request_id: Option<Id>,
    /// Optional cloud scope subset.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// OpenSSH public key for VM access.
    pub public_key: Option<String>,
    /// Optional narrowed VM principals.
    #[serde(default)]
    pub principals: Vec<String>,
}
#[derive(Clone)]
struct Executor(Arc<dyn DbExecutor>);
#[async_trait]
impl DbExecutor for Executor {
    async fn execute(&self, s: &[DbStatement]) -> Result<(), JitError> {
        self.0.execute(s).await
    }
}
/// PostgreSQL provisioning and cleanup share a provider-side transaction lock.
/// This fences late remote work even if the vault process loses its connection.
struct FencedPoolExecutor {
    pool: Arc<dyn neotales_dbapi::Pool>,
    username: String,
    vault: JitStore,
    scope: Id,
    lease: Id,
}
#[async_trait]
impl DbExecutor for FencedPoolExecutor {
    async fn execute(&self, statements: &[DbStatement]) -> Result<(), JitError> {
        use neotales_dbapi::{DbType, Dialect, Parameter, QueryOptions, TxOptions, Value};
        let mut session = self
            .pool
            .acquire_async()
            .await
            .map_err(|_| JitError::Database)?;
        if session.dialect() != Some(Dialect::Postgres) {
            drop(session);
            // Preserve the landed adapter's fail-closed limitations; never
            // evade MySQL/MariaDB/MSSQL password-binding restrictions.
            return PoolExecutor::new(self.pool.clone())
                .execute(statements)
                .await;
        }
        let digest = vaelguard_jit::credential_hash(self.username.as_bytes());
        let key = i64::from_be_bytes(digest[..8].try_into().map_err(|_| JitError::Database)?);
        let mut tx = session
            .begin_async(TxOptions::default())
            .await
            .map_err(|_| JitError::Database)?;
        tx.execute_async(
            "SELECT pg_advisory_xact_lock(?1)",
            QueryOptions::new().indexed([
                Parameter::new(DbType::I64, Value::I64(key)).map_err(|_| JitError::Database)?
            ]),
        )
        .await
        .map_err(|_| JitError::Database)?;
        if statements.iter().any(|s| s.sql.starts_with("CREATE ")) {
            // Check AFTER taking the provider lock. Cleanup intent is committed
            // BEFORE cleanup takes this same lock. Even an issuer whose vault
            // session was independently lost cannot arrive after cleanup and
            // create an account against a terminal/cancelled lease.
            let current: JitLease = self
                .vault
                .get(self.scope, self.lease)
                .await
                .map_err(|_| JitError::Database)?;
            if current.status != "pending" || current.revoked_at.is_some() {
                return Err(JitError::PolicyDenied);
            }
        }
        for statement in statements {
            let params = statement
                .parameters
                .iter()
                .map(|p| Parameter::new(DbType::Text, Value::Text(p.expose().into())))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| JitError::Database)?;
            tx.execute_async(&statement.sql, QueryOptions::new().bind_vec(params))
                .await
                .map_err(|_| JitError::Database)?;
        }
        tx.commit_async().await.map_err(|_| JitError::Database)
    }
}
#[derive(Clone)]
struct Exchanger(Arc<dyn CloudTokenExchanger>);
#[async_trait]
impl CloudTokenExchanger for Exchanger {
    async fn send(&self, r: CloudHttpRequest) -> Result<CloudHttpResponse, JitError> {
        self.0.send(r).await
    }
}
/// Optional trusted source-credential adapter. Production reads the environment
/// in the landed driver; tests may supply ephemeral in-memory fixture values.
pub trait CloudCredentialSource: Send + Sync {
    /// Return fresh source credentials for this validated target.
    fn credentials(&self, config: &TargetConfig) -> Result<CloudSourceCredentials, JitError>;
}
/// Redacted source credentials; never persisted or exposed through HTTP.
pub enum CloudSourceCredentials {
    /// AWS signing identity.
    Aws(vaelguard_jit::cloud::AwsCredentials),
    /// OAuth bearer, client secret, or federated assertion.
    Token(vaelguard_jit::SecretText),
}
/// Injectable provider boundaries; production uses dedicated dbapi pools and
/// the existing bounded reqwest/rustls cloud exchanger.
pub struct JitService {
    injected_db_gate: tokio::sync::Mutex<()>,
    db_override: RwLock<Option<Arc<dyn DbExecutor>>>,
    cloud: RwLock<Arc<dyn CloudTokenExchanger>>,
    cloud_source: RwLock<Option<Arc<dyn CloudCredentialSource>>>,
}
impl JitService {
    /// Initialize production adapters.
    pub fn new() -> Result<Self, JitError> {
        Ok(Self {
            injected_db_gate: tokio::sync::Mutex::new(()),
            db_override: RwLock::new(None),
            cloud: RwLock::new(Arc::new(ReqwestTokenExchanger::new(false)?)),
            cloud_source: RwLock::new(None),
        })
    }
    /// Inject a target executor for offline integration tests.
    pub fn set_db_executor(&self, executor: Arc<dyn DbExecutor>) -> Result<(), JitError> {
        *self
            .db_override
            .write()
            .map_err(|_| JitError::Unavailable)? = Some(executor);
        Ok(())
    }
    /// Inject a mock HTTPS exchanger without replacing cloud driver validation.
    pub fn set_cloud_exchanger(
        &self,
        exchanger: Arc<dyn CloudTokenExchanger>,
    ) -> Result<(), JitError> {
        *self.cloud.write().map_err(|_| JitError::Unavailable)? = exchanger;
        Ok(())
    }
    /// Inject a source boundary without mutating process environment variables.
    pub fn set_cloud_source(&self, source: Arc<dyn CloudCredentialSource>) -> Result<(), JitError> {
        *self
            .cloud_source
            .write()
            .map_err(|_| JitError::Unavailable)? = Some(source);
        Ok(())
    }
    async fn issue_cloud(
        &self,
        config: &TargetConfig,
        scopes: &[String],
        ttl: u64,
        seconds: u64,
    ) -> Result<JitCredential, StoreError> {
        let driver = self.cloud()?;
        let source = self
            .cloud_source
            .read()
            .map_err(|_| StoreError::Refused)?
            .clone();
        let result = if let Some(source) = source {
            match (
                config.provider(),
                source.credentials(config).map_err(jit_error)?,
            ) {
                (TargetProvider::AwsSts(_), CloudSourceCredentials::Aws(c)) => {
                    driver.issue_aws(config, ttl, seconds, &c).await
                }
                (TargetProvider::GcpIam(_), CloudSourceCredentials::Token(t)) => {
                    driver.issue_gcp(config, scopes, ttl, seconds, &t).await
                }
                (TargetProvider::AzureOidc(_), CloudSourceCredentials::Token(t)) => {
                    driver.issue_azure(config, scopes, ttl, seconds, &t).await
                }
                _ => return Err(StoreError::Invalid),
            }
        } else {
            driver.issue(config, scopes, ttl, seconds).await
        };
        result.map_err(jit_error)
    }
    fn cloud(&self) -> Result<CloudDriver<Exchanger>, StoreError> {
        Ok(CloudDriver::new(Exchanger(
            self.cloud.read().map_err(|_| StoreError::Refused)?.clone(),
        )))
    }
    async fn db(
        &self,
        state: &VaultServerState,
        target: &JitTarget,
        lease: &JitLease,
    ) -> Result<DbDriver<Executor>, StoreError> {
        let injected = self
            .db_override
            .read()
            .map_err(|_| StoreError::Refused)?
            .clone();
        if let Some(e) = injected {
            return Ok(DbDriver::new(Executor(e)));
        }
        let (url, fingerprint) = endpoint_url(target)?;
        if lease.endpoint_fingerprint != Some(fingerprint) {
            return Err(StoreError::Refused);
        }
        let username = lease.external_username.as_str();
        // URLs originate exclusively in the server environment. Match provider
        // and configured database before opening a dedicated administrative pool.
        let parsed = url::Url::parse(&url).map_err(|_| StoreError::Invalid)?;
        let config = target.config()?;
        let (TargetProvider::Postgres(db_config)
        | TargetProvider::Mysql(db_config)
        | TargetProvider::Mariadb(db_config)
        | TargetProvider::Mssql(db_config)) = config.provider()
        else {
            return Err(StoreError::Invalid);
        };
        if parsed.path() != format!("/{}", db_config.database.as_str()) {
            return Err(StoreError::Invalid);
        }
        let connection = match (target.target_kind.as_str(), parsed.scheme()) {
            ("postgres", "postgres" | "postgresql") => postgres_connection(&parsed),
            ("mysql", "mysql") => DbapiConnectionConfig::mysql_url(&url),
            ("mssql", "mssql" | "sqlserver") => DbapiConnectionConfig::mssql_url(&url),
            ("mariadb", "mariadb") => {
                let c = crate::app::mariadb_url(&url).map_err(|_| StoreError::Refused)?;
                return self.pool_driver(state, c, lease).await;
            }
            _ => return Err(StoreError::Invalid),
        }
        .map_err(|_| StoreError::Refused)?;
        let manager = DbapiManager::connect(
            &DbapiConfig::with_default("jit-target", connection)
                .auto_migrate(false)
                .replace_session_driver(false)
                .replace_cache_driver(false)
                .replace_queue_driver(false),
        )
        .await
        .map_err(|_| StoreError::Refused)?;
        Ok(DbDriver::new(Executor(Arc::new(FencedPoolExecutor {
            pool: manager.pool(None).map_err(|_| StoreError::Refused)?,
            username: username.into(),
            vault: state.ext.jit_store(),
            scope: lease.scope_id,
            lease: lease.id,
        }))))
    }
    async fn pool_driver(
        &self,
        state: &VaultServerState,
        c: vaelx_laravel_dbapi::DbapiConnectionConfig,
        lease: &JitLease,
    ) -> Result<DbDriver<Executor>, StoreError> {
        let manager = DbapiManager::connect(
            &DbapiConfig::with_default("jit-target", c)
                .auto_migrate(false)
                .replace_session_driver(false)
                .replace_cache_driver(false)
                .replace_queue_driver(false),
        )
        .await
        .map_err(|_| StoreError::Refused)?;
        Ok(DbDriver::new(Executor(Arc::new(FencedPoolExecutor {
            pool: manager.pool(None).map_err(|_| StoreError::Refused)?,
            username: lease.external_username.clone(),
            vault: state.ext.jit_store(),
            scope: lease.scope_id,
            lease: lease.id,
        }))))
    }
    /// Finish orchestration even when the HTTP request is disconnected or cancelled.
    pub async fn issue(
        self: &Arc<Self>,
        state: VaultServerState,
        target: JitTarget,
        principal_kind: String,
        principal_id: Id,
        options: IssueOptions,
    ) -> Result<(JitLease, JitCredential), StoreError> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            service
                .issue_inner(&state, &target, principal_kind, principal_id, options)
                .await
        })
        .await
        .map_err(|_| StoreError::Refused)?
    }
    async fn issue_inner(
        &self,
        state: &VaultServerState,
        target: &JitTarget,
        principal_kind: String,
        principal_id: Id,
        options: IssueOptions,
    ) -> Result<(JitLease, JitCredential), StoreError> {
        let store = state.ext.jit_store();
        let config = target.config()?;
        let ttl = config.clamp_ttl(options.ttl_secs).map_err(jit_error)?;
        let now = floor_micros(Timestamp::now_utc())?;
        let seconds = unix(now)?;
        let mut lease = JitLease {
            id: Id::now_v7(),
            scope_id: target.scope_id,
            target_id: target.id,
            request_id: options.request_id,
            endpoint_fingerprint: None,
            principal_kind,
            principal_id,
            external_username: String::new(),
            lease_kind: target.target_kind.clone(),
            ssh_ca_id: None,
            ssh_cert_serial: None,
            expires_at: now
                + time::Duration::seconds(i64::try_from(ttl).map_err(|_| StoreError::Invalid)?),
            revoked_at: None,
            status: "pending".into(),
            credential_hash: [0; 32],
            created_at: now,
            updated_at: now,
            row_version: 0,
        };
        let db = matches!(
            config.provider(),
            TargetProvider::Postgres(_)
                | TargetProvider::Mysql(_)
                | TargetProvider::Mariadb(_)
                | TargetProvider::Mssql(_)
        );
        let prepared = if db {
            if self
                .db_override
                .read()
                .map_err(|_| StoreError::Refused)?
                .is_none()
            {
                lease.endpoint_fingerprint = Some(endpoint_url(target)?.1);
            }
            let p = DbDriver::<Executor>::prepare(&config, ttl, seconds).map_err(jit_error)?;
            lease.external_username.clone_from(&p.lease().username);
            lease.expires_at = timestamp(p.lease().expires_at)?;
            Some(p)
        } else {
            None
        };
        let vm = if let TargetProvider::SshVm(c) = config.provider() {
            if state.is_locked().await {
                return Err(StoreError::Refused);
            }
            let ca = state
                .ext
                .pki()
                .list::<SshCa>(target.scope_id, None)
                .await?
                .into_iter()
                .find(|ca| ca.name == c.ca_id.as_str() && ca.status == "active")
                .ok_or(StoreError::NotFound)?;
            let role = state
                .ext
                .pki()
                .list::<SshRole>(target.scope_id, Some(ca.id))
                .await?
                .into_iter()
                .find(|r| r.name == c.role_id.as_str() && r.status == "active")
                .ok_or(StoreError::NotFound)?;
            lease.ssh_ca_id = Some(ca.id);
            Some((ca, role))
        } else {
            None
        };
        // This committed row, including the generated DB username, precedes
        // every provider side effect. No target connection is opened earlier.
        store.reserve(&lease, ttl).await?;
        let issued = if let Some(prepared) = prepared {
            self.dispatch_db(state, target, &lease, prepared).await
        } else if let Some((ca, role)) = vm {
            self.issue_vm(state, &lease, &config, &options, &ca, &role, now)
                .await
        } else {
            self.issue_cloud(&config, &options.scopes, ttl, seconds)
                .await
        };
        // Reload serial committed atomically with VM signing, also after a
        // failed/indeterminate commit. Never infer success from a returned blob.
        let current = store.get::<JitLease>(lease.scope_id, lease.id).await;
        if let Ok(ref row) = current {
            lease.ssh_cert_serial = row.ssh_cert_serial;
        }
        match issued {
            Ok(credential) => {
                let activation = async {
                    current?;
                    let expires = timestamp(credential.expires_at)?;
                    store
                        .activate(
                            &lease,
                            credential.credential_hash,
                            expires,
                            floor_micros(Timestamp::now_utc())?,
                        )
                        .await?;
                    Ok::<_, StoreError>(expires)
                }
                .await;
                let expires = match activation {
                    Ok(expires) => expires,
                    Err(e) => {
                        let _ = self.revoke_inner(state, target, &lease, false).await;
                        return Err(e);
                    }
                };
                lease.status = "active".into();
                lease.credential_hash = credential.credential_hash;
                lease.expires_at = expires;
                if let Err(e) = audit_lease(state, &lease, "jit.issue").await {
                    let _ = self.revoke_inner(state, target, &lease, false).await;
                    return Err(e);
                }
                Ok((lease, credential))
            }
            Err(e) => {
                let _ = self.revoke_inner(state, target, &lease, false).await;
                Err(e)
            }
        }
    }
    async fn dispatch_db(
        &self,
        state: &VaultServerState,
        target: &JitTarget,
        lease: &JitLease,
        prepared: vaelguard_jit::db::PreparedDbIssue,
    ) -> Result<JitCredential, StoreError> {
        let injected = self
            .db_override
            .read()
            .map_err(|_| StoreError::Refused)?
            .is_some();
        let _guard = if injected {
            Some(self.injected_db_gate.lock().await)
        } else {
            None
        };
        let current: JitLease = state.ext.jit_store().get(lease.scope_id, lease.id).await?;
        if current.status != "pending" || current.revoked_at.is_some() {
            return Err(StoreError::Conflict);
        }
        // Production revalidates again AFTER taking the target lock. Do not
        // retain a vault session while the target adapter needs a vault read:
        // SQLite vault pools may have exactly one connection.
        match self.db(state, target, lease).await {
            Ok(driver) => driver
                .execute_prepared(prepared, unix(Timestamp::now_utc())?)
                .await
                .map_err(jit_error),
            Err(e) => Err(e),
        }
    }
    #[allow(clippy::too_many_arguments)]
    async fn issue_vm(
        &self,
        state: &VaultServerState,
        lease: &JitLease,
        config: &TargetConfig,
        options: &IssueOptions,
        ca: &SshCa,
        role: &SshRole,
        now: Timestamp,
    ) -> Result<JitCredential, StoreError> {
        let TargetProvider::SshVm(c) = config.provider() else {
            return Err(StoreError::Invalid);
        };
        let signer = state.ext.ssh_ca.load(state, lease.scope_id, ca.id).await?;
        let driver = VmDriver::new(
            signer,
            c.ca_id.clone(),
            c.role_id.clone(),
            role_policy(role).map_err(|_| StoreError::Invalid)?,
        );
        let request = SshSignRequest {
            public_key: options
                .public_key
                .as_ref()
                .ok_or(StoreError::Invalid)?
                .as_bytes()
                .to_vec(),
            principals: if options.principals.is_empty() {
                c.principals.clone()
            } else {
                options.principals.clone()
            },
            ttl_secs: config.clamp_ttl(options.ttl_secs).map_err(jit_error)?,
        };
        let seconds = unix(now)?;
        let mut credential = None;
        state
            .ext
            .pki()
            .sign_ssh_linked(
                lease.scope_id,
                ca.id,
                role.id,
                role.row_version,
                Some(lease.id),
                |serial| {
                    let issued = driver
                        .issue(config, &request, serial, seconds)
                        .map_err(jit_error)?;
                    let cert = SshCert {
                        id: Id::now_v7(),
                        scope_id: lease.scope_id,
                        ca_id: ca.id,
                        role_id: role.id,
                        serial,
                        cert_type: "user".into(),
                        key_id: format!("jit-{}", lease.id),
                        principals_json: serde_json::to_string(&request.principals)
                            .map_err(|_| StoreError::Invalid)?,
                        valid_after: seconds,
                        valid_before: issued.expires_at,
                        force_command: c
                            .force_command
                            .clone()
                            .or_else(|| role.force_command.clone()),
                        source_address: role.source_address.clone(),
                        cert_blob: issued
                            .certificate
                            .as_ref()
                            .ok_or(StoreError::Corrupt)?
                            .to_vec(),
                        status: "good".into(),
                        revoked_at: None,
                        created_at: now,
                        updated_at: now,
                    };
                    credential = Some(issued);
                    Ok(cert)
                },
            )
            .await?;
        credential.ok_or(StoreError::Corrupt)
    }
    /// Idempotent manual revocation, cancellation-resistant like issuance.
    pub async fn revoke(
        self: &Arc<Self>,
        state: VaultServerState,
        lease: JitLease,
    ) -> Result<(), StoreError> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let target = state
                .ext
                .jit_store()
                .get(lease.scope_id, lease.target_id)
                .await?;
            service.revoke_inner(&state, &target, &lease, false).await
        })
        .await
        .map_err(|_| StoreError::Refused)?
    }
    async fn revoke_inner(
        &self,
        state: &VaultServerState,
        target: &JitTarget,
        lease: &JitLease,
        expired: bool,
    ) -> Result<(), StoreError> {
        let config = target.config()?;
        let injected = self
            .db_override
            .read()
            .map_err(|_| StoreError::Refused)?
            .is_some()
            && matches!(
                config.provider(),
                TargetProvider::Postgres(_)
                    | TargetProvider::Mysql(_)
                    | TargetProvider::Mariadb(_)
                    | TargetProvider::Mssql(_)
            );
        let _guard = if injected {
            Some(self.injected_db_gate.lock().await)
        } else {
            None
        };
        let store = state.ext.jit_store();
        store
            .request_cleanup(
                lease.scope_id,
                lease.id,
                floor_micros(Timestamp::now_utc())?,
                None,
            )
            .await?;
        // Intent is now durable even if the KEK locked during failed issuance.
        // The intent transaction is released before awaiting the KEK lock.
        if matches!(config.provider(), TargetProvider::SshVm(_)) && state.is_locked().await {
            return Err(StoreError::Refused);
        }
        if matches!(
            config.provider(),
            TargetProvider::Postgres(_)
                | TargetProvider::Mysql(_)
                | TargetProvider::Mariadb(_)
                | TargetProvider::Mssql(_)
        ) {
            // Intent is already committed. Never retain a vault connection while
            // taking a provider lock: an issuer may hold that lock while doing
            // its authoritative vault read, even on a single-connection vault.
            let current: JitLease = store.get(lease.scope_id, lease.id).await?;
            if matches!(current.status.as_str(), "revoked" | "expired") {
                return Ok(());
            }
            let metadata = vaelguard_jit::JitLease {
                username: current.external_username.clone(),
                expires_at: unix(current.expires_at)?,
                serial: current.ssh_cert_serial,
                revoked: false,
            };
            self.db(state, target, &current)
                .await?
                .revoke(&config, &metadata)
                .await
                .map_err(jit_error)?;
        }
        let mut session = state
            .ext
            .pool
            .acquire_async()
            .await
            .map_err(|_| StoreError::Refused)?;
        let mut tx = session
            .begin_async(neotales_dbapi::TxOptions::default())
            .await
            .map_err(|_| StoreError::Refused)?;
        let authoritative = store
            .lock_operation(&mut *tx, lease.scope_id, lease.id)
            .await?;
        let lease = &authoritative;
        if matches!(lease.status.as_str(), "revoked" | "expired") {
            tx.commit_async().await.map_err(|_| StoreError::Refused)?;
            return Ok(());
        }
        let metadata = vaelguard_jit::JitLease {
            username: lease.external_username.clone(),
            expires_at: unix(lease.expires_at)?,
            serial: lease.ssh_cert_serial,
            revoked: false,
        };
        match config.provider() {
            TargetProvider::Postgres(_)
            | TargetProvider::Mysql(_)
            | TargetProvider::Mariadb(_)
            | TargetProvider::Mssql(_) => {}
            TargetProvider::SshVm(_) => {
                if let Some(serial) = lease.ssh_cert_serial {
                    let ca = lease.ssh_ca_id.ok_or(StoreError::Corrupt)?;
                    // Update the linked certificate in this SAME transaction:
                    // no stale empty serial and no signing/finalization race.
                    store
                        .revoke_ssh_operation(
                            &mut *tx,
                            lease.scope_id,
                            ca,
                            serial,
                            floor_micros(Timestamp::now_utc())?,
                        )
                        .await?;
                }
            }
            _ => {
                self.cloud()?.revoke(&mut metadata.clone());
            }
        }
        store
            .finish_operation(
                &mut *tx,
                lease,
                expired,
                floor_micros(Timestamp::now_utc())?,
            )
            .await?;
        tx.commit_async().await.map_err(|_| StoreError::Refused)?;
        drop(session);
        audit_lease(
            state,
            lease,
            if expired { "jit.expire" } else { "jit.revoke" },
        )
        .await
    }
    /// One complete bounded-page recovery pass. Individual failures remain
    /// selectable; locked SSH leases do not prevent other providers' cleanup.
    pub async fn reap_once(
        &self,
        state: &VaultServerState,
        now: Timestamp,
    ) -> Result<usize, StoreError> {
        let store: JitStore = state.ext.jit_store();
        let mut after = None;
        let mut count = 0;
        loop {
            let rows = store.overdue(now, after).await?;
            if rows.is_empty() {
                break;
            }
            for lease in rows {
                after = Some(lease.id);
                let target: JitTarget = store.get(lease.scope_id, lease.target_id).await?;
                if target.target_kind == "ssh_vm" && state.is_locked().await {
                    continue;
                }
                if !store
                    .request_cleanup(
                        lease.scope_id,
                        lease.id,
                        floor_micros(Timestamp::now_utc())?,
                        Some(now),
                    )
                    .await?
                {
                    continue;
                }
                let lease: JitLease = store.get(lease.scope_id, lease.id).await?;
                if self
                    .revoke_inner(
                        state,
                        &target,
                        &lease,
                        lease.status == "active" && lease.expires_at <= now,
                    )
                    .await
                    .is_ok()
                {
                    count += 1;
                }
            }
        }
        Ok(count)
    }
}

fn postgres_connection(
    parsed: &url::Url,
) -> Result<DbapiConnectionConfig, neotales_dbapi::DbError> {
    // The pinned PostgreSQL parser understands require, not libpq's verify-*
    // spellings. DBAPI's require connector always uses VerifiedTls::webpki()
    // (certificate chain AND hostname verification), so both aliases can use
    // it without weakening either policy. Keep the requested mode in the
    // endpoint URL/fingerprint; translate only at the connector boundary.
    let mut connector_url = parsed.clone();
    if matches!(
        parsed.query(),
        Some("sslmode=verify-ca" | "sslmode=verify-full")
    ) {
        connector_url.set_query(Some("sslmode=require"));
    }
    let connector_url = Zeroizing::new(connector_url.to_string());
    DbapiConnectionConfig::postgres_url(&connector_url)
}

fn endpoint_url(target: &JitTarget) -> Result<(Zeroizing<String>, [u8; 32]), StoreError> {
    let name = target
        .credential_env
        .as_deref()
        .ok_or(StoreError::Refused)?;
    let url = Zeroizing::new(std::env::var(name).map_err(|_| StoreError::Refused)?);
    normalize_endpoint(target.target_kind.as_str(), &url)
}

fn normalize_endpoint(kind: &str, url: &str) -> Result<(Zeroizing<String>, [u8; 32]), StoreError> {
    let mut parsed = url::Url::parse(url).map_err(|_| StoreError::Invalid)?;
    // Do not permit connection-query options to override routing after the
    // endpoint fingerprint/database check. Credentials may still rotate.
    if parsed.fragment().is_some() {
        return Err(StoreError::Invalid);
    }
    let mut tls_mode = None;
    if parsed.query().is_some() {
        let mut pairs = parsed.query_pairs();
        let (key, value) = pairs.next().ok_or(StoreError::Invalid)?;
        if kind != "postgres" || key != "sslmode" || pairs.next().is_some() {
            return Err(StoreError::Invalid);
        }
        let loopback = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            // Database schemes are non-special URLs: numeric IPv4 hosts are
            // represented as domains, without DNS resolution.
            Some(url::Host::Domain(host)) => host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback()),
            _ => false,
        };
        if !(matches!(value.as_ref(), "require" | "verify-ca" | "verify-full")
            || value == "disable" && loopback)
        {
            return Err(StoreError::Invalid);
        }
        tls_mode = Some(value.into_owned());
    }
    parsed.set_query(None);
    if let Some(mode) = &tls_mode {
        parsed.set_query(Some(&format!("sslmode={mode}")));
    }
    let host = parsed.host_str().ok_or(StoreError::Invalid)?;
    let port = parsed.port().unwrap_or(match kind {
        "postgres" => 5432,
        "mysql" | "mariadb" => 3306,
        "mssql" => 1433,
        _ => return Err(StoreError::Invalid),
    });
    // Only the non-secret endpoint identity is hashed. Rotating passwords does
    // not change it; repointing the reference fails closed until restored.
    // Preserve pre-upgrade queryless leases so cleanup still works.
    // Explicit modes use a disjoint version prefix and unambiguous encoding.
    let identity = if let Some(mode) = tls_mode {
        format!(
            "jit-endpoint-v2:{}",
            serde_json::to_string(&(kind, host, port, parsed.path(), mode))
                .map_err(|_| StoreError::Invalid)?
        )
    } else {
        format!("{kind}|{host}|{port}|{}", parsed.path())
    };
    // Pass exactly this normalized URL to every connector, never the original
    // spelling whose raw path could disagree with url::Url normalization.
    Ok((
        Zeroizing::new(parsed.to_string()),
        vaelguard_jit::credential_hash(identity.as_bytes()),
    ))
}

fn unix(v: Timestamp) -> Result<u64, StoreError> {
    u64::try_from(v.unix_timestamp()).map_err(|_| StoreError::Invalid)
}
fn timestamp(v: u64) -> Result<Timestamp, StoreError> {
    Timestamp::from_unix_timestamp(i64::try_from(v).map_err(|_| StoreError::Invalid)?)
        .map_err(|_| StoreError::Invalid)
}
fn jit_error(e: JitError) -> StoreError {
    match e {
        JitError::InvalidConfig | JitError::InvalidTtl | JitError::InvalidResponse => {
            StoreError::Invalid
        }
        JitError::PolicyDenied => StoreError::Denied,
        _ => StoreError::Refused,
    }
}
async fn audit_lease(
    state: &VaultServerState,
    lease: &JitLease,
    action: &str,
) -> Result<(), StoreError> {
    state
        .vault_store
        .append_audit(VaultAuditInput {
            id: Id::now_v7(),
            scope_id: Some(lease.scope_id),
            vault_id: None,
            actor_kind: ActorKind::System,
            actor_id: None,
            token_id: None,
            action: action.into(),
            subject_kind: Some("jit_lease".into()),
            subject_id: Some(lease.id),
            outcome: AuditOutcome::Ok,
            ip: None,
            user_agent: None,
            detail_code: Some(hex::encode(lease.credential_hash)),
            created_at: floor_micros(Timestamp::now_utc())?,
        })
        .await?;
    Ok(())
}

/// Spawn beside auto-lock; startup recovery is explicitly awaited by app boot.
#[must_use]
pub fn spawn_reaper(
    state: VaultServerState,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if state.ext.jit.reap_once(&state,Timestamp::now_utc()).await.is_err() {
                        tracing::warn!("JIT reaper pass unavailable; recovery will retry");
                    }
                },
                result = shutdown.changed() => {
                    if result.is_err() || *shutdown.borrow() {break;}
                }
            }
        }
    })
}

#[cfg(test)]
mod endpoint_tests {
    use super::{normalize_endpoint, postgres_connection};

    #[test]
    fn endpoint_url_tls_and_routing() {
        for host in ["127.0.0.1", "[::1]"] {
            assert!(
                normalize_endpoint("postgres", &format!("postgres://{host}/db?sslmode=disable"))
                    .is_ok()
            );
        }
        for host in [
            "localhost",
            "192.0.2.1",
            "db.example",
            "[::ffff:127.0.0.1]",
            "[2001:db8::1]",
        ] {
            assert!(
                normalize_endpoint("postgres", &format!("postgres://{host}/db?sslmode=disable"))
                    .is_err()
            );
            for mode in ["require", "verify-ca", "verify-full"] {
                assert!(
                    normalize_endpoint("postgres", &format!("postgres://{host}/db?sslmode={mode}"))
                        .is_ok()
                );
            }
        }
        for query in [
            "host=localhost",
            "hostaddr=127.0.0.1",
            "dbname=other",
            "options=x",
            "target_session_attrs=any",
            "sslmode=require&sslmode=require",
            "sslmode=REQUIRE",
            "sslmode=prefer",
            "sslmode=require&options=x",
            "",
        ] {
            assert!(
                normalize_endpoint("postgres", &format!("postgres://127.0.0.1/db?{query}"))
                    .is_err()
            );
        }
        assert!(normalize_endpoint("postgres", "postgres://127.0.0.1/db#fragment").is_err());
        for kind in ["mysql", "mariadb", "mssql"] {
            assert!(
                normalize_endpoint(kind, &format!("{kind}://127.0.0.1/db?sslmode=require"))
                    .is_err()
            );
        }
        assert_eq!(
            normalize_endpoint("postgres", "postgres://127.0.0.1/db")
                .unwrap()
                .1,
            vaelguard_jit::credential_hash(b"postgres|127.0.0.1|5432|/db")
        );
        let mut fingerprints = Vec::new();
        for query in [
            "",
            "?sslmode=disable",
            "?sslmode=require",
            "?sslmode=verify-ca",
            "?sslmode=verify-full",
        ] {
            let (url, hash) =
                normalize_endpoint("postgres", &format!("postgres://127.0.0.1/db{query}")).unwrap();
            assert_eq!(url.as_str(), format!("postgres://127.0.0.1/db{query}"));
            assert!(postgres_connection(&url::Url::parse(&url).unwrap()).is_ok());
            assert!(!fingerprints.contains(&hash));
            fingerprints.push(hash);
        }
    }
}
