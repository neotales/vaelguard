//! Offline driver contract tests. All credential strings are synthetic fixtures.
use async_trait::async_trait;
use serde_json::{Value, json};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use vaelguard_jit::{cloud::*, db::*, vm::*, *};
use vaelguard_pki::{
    CaAlgorithm, GeneratedSshCa, PkiError, SignedSshCert, SshCaSigner, SshCertType, SshRolePolicy,
    SshSignRequest, create_ssh_ca, sign_ssh_certificate,
};
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_000;
const END: &str = "2023-11-14T22:28:20Z"; // NOW + 900
const AWS_XML: &[u8] = br#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>fixture-access-id</AccessKeyId><SecretAccessKey>fixture-secret-key</SecretAccessKey><SessionToken>fixture-session-token</SessionToken><Expiration>2023-11-14T22:28:20Z</Expiration></Credentials></AssumeRoleResult><ResponseMetadata><RequestId>fixture</RequestId></ResponseMetadata></AssumeRoleResponse>"#;
const GCP_JSON: &[u8] =
    br#"{"accessToken":"fixture-gcp-token","expireTime":"2023-11-14T22:28:20Z"}"#;
const AZURE_JSON: &[u8] =
    br#"{"access_token":"fixture-azure-token","expires_in":900,"token_type":"Bearer"}"#;

fn secret(s: &str) -> SecretText {
    SecretText::new(Zeroizing::new(s.into()))
}
struct FixedClock(i128);
impl CloudClock for FixedClock {
    fn unix_time_nanos(&self) -> Result<i128, JitError> {
        Ok(self.0)
    }
}
fn target(kind: &str, max: u64, config: Value) -> TargetConfig {
    let mut document = json!({"max_ttl_secs":max,"provider":{"kind":kind,"config":null}});
    document["provider"]["config"] = config;
    TargetConfig::parse(document.to_string().as_bytes()).unwrap()
}
fn db_target(kind: &str) -> TargetConfig {
    target(
        kind,
        1800,
        json!({"endpoint_id":"target_pool","database":"appdb","grant_roles":["app_readonly"]}),
    )
}
fn aws_target() -> TargetConfig {
    target(
        "aws_sts",
        3600,
        json!({"region":"us-east-1","role_arn":"arn:aws:iam::123456789012:role/jit","session_name":"fixture-session","session_policy":"{\"Version\":\"2012-10-17\",\"Statement\":[]}"}),
    )
}
fn gcp_target() -> TargetConfig {
    target(
        "gcp_iam",
        3600,
        json!({"service_account":"jit@fixture-project.iam.gserviceaccount.com","scopes":["https://www.googleapis.com/auth/cloud-platform.read-only"],"bearer_env":"JIT_GCP_BEARER"}),
    )
}
fn azure_target(federated: bool) -> TargetConfig {
    target(
        "azure_oidc",
        3600,
        json!({"authority_host":"login.microsoftonline.com","tenant":"00000000-0000-0000-0000-000000000001","client_id":"00000000-0000-0000-0000-000000000002","scopes":["https://management.azure.com/.default"],"credential_env":"JIT_AZURE_CREDENTIAL","federated":federated}),
    )
}
fn vm_target(max: u64, command: Option<&str>, source: Option<&str>) -> TargetConfig {
    target(
        "ssh_vm",
        max,
        json!({"ca_id":"ca_fixture","role_id":"role_fixture","principals":["alice","bob"],"force_command":command,"source_address":source}),
    )
}
fn mutate_invalid(t: &TargetConfig, field: &str, value: Value) {
    let mut document = serde_json::to_value(t).unwrap();
    document["provider"]["config"][field] = value;
    assert_eq!(
        TargetConfig::parse(&serde_json::to_vec(&document).unwrap()).unwrap_err(),
        JitError::InvalidConfig
    );
}

#[test]
fn config_unknown_fields_secrets_urls_and_size_rejected() {
    let t = db_target("postgres");
    for (field, value) in [
        ("url", json!("https://db.example")),
        ("password", json!("fixture")),
        ("grant_sql", json!("ALL")),
    ] {
        mutate_invalid(&t, field, value);
    }
    let mut document = serde_json::to_value(t).unwrap();
    document["extra"] = json!(true);
    assert!(TargetConfig::parse(&serde_json::to_vec(&document).unwrap()).is_err());
    document.as_object_mut().unwrap().remove("extra");
    document["provider"]["extra"] = json!(true);
    assert!(TargetConfig::parse(&serde_json::to_vec(&document).unwrap()).is_err());
    assert!(TargetConfig::parse(&vec![b' '; MAX_CONFIG_BYTES + 1]).is_err());
    assert!(TargetConfig::parse(br#"{"max_ttl_secs":1,"max_ttl_secs":2,"provider":{}}"#).is_err());
    for kind in ["postgres", "mysql", "mariadb", "mssql"] {
        let t = db_target(kind);
        mutate_invalid(&t, "endpoint_id", json!("postgres://localhost/secrets"));
        mutate_invalid(&t, "database", json!("appdb;drop table users"));
        mutate_invalid(&t, "grant_roles", json!(["select"]));
        mutate_invalid(&t, "grant_roles", json!(["app_readonly", "app_readonly"]));
    }
}
#[test]
fn sql_identifiers_are_strict_and_reserved_names_denied() {
    for name in [
        "",
        "UPPER",
        "a-b",
        "a.b",
        "x y",
        "x' OR 1=1",
        "x;drop",
        "x\"",
        "ümlaut",
        "a\n",
        "select",
        "create",
        "user",
        "root",
        "public",
        "sa",
    ] {
        assert!(SqlIdentifier::parse(name).is_err(), "{name:?}");
    }
    assert!(SqlIdentifier::parse(&"a".repeat(33)).is_err());
    for name in ["app_readonly", "a", "abc123", "_role", "123"] {
        assert_eq!(SqlIdentifier::parse(name).unwrap().as_str(), name);
    }
}
#[test]
fn ttl_only_shortens_never_rounds_aws_up() {
    let db = db_target("postgres");
    assert_eq!(db.clamp_ttl(20), Ok(20));
    assert_eq!(db.clamp_ttl(u64::MAX), Ok(1800));
    assert_eq!(db.clamp_ttl(0), Err(JitError::InvalidTtl));
    let huge = target(
        "postgres",
        u64::MAX,
        json!({"endpoint_id":"pool","database":"appdb","grant_roles":["readonly"]}),
    );
    assert_eq!(huge.clamp_ttl(u64::MAX), Ok(3600));
    assert_eq!(
        vm_target(u64::MAX, None, None).clamp_ttl(u64::MAX),
        Ok(43_200)
    );
    assert_eq!(aws_target().clamp_ttl(899), Err(JitError::InvalidTtl));
    assert_eq!(aws_target().clamp_ttl(900), Ok(900));
    assert_eq!(gcp_target().clamp_ttl(u64::MAX), Ok(3600));
    assert_eq!(azure_target(false).clamp_ttl(12), Ok(12));
}
#[test]
fn cloud_target_allowlists_are_closed() {
    let aws = aws_target();
    for region in [
        "evil.example",
        "us-east-1.evil",
        "https://sts.us-east-1.amazonaws.com",
    ] {
        mutate_invalid(&aws, "region", json!(region));
    }
    for arn in [
        "arn:aws:iam::123456789012:user/jit",
        "https://example.com",
        "arn:aws:iam::123:role/jit",
    ] {
        mutate_invalid(&aws, "role_arn", json!(arn));
    }
    mutate_invalid(&aws, "session_name", json!("name\nheader"));
    mutate_invalid(&aws, "session_policy", json!("not JSON"));
    let gcp = gcp_target();
    mutate_invalid(
        &gcp,
        "service_account",
        json!("a@project.iam.gserviceaccount.com/../../evil"),
    );
    mutate_invalid(&gcp, "scopes", json!(["https://attacker.invalid/scope"]));
    mutate_invalid(&gcp, "bearer_env", json!("a=fixture"));
    let azure = azure_target(false);
    for host in [
        "https://login.microsoftonline.com",
        "login.microsoftonline.com.evil",
        "localhost",
        "http://127.0.0.1",
    ] {
        mutate_invalid(&azure, "authority_host", json!(host));
    }
    mutate_invalid(&azure, "tenant", json!("common"));
    mutate_invalid(
        &azure,
        "scopes",
        json!(["https://attacker.invalid/.default"]),
    );
    mutate_invalid(&azure, "client_secret", json!("fixture"));
}
#[test]
fn outbound_urls_https_allowlist_and_code_only_loopback() {
    for url in [
        "http://sts.us-east-1.amazonaws.com/",
        "https://example.com/",
        "https://sts.evil.amazonaws.com/",
        "https://login.microsoftonline.com.evil/",
        "https://user:pass@iamcredentials.googleapis.com/",
        "https://iamcredentials.googleapis.com:444/",
        "https://iamcredentials.googleapis.com/?q=1",
        "https://iamcredentials.googleapis.com/#fragment",
        "http://127.0.0.1/",
        "https://127.0.0.1/",
    ] {
        assert!(validate_cloud_url(url, false).is_err(), "{url}");
    }
    for url in [
        "https://sts.us-east-1.amazonaws.com/",
        "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/jit@fixture-project.iam.gserviceaccount.com:generateAccessToken",
        "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/oauth2/v2.0/token",
    ] {
        assert!(validate_cloud_url(url, false).is_ok());
    }
    assert!(validate_cloud_url("http://127.0.0.1:8888/", true).is_ok());
    assert!(validate_cloud_url("http://[::1]:8888/", true).is_ok());
    assert!(validate_cloud_url("http://localhost:8888/", true).is_err());
    assert!(validate_cloud_url("http://192.0.2.1:8888/", true).is_err());
    assert!(ReqwestTokenExchanger::new(false).is_ok());
    for url in [
        "https://sts.us-east-1.amazonaws.com/other-operation",
        "https://iamcredentials.googleapis.com/",
        "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/discovery",
    ] {
        assert!(validate_cloud_url(url, false).is_err());
    }
}
async fn loopback_response(response: Vec<u8>) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0; 4096];
        let _ = socket.read(&mut buffer).await;
        // Oversized-response tests may close the connection before all bytes arrive.
        let _ = socket.write_all(&response).await;
    });
    (url, task)
}
fn empty_request(url: String) -> CloudHttpRequest {
    CloudHttpRequest {
        url,
        headers: std::collections::BTreeMap::new(),
        body: Zeroizing::new(Vec::new()),
    }
}
#[tokio::test]
async fn production_transport_loopback_redirect_and_streaming_body_limits() {
    let transport = ReqwestTokenExchanger::new(true).unwrap();
    let (url, server) = loopback_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
    )
    .await;
    assert_eq!(
        transport
            .send(empty_request(url))
            .await
            .unwrap()
            .body
            .as_slice(),
        b"{}"
    );
    server.await.unwrap();
    let (url, server) = loopback_response(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/not-followed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()).await;
    assert_eq!(
        transport.send(empty_request(url)).await.unwrap().status,
        302
    );
    server.await.unwrap();
    let (url, server) = loopback_response(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_CLOUD_BODY_BYTES + 1
        )
        .into_bytes(),
    )
    .await;
    assert_eq!(
        transport.send(empty_request(url)).await.unwrap_err(),
        JitError::InvalidResponse
    );
    server.await.unwrap();
    let mut chunked = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
        MAX_CLOUD_BODY_BYTES + 1
    )
    .into_bytes();
    chunked.extend(vec![b'a'; MAX_CLOUD_BODY_BYTES + 1]);
    chunked.extend_from_slice(b"\r\n0\r\n\r\n");
    let (url, server) = loopback_response(chunked).await;
    assert_eq!(
        transport.send(empty_request(url)).await.unwrap_err(),
        JitError::InvalidResponse
    );
    server.await.unwrap();
}
#[tokio::test]
async fn production_transport_rejects_oversized_requests_and_conflicting_authority() {
    let transport = ReqwestTokenExchanger::new(false).unwrap();
    let url = "https://sts.us-east-1.amazonaws.com/";
    let mut request = empty_request(url.into());
    request.body = Zeroizing::new(vec![0; MAX_CLOUD_BODY_BYTES + 1]);
    assert_eq!(
        transport.send(request).await.unwrap_err(),
        JitError::InvalidConfig
    );
    let mut request = empty_request(url.into());
    request.headers.insert("Host".into(), secret("example.com"));
    assert_eq!(
        transport.send(request).await.unwrap_err(),
        JitError::InvalidConfig
    );
    let mut request = empty_request(url.into());
    request
        .headers
        .insert("Host".into(), secret("sts.us-east-1.amazonaws.com"));
    request
        .headers
        .insert("host".into(), secret("sts.us-east-1.amazonaws.com"));
    assert_eq!(
        transport.send(request).await.unwrap_err(),
        JitError::InvalidConfig
    );
    let debug = format!(
        "{:?}",
        empty_request("https://userinfo:fixture-sensitive@example.com/private".into())
    );
    assert!(!debug.contains("fixture-sensitive"));
    assert!(!debug.contains("private"));
}
#[test]
fn entropy_generation_and_redaction() {
    let mut usernames = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let username = generate_username().unwrap();
        assert!(username.starts_with("vg_jit_"));
        assert!(username.len() <= 32);
        assert!(SqlIdentifier::parse(&username).is_ok());
        assert!(usernames.insert(username));
        let password = generate_password().unwrap();
        assert_eq!(password.expose().len(), 43);
        assert!(
            password
                .expose()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        );
        assert_eq!(format!("{password:?}"), "SecretText([redacted])");
        assert_ne!(credential_hash(password.expose().as_bytes()), [0; 32]);
    }
    assert_eq!(
        crate_hash(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
fn crate_hash() -> String {
    use std::fmt::Write;
    let mut output = String::new();
    for byte in credential_hash(b"abc") {
        write!(output, "{byte:02x}").unwrap();
    }
    output
}
#[derive(Clone, Default)]
struct RecordingDb {
    batches: Arc<Mutex<Vec<Vec<String>>>>,
    fail_next: Arc<AtomicBool>,
}
#[async_trait]
impl DbExecutor for RecordingDb {
    async fn execute(&self, statements: &[DbStatement]) -> Result<(), JitError> {
        for s in statements {
            for p in &s.parameters {
                assert!(!s.sql.contains(p.expose()) || p.expose().starts_with("vg_jit_"));
                assert!(
                    !format!("{s:?}").contains(p.expose()) || p.expose().starts_with("vg_jit_")
                );
                assert_eq!(format!("{p:?}"), "SecretText([redacted])");
            }
        }
        self.batches
            .lock()
            .unwrap()
            .push(statements.iter().map(|s| s.sql.clone()).collect());
        if self.fail_next.swap(false, Ordering::SeqCst) {
            Err(JitError::Database)
        } else {
            Ok(())
        }
    }
}
#[tokio::test]
async fn database_issue_and_idempotent_revoke_all_dialects() {
    for (kind, create, grant, drop) in [
        ("postgres", "CREATE ROLE", "GRANT", "DROP ROLE IF EXISTS"),
        ("mysql", "CREATE USER", "GRANT", "DROP USER IF EXISTS"),
        ("mariadb", "CREATE USER", "GRANT", "DROP USER IF EXISTS"),
        ("mssql", "CREATE LOGIN", "ALTER ROLE", "DROP LOGIN"),
    ] {
        let executor = RecordingDb::default();
        let driver = DbDriver::new(executor.clone());
        let t = db_target(kind);
        let credential = driver.issue(&t, 900, NOW).await.unwrap();
        let password = credential.secret.as_ref().unwrap().expose();
        assert_eq!(credential.expires_at, NOW + 900);
        assert!(!format!("{credential:?}").contains(password));
        assert_eq!(
            credential.credential_hash,
            credential_hash(password.as_bytes())
        );
        let lease = JitLease {
            username: credential.username.clone(),
            expires_at: credential.expires_at,
            serial: None,
            revoked: false,
        };
        driver.revoke(&t, &lease).await.unwrap();
        driver.revoke(&t, &lease).await.unwrap();
        let batches = executor.batches.lock().unwrap();
        let sql = batches[0].join("\n");
        assert!(sql.contains(create), "{sql}");
        assert!(sql.contains(grant), "{sql}");
        assert!(!sql.contains(password));
        assert!(batches[1].join("\n").contains(drop));
        assert_eq!(batches[1], batches[2]);
        if kind == "postgres" {
            assert!(sql.contains("VALID UNTIL"));
            assert!(sql.contains("$1, $2, $3"));
            assert!(batches[1].join("\n").contains("DROP OWNED"));
        } else if kind == "mssql" {
            assert!(sql.contains("@P1"));
            assert!(sql.contains("CREATE USER"));
        } else {
            assert!(sql.contains("IDENTIFIED BY ?"));
            assert!(sql.contains("SET DEFAULT ROLE"));
        }
    }
}
#[tokio::test]
async fn database_partial_failure_attempts_compensation_without_leaking() {
    for kind in ["postgres", "mysql", "mariadb", "mssql"] {
        let executor = RecordingDb::default();
        executor.fail_next.store(true, Ordering::SeqCst);
        let driver = DbDriver::new(executor.clone());
        let error = driver.issue(&db_target(kind), 900, NOW).await.unwrap_err();
        assert_eq!(error, JitError::Database);
        assert_eq!(error.to_string(), "JIT database operation failed");
        assert_eq!(executor.batches.lock().unwrap().len(), 2);
    }
}
#[tokio::test]
async fn database_preparation_exposes_pending_metadata_before_provider_call() {
    let executor = RecordingDb::default();
    let driver = DbDriver::new(executor.clone());
    let t = db_target("postgres");
    let prepared = DbDriver::<RecordingDb>::prepare(&t, 900, NOW).unwrap();
    let pending = prepared.lease().clone();
    assert!(pending.username.starts_with("vg_jit_"));
    assert_eq!(pending.expires_at, NOW + 900);
    assert!(executor.batches.lock().unwrap().is_empty());
    assert!(format!("{prepared:?}").contains("[redacted]"));
    let credential = driver.execute_prepared(prepared, NOW + 1).await.unwrap();
    assert_eq!(credential.username, pending.username);
    let prepared = DbDriver::<RecordingDb>::prepare(&t, 900, NOW).unwrap();
    let count = executor.batches.lock().unwrap().len();
    assert_eq!(
        driver
            .execute_prepared(prepared, NOW + 900)
            .await
            .unwrap_err(),
        JitError::InvalidTtl
    );
    assert_eq!(executor.batches.lock().unwrap().len(), count);
}
#[test]
fn database_templates_reject_unrelated_principals() {
    let t = db_target("postgres");
    for name in [
        "root",
        "vg_jit_x;drop",
        "vg_jit_abc",
        "vg_jit_aaaaaaaaaaaaaaaaaaaaaaaA",
    ] {
        assert!(issue_statements(&t, name, &secret("fixture"), NOW + 100).is_err());
        assert!(revoke_statements(&t, name).is_err());
    }
    assert!(revoke_statements(&aws_target(), &generate_username().unwrap()).is_err());
}

#[derive(Clone)]
struct RecordingPool {
    dialect: neotales_dbapi::Dialect,
    acquisitions: Arc<std::sync::atomic::AtomicUsize>,
    parameters: Arc<std::sync::atomic::AtomicUsize>,
    sql: Arc<Mutex<Vec<String>>>,
}
impl RecordingPool {
    fn new(dialect: neotales_dbapi::Dialect) -> Self {
        Self {
            dialect,
            acquisitions: Arc::default(),
            parameters: Arc::default(),
            sql: Arc::default(),
        }
    }
}
impl neotales_dbapi::Pool for RecordingPool {
    fn capabilities(&self) -> neotales_dbapi::Capabilities {
        neotales_dbapi::Capabilities::default()
    }
    fn dialect(&self) -> Option<neotales_dbapi::Dialect> {
        Some(self.dialect)
    }
    fn acquire_async(&self) -> neotales_dbapi::DbFuture<'_, Box<dyn neotales_dbapi::Session>> {
        self.acquisitions.fetch_add(1, Ordering::SeqCst);
        let pool = self.clone();
        Box::pin(
            async move { Ok(Box::new(RecordingSession(pool)) as Box<dyn neotales_dbapi::Session>) },
        )
    }
}
struct RecordingSession(RecordingPool);
impl neotales_dbapi::Session for RecordingSession {
    fn dialect(&self) -> Option<neotales_dbapi::Dialect> {
        Some(self.0.dialect)
    }
    fn execute_async<'a>(
        &'a mut self,
        sql: &'a str,
        options: neotales_dbapi::QueryOptions,
    ) -> neotales_dbapi::DbFuture<'a, u64> {
        Box::pin(async move {
            let (_, parameters) = options.resolve_for_dialect(sql, self.0.dialect)?;
            self.0
                .parameters
                .fetch_add(parameters.len(), Ordering::SeqCst);
            self.0.sql.lock().unwrap().push(sql.into());
            for parameter in parameters.iter() {
                assert!(!format!("{parameter:?}").contains("fixture"));
            }
            Ok(0)
        })
    }
    fn fetch_async<'a>(
        &'a mut self,
        _: &'a str,
        _: neotales_dbapi::QueryOptions,
    ) -> neotales_dbapi::DbFuture<'a, Box<dyn neotales_dbapi::Reader + 'a>> {
        Box::pin(async {
            Err(neotales_dbapi::DbError::new(
                neotales_dbapi::ErrorKind::Unsupported,
            ))
        })
    }
    fn execute_trusted_script_async<'a>(
        &'a mut self,
        _: &'a str,
        _: neotales_dbapi::QueryOptions,
    ) -> neotales_dbapi::DbFuture<'a, ()> {
        Box::pin(async {
            Err(neotales_dbapi::DbError::new(
                neotales_dbapi::ErrorKind::Unsupported,
            ))
        })
    }
    fn begin_async<'a>(
        &'a mut self,
        _: neotales_dbapi::TxOptions,
    ) -> neotales_dbapi::DbFuture<'a, Box<dyn neotales_dbapi::Transaction<'a> + 'a>> {
        Box::pin(async {
            Err(neotales_dbapi::DbError::new(
                neotales_dbapi::ErrorKind::Unsupported,
            ))
        })
    }
}
#[tokio::test]
async fn dbapi_pool_adapter_keeps_one_session_and_binds_password() {
    let pool = RecordingPool::new(neotales_dbapi::Dialect::Postgres);
    let driver = DbDriver::new(PoolExecutor::new(Arc::new(pool.clone())));
    let credential = driver
        .issue(&db_target("postgres"), 900, NOW)
        .await
        .unwrap();
    assert_eq!(pool.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(pool.parameters.load(Ordering::SeqCst), 3);
    assert!(
        !pool
            .sql
            .lock()
            .unwrap()
            .join("\n")
            .contains(credential.secret.as_ref().unwrap().expose())
    );
}
#[tokio::test]
async fn unsupported_pool_issuance_does_not_dispatch_or_compensate() {
    use neotales_dbapi::Dialect;
    for (kind, dialect) in [
        ("mysql", Dialect::MySql),
        ("mariadb", Dialect::MariaDb),
        ("mssql", Dialect::Mssql),
    ] {
        let pool = RecordingPool::new(dialect);
        let driver = DbDriver::new(PoolExecutor::new(Arc::new(pool.clone())));
        let error = driver.issue(&db_target(kind), 900, NOW).await.unwrap_err();
        assert_eq!(error, JitError::UnsupportedProvider);
        assert_eq!(pool.acquisitions.load(Ordering::SeqCst), 1);
        assert!(pool.sql.lock().unwrap().is_empty());
        let lease = JitLease {
            username: generate_username().unwrap(),
            expires_at: NOW + 900,
            serial: None,
            revoked: false,
        };
        if kind != "mssql" {
            driver.revoke(&db_target(kind), &lease).await.unwrap();
            assert_eq!(pool.sql.lock().unwrap().len(), 1);
            assert!(pool.sql.lock().unwrap()[0].starts_with("DROP USER IF EXISTS "));
        }
    }
}

struct MockHttp {
    inspect: Box<dyn Fn(&CloudHttpRequest) + Send + Sync>,
    response: &'static [u8],
    status: u16,
}
#[async_trait]
impl CloudTokenExchanger for MockHttp {
    async fn send(&self, request: CloudHttpRequest) -> Result<CloudHttpResponse, JitError> {
        assert!(validate_cloud_url(&request.url, false).is_ok());
        let debug = format!("{request:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("fixture-token"));
        (self.inspect)(&request);
        Ok(CloudHttpResponse {
            status: self.status,
            body: Zeroizing::new(self.response.to_vec()),
        })
    }
}
fn form_pairs(request: &CloudHttpRequest) -> std::collections::HashMap<String, String> {
    url::form_urlencoded::parse(&request.body)
        .into_owned()
        .collect()
}
fn aws_credentials() -> AwsCredentials {
    AwsCredentials {
        access_key_id: secret("AKIDEXAMPLE"),
        secret_access_key: secret("fixture-signing-key"),
        session_token: Some(secret("fixture-source-token")),
    }
}
#[tokio::test]
async fn aws_sigv4_request_and_xml_response() {
    let mock = MockHttp {
        response: AWS_XML,
        status: 200,
        inspect: Box::new(|request| {
            assert_eq!(request.url, "https://sts.us-east-1.amazonaws.com/");
            let auth = request.headers["authorization"].expose();
            assert!(auth.starts_with(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20231114/us-east-1/sts/aws4_request, "
            ));
            assert!(
                auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token")
            );
            let signature = auth.split("Signature=").nth(1).unwrap();
            // Independent Python hashlib/hmac reference over these fixture bytes.
            assert_eq!(
                signature,
                "8109927b86177dff3ed4567c6b1b15f9ec9803d17a07512ee5cd867890ce5c46"
            );
            assert!(signature.bytes().all(|b| b.is_ascii_hexdigit()));
            assert_eq!(request.headers["x-amz-date"].expose(), "20231114T221320Z");
            let pairs = form_pairs(request);
            assert_eq!(pairs["Action"], "AssumeRole");
            assert_eq!(pairs["DurationSeconds"], "3600");
            assert_eq!(pairs["RoleSessionName"], "fixture-session");
            assert!(pairs.contains_key("Policy"));
        }),
    };
    let driver = CloudDriver::new(mock);
    let credential = driver
        .issue_aws(&aws_target(), u64::MAX, NOW, &aws_credentials())
        .await
        .unwrap();
    assert_eq!(
        credential.access_key_id.as_ref().unwrap().expose(),
        "fixture-access-id"
    );
    assert_eq!(
        credential.secret_access_key.as_ref().unwrap().expose(),
        "fixture-secret-key"
    );
    assert_eq!(
        credential.session_token.as_ref().unwrap().expose(),
        "fixture-session-token"
    );
    assert_eq!(credential.expires_at, NOW + 900);
    assert!(format!("{credential:?}").contains("[redacted]"));
    assert!(!format!("{credential:?}").contains("fixture-"));
    assert_eq!(
        credential.credential_hash,
        credential_hash(b"fixture-session-token")
    );
}
#[tokio::test]
async fn aws_source_token_with_whitespace_is_rejected_before_dispatch() {
    let driver = CloudDriver::new(MockHttp {
        response: AWS_XML,
        status: 200,
        inspect: Box::new(|_| panic!("must not dispatch")),
    });
    let mut credentials = aws_credentials();
    credentials.session_token = Some(secret("fixture  token"));
    assert_eq!(
        driver
            .issue_aws(&aws_target(), 900, NOW, &credentials)
            .await
            .unwrap_err(),
        JitError::MissingCredential
    );
}
#[tokio::test]
async fn gcp_scope_subset_json_and_bearer_exchange() {
    let mock = MockHttp {
        response: GCP_JSON,
        status: 200,
        inspect: Box::new(|request| {
            assert!(
                request
                    .url
                    .ends_with("jit@fixture-project.iam.gserviceaccount.com:generateAccessToken")
            );
            assert_eq!(
                request.headers["authorization"].expose(),
                "Bearer fixture-token"
            );
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["lifetime"], "900s");
            assert_eq!(
                body["scope"],
                json!(["https://www.googleapis.com/auth/cloud-platform.read-only"])
            );
        }),
    };
    let driver = CloudDriver::new(mock);
    let c = driver
        .issue_gcp(&gcp_target(), &[], 900, NOW, &secret("fixture-token"))
        .await
        .unwrap();
    assert_eq!(c.secret.as_ref().unwrap().expose(), "fixture-gcp-token");
    assert_eq!(c.expires_at, NOW + 900);
    assert_eq!(
        driver
            .issue_gcp(
                &gcp_target(),
                &["https://attacker.invalid".into()],
                900,
                NOW,
                &secret("fixture-token")
            )
            .await
            .unwrap_err(),
        JitError::PolicyDenied
    );
}
#[tokio::test]
async fn azure_client_and_workload_exchanges() {
    for federated in [false, true] {
        let mock = MockHttp {
            response: AZURE_JSON,
            status: 200,
            inspect: Box::new(move |request| {
                assert!(
                    request
                        .url
                        .starts_with("https://login.microsoftonline.com/00000000-")
                );
                assert!(request.url.ends_with("/oauth2/v2.0/token"));
                let pairs = form_pairs(request);
                assert_eq!(pairs["grant_type"], "client_credentials");
                assert_eq!(pairs["scope"], "https://management.azure.com/.default");
                assert_eq!(
                    pairs[if federated {
                        "client_assertion"
                    } else {
                        "client_secret"
                    }],
                    "fixture-token"
                );
                assert_eq!(pairs.contains_key("client_assertion_type"), federated);
                assert!(!pairs.contains_key(if federated {
                    "client_secret"
                } else {
                    "client_assertion"
                }));
            }),
        };
        let driver = CloudDriver::with_clock(mock, FixedClock(i128::from(NOW) * 1_000_000_000));
        let c = driver
            .issue_azure(
                &azure_target(federated),
                &[],
                900,
                NOW,
                &secret("fixture-token"),
            )
            .await
            .unwrap();
        assert_eq!(c.secret.as_ref().unwrap().expose(), "fixture-azure-token");
        assert_eq!(c.expires_at, NOW + 900);
        assert_eq!(
            driver
                .issue_azure(
                    &azure_target(federated),
                    &["https://evil.invalid/.default".into()],
                    900,
                    NOW,
                    &secret("fixture-token")
                )
                .await
                .unwrap_err(),
            JitError::PolicyDenied
        );
    }
}
#[tokio::test]
async fn azure_actual_receipt_time_preserves_original_request_deadline() {
    for receipt in [
        i128::from(NOW + 1) * 1_000_000_000,
        i128::from(NOW) * 1_000_000_000 + 1,
    ] {
        let driver = CloudDriver::with_clock(
            MockHttp {
                response: AZURE_JSON,
                status: 200,
                inspect: Box::new(|_| {}),
            },
            FixedClock(receipt),
        );
        assert_eq!(
            driver
                .issue_azure(
                    &azure_target(false),
                    &[],
                    900,
                    NOW,
                    &secret("fixture-token")
                )
                .await
                .unwrap_err(),
            JitError::InvalidResponse
        );
        let credential = driver
            .issue_azure(
                &azure_target(false),
                &[],
                901,
                NOW,
                &secret("fixture-token"),
            )
            .await
            .unwrap();
        assert_eq!(credential.expires_at, NOW + 901);
    }
}
#[tokio::test]
async fn cloud_errors_are_category_only_and_revoke_is_logical_idempotent() {
    let driver = CloudDriver::new(MockHttp {
        response: br#"{"error":"fixture-sensitive-upstream-body"}"#,
        status: 401,
        inspect: Box::new(|_| {}),
    });
    let error = driver
        .issue_gcp(&gcp_target(), &[], 900, NOW, &secret("fixture-token"))
        .await
        .unwrap_err();
    assert_eq!(error, JitError::Unavailable);
    assert!(!error.to_string().contains("fixture"));
    let mut lease = JitLease {
        username: String::new(),
        expires_at: NOW + 900,
        serial: None,
        revoked: false,
    };
    driver.revoke(&mut lease);
    driver.revoke(&mut lease);
    assert!(lease.revoked);
}
#[test]
fn parsers_bound_lifetimes_and_reject_missing_malformed_oversized_material() {
    let aws_json = json!({"Credentials":{"AccessKeyId":"fixture-access","SecretAccessKey":"fixture-key","SessionToken":"fixture-token","Expiration":END},"AssumedRoleUser":{}});
    assert!(parse_aws_response(&serde_json::to_vec(&aws_json).unwrap(), NOW, NOW + 900).is_ok());
    assert!(parse_aws_response(AWS_XML, NOW, NOW + 899).is_err());
    assert!(parse_gcp_response(GCP_JSON, NOW, NOW + 899).is_err());
    assert!(parse_azure_response(AZURE_JSON, NOW, NOW + 899).is_err());
    assert!(parse_aws_response(AWS_XML, NOW + 900, NOW + 3600).is_err());
    for bytes in [
        &b""[..],
        b"{}",
        b"null",
        b"[]",
        b"<bad>",
        b"<AssumeRoleResponse/>",
        b"\xff",
    ] {
        assert!(parse_aws_response(bytes, NOW, NOW + 3600).is_err());
        assert!(parse_gcp_response(bytes, NOW, NOW + 3600).is_err());
        assert!(parse_azure_response(bytes, NOW, NOW + 3600).is_err());
    }
    let huge = vec![b'a'; MAX_CLOUD_BODY_BYTES + 1];
    assert!(parse_aws_response(&huge, NOW, NOW + 3600).is_err());
    assert!(parse_gcp_response(&huge, NOW, NOW + 3600).is_err());
    assert!(parse_azure_response(&huge, NOW, NOW + 3600).is_err());
    let empty = format!(r#"{{"accessToken":"","expireTime":"{END}"}}"#);
    assert!(parse_gcp_response(empty.as_bytes(), NOW, NOW + 3600).is_err());
    assert!(
        parse_azure_response(
            br#"{"access_token":"fixture","expires_in":0,"token_type":"Bearer"}"#,
            NOW,
            NOW + 3600
        )
        .is_err()
    );
    assert!(
        parse_azure_response(
            br#"{"access_token":"fixture","expires_in":900,"token_type":"MAC"}"#,
            NOW,
            NOW + 3600
        )
        .is_err()
    );
    assert!(parse_azure_response(AZURE_JSON, u64::MAX, u64::MAX).is_err());
    let deep = format!(
        "<AssumeRoleResponse>{}{}</AssumeRoleResponse>",
        "<x>".repeat(30),
        "</x>".repeat(30)
    );
    assert!(parse_aws_response(deep.as_bytes(), NOW, NOW + 3600).is_err());
    let with_dtd = [b"<!DOCTYPE x [<!ENTITY x 'a'>]>".as_slice(), AWS_XML].concat();
    assert!(parse_aws_response(&with_dtd, NOW, NOW + 3600).is_err());
    let duplicate = String::from_utf8(AWS_XML.to_vec()).unwrap().replace(
        "</SessionToken>",
        "</SessionToken><SessionToken>duplicate</SessionToken>",
    );
    assert!(parse_aws_response(duplicate.as_bytes(), NOW, NOW + 3600).is_err());
    let fractional = format!(
        r#"{{"accessToken":"fixture","expireTime":"{}"}}"#,
        END.replace('Z', ".000000001Z")
    );
    assert!(parse_gcp_response(fractional.as_bytes(), NOW, NOW + 900).is_err());
    assert_eq!(
        parse_gcp_response(fractional.as_bytes(), NOW, NOW + 901)
            .unwrap()
            .expires_at,
        NOW + 901
    );
    let fractional_aws = String::from_utf8(AWS_XML.to_vec())
        .unwrap()
        .replace(END, &END.replace('Z', ".000000001Z"));
    assert!(parse_aws_response(fractional_aws.as_bytes(), NOW, NOW + 900).is_err());
}
#[test]
fn all_secret_holders_have_handwritten_redaction() {
    let c = parse_azure_response(AZURE_JSON, NOW, NOW + 900).unwrap();
    let creds = aws_credentials();
    let request = CloudHttpRequest {
        url: "https://iamcredentials.googleapis.com/".into(),
        headers: std::collections::BTreeMap::from([(
            "authorization".into(),
            secret("fixture-sensitive"),
        )]),
        body: Zeroizing::new(b"fixture-sensitive".to_vec()),
    };
    let response = CloudHttpResponse {
        status: 200,
        body: Zeroizing::new(b"fixture-sensitive".to_vec()),
    };
    let statement = DbStatement {
        sql: "SELECT $1".into(),
        parameters: vec![secret("fixture-sensitive")],
    };
    for debug in [
        format!("{c:?}"),
        format!("{creds:?}"),
        format!("{request:?}"),
        format!("{response:?}"),
        format!("{statement:?}"),
        format!("{:?}", secret("fixture-sensitive")),
    ] {
        assert!(debug.contains("[redacted]"), "{debug}");
        assert!(!debug.contains("fixture-sensitive"));
        assert!(!debug.contains("fixture-signing-key"));
        assert!(!debug.contains("fixture-azure-token"));
    }
    for error in [
        JitError::InvalidConfig,
        JitError::PolicyDenied,
        JitError::InvalidTtl,
        JitError::Crypto,
        JitError::Database,
        JitError::Unavailable,
        JitError::InvalidResponse,
        JitError::MissingCredential,
        JitError::UnsupportedProvider,
    ] {
        assert!(!format!("{error} {error:?}").contains("fixture"));
    }
}

struct RealSigner(GeneratedSshCa);
impl SshCaSigner for RealSigner {
    fn sign(
        &self,
        role: &SshRolePolicy,
        request: &SshSignRequest,
        serial: u64,
        now: u64,
    ) -> Result<SignedSshCert, PkiError> {
        sign_ssh_certificate(
            self.0.private_key_pkcs8.as_bytes(),
            self.0.algorithm,
            role,
            request,
            serial,
            now,
            false,
        )
    }
}
fn role() -> SshRolePolicy {
    SshRolePolicy {
        cert_type: SshCertType::User,
        ttl_secs: 600,
        max_ttl_secs: 1200,
        allowed_principals: vec!["alice".into(), "charlie".into()],
        allowed_extensions: vec!["permit-pty".into()],
        force_command: Some("/usr/bin/true".into()),
        source_address: Some("10.0.0.0/8".into()),
    }
}
#[test]
#[allow(clippy::too_many_lines)] // Keep each algorithm's full issuance contract together.
fn real_ed25519_and_p256_vm_certificates_verify_and_narrow() {
    use neotales_x509::ssh_cert::{
        CertificateType, VerificationPolicy, verify_certificate_with_policy,
    };
    for alg in [CaAlgorithm::Ed25519, CaAlgorithm::EcP256] {
        let ca = create_ssh_ca(alg, false).unwrap();
        let ca_public = ca.public_key.clone();
        let subject = create_ssh_ca(alg, false).unwrap();
        let driver = VmDriver::new(
            RealSigner(ca),
            SqlIdentifier::parse("ca_fixture").unwrap(),
            SqlIdentifier::parse("role_fixture").unwrap(),
            role(),
        );
        let request = SshSignRequest {
            public_key: subject.public_key,
            principals: vec!["alice".into()],
            ttl_secs: 900,
        };
        let target = vm_target(800, Some("/usr/bin/true"), Some("10.2.0.0/16"));
        let credential = driver.issue(&target, &request, 42, NOW).unwrap();
        assert_eq!(credential.expires_at, NOW + 600);
        assert_eq!(credential.serial, Some(42));
        let wire = credential.certificate.as_ref().unwrap();
        let policy = VerificationPolicy::new(&ca_public, CertificateType::User, "alice", NOW)
            .allow_force_command_for_caller_enforcement(true)
            .client_ip("10.2.0.1".parse().unwrap());
        verify_certificate_with_policy(wire, &policy).unwrap();
        let disallowed_ip =
            VerificationPolicy::new(&ca_public, CertificateType::User, "alice", NOW)
                .allow_force_command_for_caller_enforcement(true)
                .client_ip("192.0.2.1".parse().unwrap());
        assert!(verify_certificate_with_policy(wire, &disallowed_ip).is_err());
        assert!(
            verify_certificate_with_policy(
                wire,
                &VerificationPolicy::new(&ca_public, CertificateType::User, "bob", NOW)
                    .allow_force_command_for_caller_enforcement(true)
                    .client_ip("10.2.0.1".parse().unwrap())
            )
            .is_err()
        );
        assert!(
            verify_certificate_with_policy(
                wire,
                &VerificationPolicy::new(&ca_public, CertificateType::User, "alice", NOW + 600)
                    .allow_force_command_for_caller_enforcement(true)
                    .client_ip("10.2.0.1".parse().unwrap())
            )
            .is_err()
        );
        assert!(
            wire.windows(b"10.2.0.0/16".len())
                .any(|w| w == b"10.2.0.0/16")
        );
        assert!(
            wire.windows(b"/usr/bin/true".len())
                .any(|w| w == b"/usr/bin/true")
        );
        assert!(format!("{credential:?}").contains("[redacted]"));
        let short = driver
            .issue(
                &target,
                &SshSignRequest {
                    ttl_secs: 40,
                    ..request.clone()
                },
                43,
                NOW,
            )
            .unwrap();
        assert_eq!(short.expires_at, NOW + 40);
        for principal in ["bob", "charlie", "mallory"] {
            assert_eq!(
                driver
                    .issue(
                        &target,
                        &SshSignRequest {
                            principals: vec![principal.into()],
                            ..request.clone()
                        },
                        44,
                        NOW
                    )
                    .unwrap_err(),
                JitError::PolicyDenied
            );
        }
        assert_eq!(
            driver
                .issue(&vm_target(800, Some("/bin/sh"), None), &request, 45, NOW)
                .unwrap_err(),
            JitError::PolicyDenied
        );
        assert_eq!(
            driver
                .issue(
                    &vm_target(800, None, Some("192.0.2.0/24")),
                    &request,
                    46,
                    NOW
                )
                .unwrap_err(),
            JitError::PolicyDenied
        );
        let inherited = driver
            .issue(&vm_target(800, None, None), &request, 47, NOW)
            .unwrap();
        assert!(
            inherited
                .certificate
                .as_ref()
                .unwrap()
                .windows(b"10.0.0.0/8".len())
                .any(|w| w == b"10.0.0.0/8")
        );
        assert!(driver.issue(&target, &request, 48, u64::MAX).is_err());
    }
}
#[test]
fn vm_hard_cap_even_when_ssh_role_is_longer() {
    let ca = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    let subject = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    let mut r = role();
    r.ttl_secs = 86_400;
    r.max_ttl_secs = 86_400;
    let driver = VmDriver::new(
        RealSigner(ca),
        SqlIdentifier::parse("ca_fixture").unwrap(),
        SqlIdentifier::parse("role_fixture").unwrap(),
        r,
    );
    let req = SshSignRequest {
        public_key: subject.public_key,
        principals: vec!["alice".into()],
        ttl_secs: u64::MAX,
    };
    assert_eq!(
        driver
            .issue(&vm_target(u64::MAX, None, None), &req, 50, NOW)
            .unwrap()
            .expires_at,
        NOW + 43_200
    );
    mutate_invalid(
        &vm_target(100, None, None),
        "source_address",
        json!("0.0.0.0/99"),
    );
    mutate_invalid(&vm_target(100, None, None), "principals", json!([]));
}

#[derive(Default)]
struct RecordingRevoker {
    serials: Mutex<Vec<u64>>,
    fail: AtomicBool,
}
impl SshCertificateRevoker for RecordingRevoker {
    fn revoke(&self, ca_id: &SqlIdentifier, serial: u64) -> Result<(), JitError> {
        assert_eq!(ca_id.as_str(), "ca_fixture");
        if self.fail.load(Ordering::SeqCst) {
            return Err(JitError::Unavailable);
        }
        self.serials.lock().unwrap().push(serial);
        Ok(())
    }
}
#[test]
fn vm_revoke_is_idempotent_and_preserves_retry_on_persistence_failure() {
    let ca = create_ssh_ca(CaAlgorithm::Ed25519, false).unwrap();
    let driver = VmDriver::new(
        RealSigner(ca),
        SqlIdentifier::parse("ca_fixture").unwrap(),
        SqlIdentifier::parse("role_fixture").unwrap(),
        role(),
    );
    let target = vm_target(900, None, None);
    let revoker = RecordingRevoker::default();
    let mut lease = JitLease {
        username: String::new(),
        expires_at: NOW + 600,
        serial: Some(90),
        revoked: false,
    };
    revoker.fail.store(true, Ordering::SeqCst);
    assert!(driver.revoke(&target, &mut lease, &revoker).is_err());
    assert!(!lease.revoked);
    revoker.fail.store(false, Ordering::SeqCst);
    driver.revoke(&target, &mut lease, &revoker).unwrap();
    driver.revoke(&target, &mut lease, &revoker).unwrap();
    assert!(lease.revoked);
    assert_eq!(*revoker.serials.lock().unwrap(), vec![90]);
}
