use crate::JitError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Maximum untrusted configuration length.
pub const MAX_CONFIG_BYTES: usize = 8192;

/// Supported credential providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JitTargetKind {
    /// PostgreSQL role.
    Postgres,
    /// MySQL account.
    Mysql,
    /// MariaDB account.
    Mariadb,
    /// SQL Server login and database user.
    Mssql,
    /// AWS STS session.
    AwsSts,
    /// GCP IAM access token.
    GcpIam,
    /// Azure OAuth token.
    AzureOidc,
    /// OpenSSH user certificate.
    SshVm,
}

/// A strictly validated SQL identifier, never an SQL expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SqlIdentifier(String);
impl SqlIdentifier {
    /// Validate length, lowercase ASCII alphabet, and reserved words.
    ///
    /// # Errors
    /// Rejects invalid or reserved identifiers.
    pub fn parse(s: &str) -> Result<Self, JitError> {
        const RESERVED: &str = "all alter and as asc authorization backup begin between by case check column commit constraint create cross current_user database db_owner db_securityadmin db_accessadmin db_ddladmin delete deny desc distinct drop else end exec execute exists false fetch for foreign from full grant group having in index inner insert intersect into is join key left like limit login master mysql not null offset on or order outer primary public references revoke right role rollback root sa schema select session_user set sys system table temp then to top true truncate union unique update use user using values view when where with";
        // Conservative union of additional standard and target-dialect keywords.
        const ADDITIONAL_RESERVED: &str = "accessible add aggregate algorithm analyze any array asymmetric atomic attach audit before bigint binary both break browse bulk call cascade cascaded cast catalog change character char checkpoint close clustered coalesce collate collation columns comment compute condition connect connection contains containstable continue convert corresponding current current_catalog current_date current_role current_schema current_time current_timestamp cursor cycle data date day dbcc dec decimal declare default deferrable deferred delayed delimiter dense_rank describe deterministic disconnect disk double dual each elseif enclosed encoding encryption escape except exclude exclusive exit explain external extract failover file fillfactor float following force freetext freetexttable function generated get global goto groups identity identitycol identity_insert if ignore ilike immediate import initially inout input insensitive int integer interval isnull iterate kill lateral leading leave level linear lines lineno load local localtime localtimestamp lock loop match matched maxvalue merge minus minute modifies money natural national nchar nocheck none normalize notnull nth_value ntile numeric of off offsets only open opendatasource openquery openrowset openxml optimize option optionally out outfile over overlaps overlay partition percent percentile_cont percentile_disc pivot placing plan position precision prepare preserve procedure purge range rank read reads readtext real reconfigure recursive regexp release rename repeat replace replication require resignal restore restrict result return returning returns rlike row rowcount rowguidcol rows save savepoint scroll search second security serializable session setof show shutdown signal similar smallint some spatial specific sql sqlexception sqlstate sqlwarning ssl starting static statistics stored straight_join substring symmetric synonym system_user tablesample terminate textsize time timestamp tinyint trailing tran transaction translate translation trigger try_convert unbounded unnest unpivot unsigned until usage utc_date utc_time utc_timestamp vacuum valid validate varbinary varchar variadic varying verbose virtual waitfor while window within without write writetext xor year zerofill";
        if s.is_empty()
            || s.len() > 32
            || !s
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            || RESERVED.split_ascii_whitespace().any(|r| r == s)
            || ADDITIONAL_RESERVED.split_ascii_whitespace().any(|r| r == s)
        {
            return Err(JitError::InvalidConfig);
        }
        Ok(Self(s.into()))
    }
    /// Validated identifier text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl<'de> Deserialize<'de> for SqlIdentifier {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Server-owned database endpoint identifier, not a connection URL.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbConfig {
    /// Identifier resolved to a dedicated target pool by the caller.
    pub endpoint_id: SqlIdentifier,
    /// Database containing the granted role.
    pub database: SqlIdentifier,
    /// Exact role allowlist; no raw SQL grants.
    pub grant_roles: Vec<SqlIdentifier>,
}
/// AWS `AssumeRole` configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    /// Commercial AWS region; endpoint is derived, never supplied as a URL.
    pub region: String,
    /// Exact IAM role ARN.
    pub role_arn: String,
    /// Optional bounded session name.
    pub session_name: Option<String>,
    /// Optional inline session policy, which can only narrow the role.
    pub session_policy: Option<String>,
}
/// IAM Credentials configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpConfig {
    /// Service account email, not a URL or resource path.
    pub service_account: String,
    /// Target scope allowlist, additionally bounded by the built-in OAuth list.
    pub scopes: Vec<String>,
    /// Name of environment variable read only at issuance time.
    pub bearer_env: String,
}
/// Azure application identity configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AzureConfig {
    /// Allowlisted authority hostname, without scheme/path.
    pub authority_host: String,
    /// Tenant UUID (no discovery).
    pub tenant: String,
    /// Client UUID.
    pub client_id: String,
    /// Exact, allowlisted resource `.default` scopes.
    pub scopes: Vec<String>,
    /// Client secret or federated assertion environment variable name.
    pub credential_env: String,
    /// Exchange a workload assertion instead of a client secret.
    pub federated: bool,
}
/// SSH restrictions intersected with a server-resolved CA role.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmConfig {
    /// Server-resolved CA identifier.
    pub ca_id: SqlIdentifier,
    /// Server-resolved role identifier.
    pub role_id: SqlIdentifier,
    /// Exact principal allowlist.
    pub principals: Vec<String>,
    /// Mandatory command; conflicting commands fail closed.
    pub force_command: Option<String>,
    /// Comma-separated IP networks.
    pub source_address: Option<String>,
}
/// Provider-specific, unknown-field-rejecting configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "config",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum TargetProvider {
    /// PostgreSQL.
    Postgres(DbConfig),
    /// MySQL.
    Mysql(DbConfig),
    /// MariaDB.
    Mariadb(DbConfig),
    /// SQL Server.
    Mssql(DbConfig),
    /// AWS.
    AwsSts(AwsConfig),
    /// GCP.
    GcpIam(GcpConfig),
    /// Azure.
    AzureOidc(AzureConfig),
    /// SSH.
    SshVm(VmConfig),
}
/// Validated configuration. Construction is only through the bounded parser.
#[derive(Debug, Clone, Serialize)]
pub struct TargetConfig {
    max_ttl_secs: u64,
    provider: TargetProvider,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    max_ttl_secs: u64,
    provider: TargetProvider,
}
impl TargetConfig {
    /// Parse at most 8 KiB of non-secret JSON.
    ///
    /// # Errors
    /// Rejects unknown fields, URLs, raw credentials and invalid restrictions.
    pub fn parse(bytes: &[u8]) -> Result<Self, JitError> {
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(JitError::InvalidConfig);
        }
        let raw: RawTarget = serde_json::from_slice(bytes).map_err(|_| JitError::InvalidConfig)?;
        let target = Self {
            max_ttl_secs: raw.max_ttl_secs,
            provider: raw.provider,
        };
        target.validate()?;
        Ok(target)
    }
    /// Provider configuration, immutable after validation.
    #[must_use]
    pub fn provider(&self) -> &TargetProvider {
        &self.provider
    }
    /// Provider kind.
    #[must_use]
    pub fn kind(&self) -> JitTargetKind {
        match self.provider {
            TargetProvider::Postgres(_) => JitTargetKind::Postgres,
            TargetProvider::Mysql(_) => JitTargetKind::Mysql,
            TargetProvider::Mariadb(_) => JitTargetKind::Mariadb,
            TargetProvider::Mssql(_) => JitTargetKind::Mssql,
            TargetProvider::AwsSts(_) => JitTargetKind::AwsSts,
            TargetProvider::GcpIam(_) => JitTargetKind::GcpIam,
            TargetProvider::AzureOidc(_) => JitTargetKind::AzureOidc,
            TargetProvider::SshVm(_) => JitTargetKind::SshVm,
        }
    }
    /// Request may only shorten the target and provider hard ceiling.
    ///
    /// # Errors
    /// Zero lifetime is invalid. AWS lifetimes below 900 seconds are refused,
    /// never rounded upward beyond the caller's requested lifetime.
    pub fn clamp_ttl(&self, requested: u64) -> Result<u64, JitError> {
        let ttl = requested
            .min(self.max_ttl_secs)
            .min(if self.kind() == JitTargetKind::SshVm {
                43_200
            } else {
                3600
            });
        if ttl == 0 || (self.kind() == JitTargetKind::AwsSts && ttl < 900) {
            return Err(JitError::InvalidTtl);
        }
        Ok(ttl)
    }
    fn validate(&self) -> Result<(), JitError> {
        if self.max_ttl_secs == 0 {
            return Err(JitError::InvalidConfig);
        }
        let valid = match &self.provider {
            TargetProvider::Postgres(c)
            | TargetProvider::Mysql(c)
            | TargetProvider::Mariadb(c)
            | TargetProvider::Mssql(c) => {
                !c.grant_roles.is_empty()
                    && c.grant_roles.len() <= 32
                    && c.grant_roles
                        .iter()
                        .map(SqlIdentifier::as_str)
                        .collect::<BTreeSet<_>>()
                        .len()
                        == c.grant_roles.len()
            }
            TargetProvider::AwsSts(c) => {
                let parts: Vec<_> = c.role_arn.split(':').collect();
                let arn = parts.len() == 6
                    && parts[0..3] == ["arn", "aws", "iam"]
                    && parts[3].is_empty()
                    && parts[4].len() == 12
                    && parts[4].bytes().all(|b| b.is_ascii_digit())
                    && parts[5]
                        .strip_prefix("role/")
                        .is_some_and(|r| ascii_name(r, 1, 512, b"+=,.@_-/"));
                valid_region(&c.region)
                    && arn
                    && self.max_ttl_secs >= 900
                    && c.session_name
                        .as_ref()
                        .is_none_or(|s| ascii_name(s, 2, 64, b"+=,.@_-"))
                    && c.session_policy.as_ref().is_none_or(|s| {
                        s.len() <= 2048
                            && serde_json::from_str::<serde_json::Value>(s)
                                .is_ok_and(|v| v.is_object())
                    })
            }
            TargetProvider::GcpIam(c) => {
                valid_service_account(&c.service_account)
                    && env_name(&c.bearer_env)
                    && list_valid(&c.scopes, valid_gcp_scope)
            }
            TargetProvider::AzureOidc(c) => {
                c.authority_host == "login.microsoftonline.com"
                    && uuid_text(&c.tenant)
                    && uuid_text(&c.client_id)
                    && env_name(&c.credential_env)
                    && list_valid(&c.scopes, |s| {
                        matches!(
                            s,
                            "https://management.azure.com/.default"
                                | "https://graph.microsoft.com/.default"
                                | "https://vault.azure.net/.default"
                        )
                    })
            }
            TargetProvider::SshVm(c) => {
                list_valid(&c.principals, |s| ascii_name(s, 1, 128, b"_-@."))
                    && c.force_command.as_ref().is_none_or(|s| text_valid(s, 1024))
                    && c.source_address
                        .as_ref()
                        .is_none_or(|s| crate::vm::networks(s).is_ok())
            }
        };
        if valid {
            Ok(())
        } else {
            Err(JitError::InvalidConfig)
        }
    }
}
pub(crate) fn text_valid(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}
pub(crate) fn ascii_name(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}
fn env_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}
pub(crate) fn uuid_text(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn list_valid(values: &[String], check: impl Fn(&str) -> bool) -> bool {
    !values.is_empty()
        && values.len() <= 32
        && values.iter().all(|s| check(s))
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}
pub(crate) fn valid_region(s: &str) -> bool {
    // Closed commercial-region allowlist; do not accept attacker-defined DNS labels.
    matches!(
        s,
        "us-east-1"
            | "us-east-2"
            | "us-west-1"
            | "us-west-2"
            | "eu-west-1"
            | "eu-west-2"
            | "eu-west-3"
            | "eu-central-1"
            | "eu-central-2"
            | "eu-north-1"
            | "eu-south-1"
            | "eu-south-2"
            | "ap-south-1"
            | "ap-south-2"
            | "ap-southeast-1"
            | "ap-southeast-2"
            | "ap-southeast-3"
            | "ap-southeast-4"
            | "ap-northeast-1"
            | "ap-northeast-2"
            | "ap-northeast-3"
            | "ca-central-1"
            | "ca-west-1"
            | "sa-east-1"
            | "af-south-1"
            | "me-south-1"
            | "me-central-1"
            | "il-central-1"
    )
}
pub(crate) fn valid_service_account(s: &str) -> bool {
    s.strip_suffix(".iam.gserviceaccount.com")
        .and_then(|s| s.split_once('@'))
        .is_some_and(|(name, project)| {
            ascii_name(name, 1, 64, b"-") && ascii_name(project, 1, 63, b"-")
        })
}
fn valid_gcp_scope(s: &str) -> bool {
    matches!(
        s,
        "https://www.googleapis.com/auth/cloud-platform"
            | "https://www.googleapis.com/auth/cloud-platform.read-only"
            | "https://www.googleapis.com/auth/devstorage.read_only"
            | "https://www.googleapis.com/auth/devstorage.read_write"
            | "https://www.googleapis.com/auth/compute.readonly"
    )
}
