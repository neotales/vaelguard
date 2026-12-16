//! Async HTTP client for `vaelguard-server` supporting both browser-session+CSRF and API key auth.
//!
//! Mark 2 surface: every route lives under `/api/v1/**` (plus `GET /health`,
//! `GET /session`, and `POST /sign-in` from the hardened auth router) and every
//! payload is a [`vaelguard_core::api`] DTO. Security properties are unchanged
//! from Mark 1: `rustls` with webpki roots, redirects disabled, session+CSRF
//! or Bearer API-key authentication, redacted `Debug`, zeroized credentials.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use vaelguard_core::api::{
    CapabilitiesDto, CertDetailDto, CertSummaryDto, CreateApiKeyRequestDto,
    CreateApiKeyResponseDto, CreateCertDto, CreateGrantDto, CreateGroupDto, CreateKeyDto,
    CreateSecretDto, CreateVaultDto, GrantDto, GroupDto, KeyDetailDto, KeySummaryDto,
    ListApiKeysResponseDto, ListAuditResponseDto, ListChangesResponseDto, ListGrantsResponseDto,
    ListRolesResponseDto, ListSecretVersionsResponseDto, ListSecretsResponseDto,
    ListTemplatesResponseDto, ListVaultsResponseDto, MeDto, MemberDto, MemberGroupDto,
    MemberShareCreateDto, MemberShareRedeemDto, MemberShareRedeemResponseDto, ReorderRequest,
    RevealSecretRequestDto, RevealedSecretDto, RowVersionRequestDto, SecretDetailDto,
    SecretFieldDto, SecretSummaryDto, SecretTagDto, SecretVersionSummaryDto, SshSignRequestDto,
    SshSignResponseDto, SyncSeqResponseDto, SystemStatusDto, TemplateDto, UnlockRequestDto,
    UpdateCertDto, UpdateGroupDto, UpdateKeyDto, UpdateSecretDto, UpdateVaultDto, VaultDto,
    VaultHealthDto, VgResolveRequest, VgResolveResponse, WireSecretText,
};
use vaelguard_core::{
    Id, MemberRole, MemberState, SecretBytes, SecretText, VgUri, parse_rfc3339_micros,
};
use zeroize::Zeroizing;

use crate::error::ClientError;

/// Authentication mode held by [`RemoteClient`].
#[derive(Clone)]
enum RemoteAuth {
    Anonymous,
    Session {
        session_cookie_name: String,
        csrf_cookie_name: String,
        session: Option<SecretText>,
        csrf: Option<SecretText>,
    },
    ApiKey(SecretText),
}

impl fmt::Debug for RemoteAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("RemoteAuth::Anonymous"),
            Self::Session {
                session_cookie_name,
                csrf_cookie_name,
                session,
                csrf,
            } => f
                .debug_struct("RemoteAuth::Session")
                .field("session_cookie_name", session_cookie_name)
                .field("csrf_cookie_name", csrf_cookie_name)
                .field("has_session", &session.is_some())
                .field("has_csrf", &csrf.is_some())
                .finish(),
            Self::ApiKey(_) => f.write_str("RemoteAuth::ApiKey([redacted])"),
        }
    }
}

/// Async HTTP client for a remote `vaelguard-server` instance.
///
/// Uses `reqwest` with `rustls-tls-webpki-roots` and redirects disabled by default.
#[derive(Clone)]
pub struct RemoteClient {
    http: Client,
    base_url: String,
    origin: String,
    auth: Arc<RwLock<RemoteAuth>>,
}

impl fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteClient")
            .field("base_url", &self.base_url)
            .field("origin", &self.origin)
            .field("auth", &"[redacted]")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
struct SignInBody<'a> {
    email: &'a str,
    password: WireSecretText,
}

/// Public authentication capabilities advertised by a server (`GET /api/v1/auth/mode`).
#[derive(Debug, Clone, Deserialize)]
pub struct AuthModeDto {
    /// Authentication mode: standalone, vaelspire, or hybrid.
    pub mode: String,
    /// Whether built-in identity is enabled.
    pub standalone_enabled: bool,
    /// Whether external identity is enabled.
    pub vaelspire_enabled: bool,
}

/// Metadata search filters for `GET /api/v1/search` (strict server grammar).
#[derive(Debug, Clone, Default)]
pub struct RemoteSearchQuery {
    /// Text to match against metadata (`q`).
    pub query: String,
    /// Optional kind filter (`secret`, `cert`, `key`, `login`, `note`, `passkey`, `pki`, `jit`, `*`).
    pub kind: Option<String>,
    /// Optional vault filter (vault UUID or slug).
    pub vault: Option<String>,
    /// Optional remote backend mount filter.
    pub backend: Option<String>,
    /// Optional group filter (group UUID, group prefix, or `root`).
    pub group: Option<String>,
    /// Optional secret-type filter.
    pub secret_type: Option<String>,
    /// Optional canonical URL-origin filter.
    pub url_origin: Option<String>,
    /// Optional strict tag filter (`key` or `key=value`).
    pub tag: Option<String>,
    /// Optional status filter (`live`, `trashed`, `disabled`, `expired`, ...).
    pub status: Option<String>,
    /// Optional expiring-within-days bound.
    pub expiring_within_days: Option<u32>,
    /// Optional sort order (`path`, `updated`, `expiry`, `kind`).
    pub sort: Option<String>,
    /// Maximum number of results.
    pub limit: Option<usize>,
}

/// One authorized metadata search hit (`GET /api/v1/search`).
///
/// Native hits carry UUID identifiers; remote-backend hits carry only a
/// string entry id and a `null` vault, hence the loose identifier types.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteSearchHit {
    /// Secret/entry identifier (UUID string for native hits).
    #[serde(default)]
    pub secret_id: String,
    /// Owning vault UUID (`None` for remote-backend hits).
    #[serde(default)]
    pub vault_id: Option<Id>,
    /// Full canonical secret key.
    #[serde(default)]
    pub key: String,
    /// Leaf segment.
    #[serde(default)]
    pub leaf_key: String,
    /// Parent group UUID (`None` = root or remote backend).
    #[serde(default)]
    pub group_id: Option<Id>,
    /// Template identifier.
    #[serde(default)]
    pub secret_type: String,
    /// Strict `key=value` tags.
    #[serde(default)]
    pub tags: Vec<SecretTagDto>,
    /// Plaintext username, when set.
    #[serde(default)]
    pub username: Option<String>,
    /// Derived canonical URL origin, when applicable.
    #[serde(default)]
    pub url_origin: Option<String>,
    /// Field keys / metadata surfaces that matched.
    #[serde(default)]
    pub matched_fields: Vec<String>,
}

/// Facet counts computed strictly from authorized search hits.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RemoteSearchFacets {
    /// Hit counts by secret type.
    #[serde(default)]
    pub secret_types: BTreeMap<String, usize>,
    /// Hit counts by tag (`key=value`).
    #[serde(default)]
    pub tags: BTreeMap<String, usize>,
    /// Hit counts by vault slug.
    #[serde(default)]
    pub vaults: BTreeMap<String, usize>,
    /// Hit counts by kind.
    #[serde(default)]
    pub kinds: BTreeMap<String, usize>,
}

/// Search results with facets and the pre-truncation hit total.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct RemoteSearchResponse {
    /// Authorized metadata hits (already truncated to the requested limit).
    #[serde(default)]
    pub hits: Vec<RemoteSearchHit>,
    /// Facet counts over all authorized matching hits.
    #[serde(default)]
    pub facets: RemoteSearchFacets,
    /// Total authorized matching hits before truncation.
    #[serde(default)]
    pub total: usize,
    /// Retained for Mark 1 callers: the Mark 2 server always reports complete
    /// results for the searched vaults/backends it was asked about.
    #[serde(default)]
    pub incomplete: bool,
}

/// Alias spelling out the Mark 2 search response DTO.
pub type SearchResponseDto = RemoteSearchResponse;

/// Public SSH identity derived from an `ssh`-typed remote secret by reading
/// only its plaintext `public_key` field (never calling reveal).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSshIdentity {
    /// Owning secret identifier.
    pub secret_id: Id,
    /// Full canonical secret key.
    pub key: String,
    /// Item title (leaf segment).
    pub title: String,
    /// Full `authorized_keys` public key line.
    pub public_key_line: String,
    /// Decoded SSH wire public blob.
    pub wire_public_blob: Vec<u8>,
    /// SSH algorithm name (first token of the public line).
    pub algorithm: String,
    /// Public-key comment (remaining tokens), possibly empty.
    pub comment: String,
}

/// `POST /api/v1/member-shares` creation response (token shown once, redacted in `Debug`).
#[derive(Serialize, Deserialize)]
pub struct MemberShareCreatedDto {
    /// Share UUID.
    pub share_id: Id,
    /// Opaque high-entropy share token (delivered once; redacted in `Debug`).
    pub token: WireSecretText,
    /// Expiry timestamp (RFC3339).
    pub expires_at: String,
    /// Optional maximum view count.
    pub max_views: Option<u64>,
    /// Pinned item `row_version`.
    pub pinned_row_version: u64,
    /// Fixed projection targets.
    pub projection: Vec<String>,
}

impl fmt::Debug for MemberShareCreatedDto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberShareCreatedDto")
            .field("share_id", &self.share_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("max_views", &self.max_views)
            .field("pinned_row_version", &self.pinned_row_version)
            .field("projection", &self.projection)
            .finish()
    }
}

/// One member-share summary row (`GET /api/v1/member-shares`; never carries the token digest).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MemberShareSummaryDto {
    /// Share UUID.
    pub share_id: Id,
    /// Issuing member principal UUID.
    pub issuer_principal_id: Id,
    /// Named recipient member principal UUID.
    pub recipient_principal_id: Id,
    /// Target vault UUID.
    pub vault_id: Id,
    /// Target domain (`secret`, `cert`, or `key`).
    pub domain: vaelguard_core::ShareDomain,
    /// Target item UUID.
    pub item_id: Id,
    /// Pinned item `row_version`.
    pub pinned_row_version: u64,
    /// Fixed projection targets.
    #[serde(default)]
    pub projection: Vec<String>,
    /// Creation timestamp (RFC3339).
    pub created_at: String,
    /// Expiry timestamp (RFC3339).
    pub expires_at: String,
    /// Optional maximum view count.
    pub max_views: Option<u64>,
    /// Atomic view counter.
    pub view_count: u64,
    /// Revocation timestamp (RFC3339), if revoked.
    pub revoked_at: Option<String>,
}

/// `GET /api/v1/members` response entry (auth membership projection).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MembershipDto {
    /// Membership UUID.
    pub membership_id: Id,
    /// Member user UUID.
    pub user_id: Id,
    /// Member email address.
    pub email: String,
    /// Membership status text.
    pub status: String,
    /// Assigned role names.
    #[serde(default)]
    pub roles: Vec<String>,
}

/// `POST /api/v1/vault-members` request (scope `vault_member` row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CreateVaultMemberDto {
    /// Member principal UUID.
    pub principal_id: Id,
    /// Optional member role (defaults to `member` server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<MemberRole>,
    /// Optional member state (defaults to `active` server-side).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<MemberState>,
}

/// `PATCH /api/v1/vault-members/{principal_id}` request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct UpdateVaultMemberDto {
    /// Optional replacement role.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<MemberRole>,
    /// Optional replacement state.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<MemberState>,
    /// Optional expected `row_version` (CAS; falls back to `If-Match`, then current).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_row_version: Option<u64>,
}

/// Non-secret icon metadata (`GET|PUT /api/v1/vaults/{vault_id}/icons/{icon_id}` JSON form).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IconMetaDto {
    /// Icon identifier (built-in slug or custom `UUIDv7` string).
    pub id: String,
    /// Icon kind text (`built_in` or `custom_png`).
    pub kind: String,
    /// Pixel width for custom PNGs.
    pub width: Option<u16>,
    /// Pixel height for custom PNGs.
    pub height: Option<u16>,
    /// Lowercase hex SHA-256 of the canonical PNG bytes.
    pub sha256: Option<String>,
}

/// Response of `POST /api/v1/templates/{secret_type}/retire`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct RetiredTemplateDto {
    /// Retired template identifier.
    pub secret_type: String,
    /// Retired revision.
    pub revision: i64,
    /// Lifecycle state after the call (`retired`).
    pub state: String,
}

/// Detailed version response (`GET .../secrets/{secret_id}/versions/{row_version}`).
#[derive(Debug, PartialEq, Eq, Deserialize)]
pub struct SecretVersionDetailDto {
    /// Version summary projection (flattened on the wire).
    #[serde(flatten)]
    pub version: SecretVersionSummaryDto,
    /// Custom-field descriptors captured in the snapshot (values never included).
    #[serde(default)]
    pub fields: Vec<SecretFieldDto>,
}

/// `GET /api/v1/vaults/{vault_id}/secrets/{secret_id}/attachments` response.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListAttachmentsResponseDto {
    /// Attachment manifest entries.
    pub attachments: Vec<vaelguard_core::api::AttachmentMetaDto>,
}

#[derive(Deserialize)]
struct ListVaultMembersWire {
    members: Vec<MemberDto>,
}

#[derive(Deserialize)]
struct ListMemberGroupsWire {
    member_groups: Vec<MemberGroupDto>,
}

#[derive(Deserialize)]
struct ListMembershipsWire {
    members: Vec<MembershipDto>,
}

#[derive(Deserialize)]
struct ListMemberSharesWire {
    shares: Vec<MemberShareSummaryDto>,
}

#[derive(Deserialize)]
struct ListGroupsWire {
    groups: Vec<GroupDto>,
}

#[derive(Deserialize)]
struct ListCertsWire {
    certs: Vec<CertSummaryDto>,
}

#[derive(Deserialize)]
struct ListKeysWire {
    keys: Vec<KeySummaryDto>,
}

impl RemoteClient {
    /// Construct an unauthenticated client targeting `base_url` (e.g. `http://127.0.0.1:8787`).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `base_url` is not a valid `http://` or `https://` URL.
    pub fn new(base_url: &str) -> Result<Self, ClientError> {
        let parsed = Url::parse(base_url).map_err(|_| ClientError::InvalidInput("invalid URL"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(ClientError::InvalidInput("URL must be http or https"));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return Err(ClientError::InvalidInput(
                "base_url must not contain credentials, query, or fragment",
            ));
        }
        if parsed.scheme() == "http" {
            let is_loopback = match parsed.host() {
                Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                Some(Host::Ipv4(v4)) => v4.is_loopback(),
                Some(Host::Ipv6(v6)) => v6.is_loopback(),
                None => false,
            };
            if !is_loopback {
                return Err(ClientError::InvalidInput(
                    "plain http:// is only allowed for loopback hosts",
                ));
            }
        }
        let origin = parsed.origin().unicode_serialization();
        let trimmed = base_url.trim_end_matches('/').to_owned();
        // Workspace intentionally standardizes on the `ring` rustls provider (no OpenSSL / aws-lc-rs).
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ClientError::Transport)?;

        Ok(Self {
            http,
            base_url: trimmed,
            origin,
            auth: Arc::new(RwLock::new(RemoteAuth::Anonymous)),
        })
    }

    /// Construct a client authenticated with a Bearer API key (never sends `Cookie` headers).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `base_url` is invalid or `api_key` is empty.
    pub fn with_api_key(base_url: &str, api_key: SecretText) -> Result<Self, ClientError> {
        if api_key.is_empty()
            || api_key
                .as_bytes()
                .iter()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(ClientError::InvalidInput("invalid API key"));
        }
        let client = Self::new(base_url)?;
        *client.auth.write().map_err(|_| ClientError::Transport)? = RemoteAuth::ApiKey(api_key);
        Ok(client)
    }

    /// Base URL string (without trailing slash).
    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    // -- Generic authenticated JSON helpers -------------------------------------
    //
    // Operational CLI commands (`pki`, `jit`, `wrap`, `kdbx`, `backend`,
    // `access_policy`, `api`) call server routes that have no typed SDK
    // wrapper; these helpers keep that traffic on the same auth/CSRF/status
    // pipeline as the typed methods below. `path` is an absolute API path
    // such as `/api/v1/vaults/{vault_id}/...` (query string included).

    /// Authenticated `GET` returning decoded JSON.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP (mapped by status) or decode failure.
    pub async fn get_json<R: DeserializeOwned>(&self, path: &str) -> Result<R, ClientError> {
        self.request_json(Method::GET, path, Option::<&()>::None)
            .await
    }

    /// Authenticated `POST` with a JSON body returning decoded JSON.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP (mapped by status) or decode failure.
    pub async fn post_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, ClientError> {
        self.request_json(Method::POST, path, Some(body)).await
    }

    /// Authenticated `PUT` with a JSON body returning decoded JSON.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP (mapped by status) or decode failure.
    pub async fn put_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, ClientError> {
        self.request_json(Method::PUT, path, Some(body)).await
    }

    /// Authenticated `PATCH` with a JSON body returning decoded JSON.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP (mapped by status) or decode failure.
    pub async fn patch_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
    ) -> Result<R, ClientError> {
        self.request_json(Method::PATCH, path, Some(body)).await
    }

    /// Authenticated `DELETE` with an optional JSON body returning decoded JSON.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP (mapped by status) or decode failure.
    pub async fn delete_json<B: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, ClientError> {
        self.request_json(Method::DELETE, path, body).await
    }

    /// Authenticated `POST` with no body, expecting no meaningful response body.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure (mapped by status).
    pub async fn post_empty(&self, path: &str) -> Result<(), ClientError> {
        self.request_empty(Method::POST, path, Option::<&()>::None)
            .await
    }

    // -- Auth & system -----------------------------------------------------------

    /// Sign in with email and password, capturing the `HttpOnly` session cookie and CSRF token.
    ///
    /// # Errors
    /// Returns [`ClientError::AuthFailed`] on invalid credentials or [`ClientError`] on failure.
    pub async fn sign_in(&self, email: &str, password: &SecretText) -> Result<(), ClientError> {
        {
            let mut guard = self.auth.write().map_err(|_| ClientError::Transport)?;
            *guard = RemoteAuth::Session {
                session_cookie_name: "neotales.session".to_owned(),
                csrf_cookie_name: "neotales.csrf".to_owned(),
                session: None,
                csrf: None,
            };
        }
        let res = self.sign_in_inner(email, password).await;
        if res.is_err()
            && let Ok(mut guard) = self.auth.write()
        {
            *guard = RemoteAuth::Anonymous;
        }
        res
    }

    async fn sign_in_inner(&self, email: &str, password: &SecretText) -> Result<(), ClientError> {
        // Fetch initial CSRF cookie from GET /session (returns 401 while setting CSRF cookie).
        let resp = self
            .send_raw(Method::GET, "/session", Option::<&()>::None)
            .await?;
        if !resp.status().is_success() && resp.status() != StatusCode::UNAUTHORIZED {
            return Err(map_status_error(resp.status()));
        }

        let body = SignInBody {
            email,
            password: WireSecretText::new(password.clone()),
        };
        let sign_in_resp = self.send_raw(Method::POST, "/sign-in", Some(&body)).await?;
        if !sign_in_resp.status().is_success() {
            return Err(map_status_error(sign_in_resp.status()));
        }
        Ok(())
    }

    /// Query `GET /health`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on transport or decode failure.
    pub async fn health(&self) -> Result<VaultHealthDto, ClientError> {
        self.request_json(Method::GET, "/health", Option::<&()>::None)
            .await
    }

    /// Discover the server's public authentication mode (`GET /api/v1/auth/mode`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn auth_mode(&self) -> Result<AuthModeDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/auth/mode", Option::<&()>::None)
            .await
    }

    /// Query instance capabilities (`GET /api/v1/capabilities`).
    ///
    /// Works while the server KEK is locked.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn capabilities(&self) -> Result<CapabilitiesDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/capabilities", Option::<&()>::None)
            .await
    }

    /// Query `GET /api/v1/system/status`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn system_status(&self) -> Result<SystemStatusDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/system/status", Option::<&()>::None)
            .await
    }

    /// Unlock the server with a 64-character hex KEK (`POST /api/v1/system/unlock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if unauthorized, invalid KEK, or transport fails.
    pub async fn unlock_with_kek_hex(
        &self,
        kek_hex: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        let req = UnlockRequestDto {
            kek_hex: Some(WireSecretText::new(kek_hex)),
            passphrase: None,
            kek_id,
        };
        self.request_json(Method::POST, "/api/v1/system/unlock", Some(&req))
            .await
    }

    /// Unlock the server with an Argon2id-derived passphrase (`POST /api/v1/system/unlock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] if unauthorized, wrong passphrase, or transport fails.
    pub async fn unlock_with_passphrase(
        &self,
        passphrase: SecretText,
        kek_id: Option<String>,
    ) -> Result<SystemStatusDto, ClientError> {
        let req = UnlockRequestDto {
            kek_hex: None,
            passphrase: Some(WireSecretText::new(passphrase)),
            kek_id,
        };
        self.request_json(Method::POST, "/api/v1/system/unlock", Some(&req))
            .await
    }

    /// Lock the server (`POST /api/v1/system/lock`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn lock_server(&self) -> Result<SystemStatusDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/system/lock", Option::<&()>::None)
            .await
    }

    /// Query the authenticated principal (`GET /api/v1/me`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn me(&self) -> Result<MeDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/me", Option::<&()>::None)
            .await
    }

    // -- API keys, roles, members --------------------------------------------------

    /// List API keys (`GET /api/v1/api-keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_api_keys(&self) -> Result<ListApiKeysResponseDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/api-keys", Option::<&()>::None)
            .await
    }

    /// Create an API key (`POST /api/v1/api-keys`); the raw key is returned once.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_api_key(
        &self,
        req: &CreateApiKeyRequestDto,
    ) -> Result<CreateApiKeyResponseDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/api-keys", Some(req))
            .await
    }

    /// Revoke an API key (`DELETE /api/v1/api-keys/{id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_api_key(&self, key_id: Id) -> Result<(), ClientError> {
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/api-keys/{key_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// List tenant roles (`GET /api/v1/roles`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_roles(&self) -> Result<ListRolesResponseDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/roles", Option::<&()>::None)
            .await
    }

    /// List auth memberships (`GET /api/v1/members`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_members(&self) -> Result<Vec<MembershipDto>, ClientError> {
        let resp: ListMembershipsWire = self
            .request_json(Method::GET, "/api/v1/members", Option::<&()>::None)
            .await?;
        Ok(resp.members)
    }

    /// Assign a role to a member (`POST /api/v1/members/{user_id}/roles`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn assign_member_role(&self, user_id: Id, role: &str) -> Result<(), ClientError> {
        #[derive(Serialize)]
        struct AssignRoleBody<'a> {
            role: &'a str,
        }
        self.request_empty(
            Method::POST,
            &format!("/api/v1/members/{user_id}/roles"),
            Some(&AssignRoleBody { role }),
        )
        .await
    }

    /// Remove a role from a member (`DELETE /api/v1/members/{user_id}/roles/{role}`).
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] on an invalid role name, or [`ClientError`] on HTTP failure.
    pub async fn remove_member_role(&self, user_id: Id, role: &str) -> Result<(), ClientError> {
        if role.is_empty()
            || role.len() > 64
            || !role
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(ClientError::InvalidInput("invalid role name"));
        }
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/members/{user_id}/roles/{role}"),
            Option::<&()>::None,
        )
        .await
    }

    /// List scope vault members (`GET /api/v1/vault-members`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_vault_members(
        &self,
        include_revoked: bool,
    ) -> Result<Vec<MemberDto>, ClientError> {
        let path = if include_revoked {
            "/api/v1/vault-members?include_revoked=true".to_owned()
        } else {
            "/api/v1/vault-members".to_owned()
        };
        let resp: ListVaultMembersWire = self
            .request_json(Method::GET, &path, Option::<&()>::None)
            .await?;
        Ok(resp.members)
    }

    /// Create a scope vault member (`POST /api/v1/vault-members`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_vault_member(
        &self,
        req: &CreateVaultMemberDto,
    ) -> Result<MemberDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/vault-members", Some(req))
            .await
    }

    /// Update a scope vault member (`PATCH /api/v1/vault-members/{principal_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_vault_member(
        &self,
        principal_id: Id,
        req: &UpdateVaultMemberDto,
    ) -> Result<MemberDto, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vault-members/{principal_id}"),
            Some(req),
        )
        .await
    }

    /// Create-or-update a scope vault member (`PATCH`, falling back to `POST` on `404`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn upsert_vault_member(
        &self,
        principal_id: Id,
        role: Option<MemberRole>,
        state: Option<MemberState>,
        expected_row_version: Option<u64>,
    ) -> Result<MemberDto, ClientError> {
        let update = UpdateVaultMemberDto {
            role,
            state,
            expected_row_version,
        };
        match self.update_vault_member(principal_id, &update).await {
            Ok(dto) => Ok(dto),
            Err(ClientError::NotFound) => {
                let create = CreateVaultMemberDto {
                    principal_id,
                    role: update.role,
                    state: update.state,
                };
                self.create_vault_member(&create).await
            }
            Err(e) => Err(e),
        }
    }

    /// Revoke a scope vault member (`DELETE /api/v1/vault-members/{principal_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_vault_member(&self, principal_id: Id) -> Result<(), ClientError> {
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/vault-members/{principal_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// List scope member groups (`GET /api/v1/vault-member-groups`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_vault_member_groups(&self) -> Result<Vec<MemberGroupDto>, ClientError> {
        let resp: ListMemberGroupsWire = self
            .request_json(
                Method::GET,
                "/api/v1/vault-member-groups",
                Option::<&()>::None,
            )
            .await?;
        Ok(resp.member_groups)
    }

    /// Create a scope member group (`POST /api/v1/vault-member-groups`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_vault_member_group(
        &self,
        name: &str,
    ) -> Result<MemberGroupDto, ClientError> {
        #[derive(Serialize)]
        struct CreateGroupBody<'a> {
            name: &'a str,
        }
        self.request_json(
            Method::POST,
            "/api/v1/vault-member-groups",
            Some(&CreateGroupBody { name }),
        )
        .await
    }

    /// Rename a scope member group (`PATCH /api/v1/vault-member-groups/{group_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_vault_member_group(
        &self,
        group_id: Id,
        name: &str,
        expected_row_version: Option<u64>,
    ) -> Result<MemberGroupDto, ClientError> {
        #[derive(Serialize)]
        struct UpdateGroupBody<'a> {
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            expected_row_version: Option<u64>,
        }
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vault-member-groups/{group_id}"),
            Some(&UpdateGroupBody {
                name,
                expected_row_version,
            }),
        )
        .await
    }

    /// Create-or-rename a scope member group (`PATCH` when an id is given, falling back to `POST`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn upsert_vault_member_group(
        &self,
        group_id: Option<Id>,
        name: &str,
        expected_row_version: Option<u64>,
    ) -> Result<MemberGroupDto, ClientError> {
        match group_id {
            Some(id) => match self
                .update_vault_member_group(id, name, expected_row_version)
                .await
            {
                Ok(dto) => Ok(dto),
                Err(ClientError::NotFound) => self.create_vault_member_group(name).await,
                Err(e) => Err(e),
            },
            None => self.create_vault_member_group(name).await,
        }
    }

    /// Delete a scope member group (`DELETE /api/v1/vault-member-groups/{group_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_vault_member_group(&self, group_id: Id) -> Result<(), ClientError> {
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/vault-member-groups/{group_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Add a member to a scope member group (`POST .../members/{principal_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn add_vault_member_group_member(
        &self,
        group_id: Id,
        principal_id: Id,
    ) -> Result<(), ClientError> {
        self.request_empty(
            Method::POST,
            &format!("/api/v1/vault-member-groups/{group_id}/members/{principal_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Remove a member from a scope member group (`DELETE .../members/{principal_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn remove_vault_member_group_member(
        &self,
        group_id: Id,
        principal_id: Id,
    ) -> Result<(), ClientError> {
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/vault-member-groups/{group_id}/members/{principal_id}"),
            Option::<&()>::None,
        )
        .await
    }

    // -- Vaults ----------------------------------------------------------------------

    /// List accessible vaults (`GET /api/v1/vaults`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_vaults(&self) -> Result<Vec<VaultDto>, ClientError> {
        let resp: ListVaultsResponseDto = self
            .request_json(Method::GET, "/api/v1/vaults", Option::<&()>::None)
            .await?;
        Ok(resp.vaults)
    }

    /// Fetch one vault (`GET /api/v1/vaults/{vault_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_vault(&self, vault_id: Id) -> Result<VaultDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Create a vault (`POST /api/v1/vaults`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_vault(&self, req: &CreateVaultDto) -> Result<VaultDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/vaults", Some(req))
            .await
    }

    /// Update a vault (`PATCH /api/v1/vaults/{vault_id}`, CAS on `expected_row_version`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_vault(
        &self,
        vault_id: Id,
        req: &UpdateVaultDto,
    ) -> Result<VaultDto, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}"),
            Some(req),
        )
        .await
    }

    /// Delete (trash) a vault (`DELETE /api/v1/vaults/{vault_id}`, `204` on success).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_vault(
        &self,
        vault_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<(), ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}"),
            body.as_ref(),
        )
        .await
    }

    // -- Groups ----------------------------------------------------------------------

    /// List groups in a vault (`GET /api/v1/vaults/{vault_id}/groups`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_groups(&self, vault_id: Id) -> Result<Vec<GroupDto>, ClientError> {
        let resp: ListGroupsWire = self
            .request_json(
                Method::GET,
                &format!("/api/v1/vaults/{vault_id}/groups"),
                Option::<&()>::None,
            )
            .await?;
        Ok(resp.groups)
    }

    /// Fetch one group by id (the server exposes no single-group route; this
    /// resolves through [`Self::list_groups`]).
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] when the group is absent, or [`ClientError`] on HTTP failure.
    pub async fn get_group(&self, vault_id: Id, group_id: Id) -> Result<GroupDto, ClientError> {
        self.list_groups(vault_id)
            .await?
            .into_iter()
            .find(|g| g.id == group_id)
            .ok_or(ClientError::NotFound)
    }

    /// Create a group (`POST /api/v1/vaults/{vault_id}/groups`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_group(
        &self,
        vault_id: Id,
        req: &CreateGroupDto,
    ) -> Result<GroupDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/groups"),
            Some(req),
        )
        .await
    }

    /// Update a group (`PATCH /api/v1/vaults/{vault_id}/groups/{group_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_group(
        &self,
        vault_id: Id,
        group_id: Id,
        req: &UpdateGroupDto,
    ) -> Result<GroupDto, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/groups/{group_id}"),
            Some(req),
        )
        .await
    }

    /// Delete an (empty) group (`DELETE /api/v1/vaults/{vault_id}/groups/{group_id}`, `204`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_group(
        &self,
        vault_id: Id,
        group_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<(), ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_empty(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/groups/{group_id}"),
            body.as_ref(),
        )
        .await
    }

    /// Reorder sibling groups (`POST /api/v1/vaults/{vault_id}/groups/reorder[?parent_id=...]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reorder_groups(
        &self,
        vault_id: Id,
        parent_id: Option<Id>,
        req: &ReorderRequest,
    ) -> Result<Vec<GroupDto>, ClientError> {
        let path = match parent_id {
            Some(parent) => format!("/api/v1/vaults/{vault_id}/groups/reorder?parent_id={parent}"),
            None => format!("/api/v1/vaults/{vault_id}/groups/reorder"),
        };
        let resp: ListGroupsWire = self.request_json(Method::POST, &path, Some(req)).await?;
        Ok(resp.groups)
    }

    // -- Secrets ---------------------------------------------------------------------

    /// List secrets in a vault (`GET /api/v1/vaults/{vault_id}/secrets`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secrets(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<SecretSummaryDto>, ClientError> {
        let path = if include_deleted {
            format!("/api/v1/vaults/{vault_id}/secrets?include_deleted=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/secrets")
        };
        let resp: ListSecretsResponseDto = self
            .request_json(Method::GET, &path, Option::<&()>::None)
            .await?;
        Ok(resp.secrets)
    }

    /// Fetch secret metadata (detail route never carries field values).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<SecretDetailDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Create a secret (`POST /api/v1/vaults/{vault_id}/secrets`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_secret(
        &self,
        vault_id: Id,
        req: &CreateSecretDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        // The server returns the full detail DTO on create; project the
        // summary for callers (sync compares by key/id from the summary).
        let detail: SecretDetailDto = self
            .request_json(
                Method::POST,
                &format!("/api/v1/vaults/{vault_id}/secrets"),
                Some(req),
            )
            .await?;
        Ok(detail.secret)
    }

    /// Update a secret (`PUT /api/v1/vaults/{vault_id}/secrets/{secret_id}`, CAS on `expected_row_version`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        req: &UpdateSecretDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        // The server returns the full detail DTO on update (see create).
        let detail: SecretDetailDto = self
            .request_json(
                Method::PUT,
                &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}"),
                Some(req),
            )
            .await?;
        Ok(detail.secret)
    }

    /// Trash (or hard-purge with `purge = true`) a secret
    /// (`DELETE /api/v1/vaults/{vault_id}/secrets/{secret_id}[?purge=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        purge: bool,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let path = if purge {
            format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}?purge=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}")
        };
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(Method::DELETE, &path, body.as_ref())
            .await
    }

    /// Restore a trashed secret (`POST .../secrets/{secret_id}/restore`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn restore_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/restore"),
            body.as_ref(),
        )
        .await
    }

    /// Reorder sibling secrets (`POST .../secrets/reorder[?group_id=...]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reorder_secrets(
        &self,
        vault_id: Id,
        group_id: Option<Id>,
        req: &ReorderRequest,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let path = match group_id {
            Some(group) => {
                format!("/api/v1/vaults/{vault_id}/secrets/reorder?group_id={group}")
            }
            None => format!("/api/v1/vaults/{vault_id}/secrets/reorder"),
        };
        self.request_json(Method::POST, &path, Some(req)).await
    }

    /// Reveal a secret's plaintext value, notes, and custom fields
    /// (`POST .../secrets/{secret_id}/reveal`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reveal_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        req: &RevealSecretRequestDto,
    ) -> Result<RevealedSecretDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/reveal"),
            Some(req),
        )
        .await
    }

    /// Sign `req.data` with an `ssh`-typed secret
    /// (`POST .../secrets/{secret_id}/ssh-sign`). Private key material never
    /// leaves the server.
    ///
    /// Prerequisite: `vault_id` must name a
    /// `vaelguard_core::EncryptionMode::ServerSealed` vault. The server
    /// cannot open or sign client-sealed (`ClientE2eeDouble`) material,
    /// so callers must not expect this route to succeed for such vaults.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn ssh_sign(
        &self,
        vault_id: Id,
        secret_id: Id,
        req: &SshSignRequestDto,
    ) -> Result<SshSignResponseDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/ssh-sign"),
            Some(req),
        )
        .await
    }

    /// List SSH identities from active `ssh` secrets by reading only their
    /// plaintext `public_key` fields — this never touches private key
    /// material. (Secret detail descriptors never carry field values, so
    /// the plain `public_key` field is read through the metadata-class
    /// field reveal route.)
    ///
    /// Prerequisite: `vault_id` must name a
    /// `vaelguard_core::EncryptionMode::ServerSealed` vault; this
    /// enumeration is the identity half of the server-side
    /// [`Self::ssh_sign`] prerequisite and must not be relied on for
    /// `ClientE2eeDouble` vaults.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_ssh_secret_identities(
        &self,
        vault_id: Id,
    ) -> Result<Vec<RemoteSshIdentity>, ClientError> {
        let secrets = self.list_secrets(vault_id, false).await?;
        let now = micros_now()?;
        let mut out = Vec::new();
        for secret in secrets {
            if secret.secret_type != "ssh" || secret.disabled || secret.deleted_at.is_some() {
                continue;
            }
            if let Some(exp_raw) = &secret.expires_at {
                match parse_rfc3339_micros(exp_raw) {
                    Ok(exp) => {
                        if exp <= now {
                            continue;
                        }
                    }
                    Err(_) => continue,
                }
            }
            let detail = self.get_secret(vault_id, secret.id).await?;
            let has_plain_public_key = detail
                .fields
                .iter()
                .any(|f| f.name == "public_key" && !f.encrypted);
            if !has_plain_public_key {
                continue;
            }
            let Ok(revealed) = self
                .reveal_secret_field(vault_id, secret.id, "public_key")
                .await
            else {
                continue;
            };
            let Some(line) = revealed
                .get("value")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
            else {
                continue;
            };
            let mut tokens = line.split_whitespace();
            let (Some(algorithm), Some(blob_b64)) = (tokens.next(), tokens.next()) else {
                continue;
            };
            let Ok(wire) = B64.decode(blob_b64) else {
                continue;
            };
            let comment = tokens.collect::<Vec<_>>().join(" ");
            let algorithm_owned = algorithm.to_owned();
            out.push(RemoteSshIdentity {
                secret_id: secret.id,
                key: secret.key.clone(),
                title: secret.leaf_key.clone(),
                public_key_line: line,
                wire_public_blob: wire,
                algorithm: algorithm_owned,
                comment,
            });
        }
        Ok(out)
    }

    /// List version metadata for a secret (`GET .../secrets/{secret_id}/versions`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secret_versions(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<ListSecretVersionsResponseDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/versions"),
            Option::<&()>::None,
        )
        .await
    }

    /// Fetch one version snapshot by `row_version` (metadata + field descriptors).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_secret_version(
        &self,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
    ) -> Result<SecretVersionDetailDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/versions/{row_version}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Restore a historical version as a new live version
    /// (`POST .../secrets/{secret_id}/versions/{row_version}/restore`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn restore_secret_version(
        &self,
        vault_id: Id,
        secret_id: Id,
        row_version: u64,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!(
                "/api/v1/vaults/{vault_id}/secrets/{secret_id}/versions/{row_version}/restore"
            ),
            body.as_ref(),
        )
        .await
    }

    /// Insert or replace one custom field (`PUT .../secrets/{secret_id}/fields/{field_key}`).
    ///
    /// Returns the refreshed secret detail.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn put_secret_field(
        &self,
        vault_id: Id,
        secret_id: Id,
        field_key: &str,
        dto: &SecretFieldDto,
    ) -> Result<SecretDetailDto, ClientError> {
        let key_seg = encode_path_segment(field_key)?;
        self.request_json(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/fields/{key_seg}"),
            Some(dto),
        )
        .await
    }

    /// Delete one custom field (`DELETE .../secrets/{secret_id}/fields/{field_key}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_secret_field(
        &self,
        vault_id: Id,
        secret_id: Id,
        field_key: &str,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let key_seg = encode_path_segment(field_key)?;
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/fields/{key_seg}"),
            body.as_ref(),
        )
        .await
    }

    /// Reveal one custom field (`POST .../secrets/{secret_id}/fields/{field_key}/reveal`).
    ///
    /// The server returns a target-shaped JSON value (text, bytes, or an OTP
    /// projection); it is returned uninterpreted as `serde_json::Value`.
    /// This is the non-consuming form: OTP fields return their stored seed
    /// text instead of a computed code.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reveal_secret_field(
        &self,
        vault_id: Id,
        secret_id: Id,
        field_key: &str,
    ) -> Result<serde_json::Value, ClientError> {
        self.reveal_secret_field_with_consume(vault_id, secret_id, field_key, false)
            .await
    }

    /// Reveal one custom field, optionally consuming stateful OTP material.
    ///
    /// With `consume: true` the server performs the stateful computation for
    /// `totp`/`hotp`/`recovery_codes` fields on `ServerSealed` vaults
    /// (computing the current TOTP code, or computing HOTP and atomically
    /// advancing its counter before releasing the code).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reveal_secret_field_with_consume(
        &self,
        vault_id: Id,
        secret_id: Id,
        field_key: &str,
        consume: bool,
    ) -> Result<serde_json::Value, ClientError> {
        let key_seg = encode_path_segment(field_key)?;
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/fields/{key_seg}/reveal"),
            Some(&serde_json::json!({ "consume": consume })),
        )
        .await
    }

    /// List custom-field descriptors of a secret (values are never included).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secret_fields(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<SecretFieldDto>, ClientError> {
        Ok(self.get_secret(vault_id, secret_id).await?.fields)
    }

    /// Upload an attachment plaintext (`POST .../secrets/{secret_id}/attachments`).
    ///
    /// The server seals the bytes for `server_sealed` vaults (or wraps the
    /// client envelope for `client_e2ee_double` vaults).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn put_secret_attachment(
        &self,
        vault_id: Id,
        secret_id: Id,
        name: &str,
        filename: Option<&str>,
        media_type: Option<&str>,
        data: &SecretBytes,
    ) -> Result<vaelguard_core::api::AttachmentMetaDto, ClientError> {
        #[derive(Serialize)]
        struct AttachmentUpload<'a> {
            name: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            filename: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            media_type: Option<&'a str>,
            data: Zeroizing<String>,
        }
        // Pre-size the base64 buffer to its exact encoded length so the
        // encoding never reallocates an unzeroized `String` copy of the
        // (secret) attachment bytes.
        let mut encoded =
            Zeroizing::new(String::with_capacity(data.expose().len().div_ceil(3) * 4));
        B64.encode_string(data.expose(), &mut encoded);
        let body = AttachmentUpload {
            name,
            filename,
            media_type,
            data: encoded,
        };
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/attachments"),
            Some(&body),
        )
        .await
    }

    /// List attachment manifest entries for a secret.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secret_attachments(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<vaelguard_core::api::AttachmentMetaDto>, ClientError> {
        let resp: ListAttachmentsResponseDto = self
            .request_json(
                Method::GET,
                &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/attachments"),
                Option::<&()>::None,
            )
            .await?;
        Ok(resp.attachments)
    }

    /// Fetch one attachment's manifest entry (resolved through the list route).
    ///
    /// # Errors
    /// Returns [`ClientError::NotFound`] when absent, or [`ClientError`] on HTTP failure.
    pub async fn get_secret_attachment(
        &self,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<vaelguard_core::api::AttachmentMetaDto, ClientError> {
        self.list_secret_attachments(vault_id, secret_id)
            .await?
            .into_iter()
            .find(|a| a.attachment_id == attachment_id)
            .ok_or(ClientError::NotFound)
    }

    /// Download an attachment's decrypted plaintext bytes (`GET .../attachments/{id}/download`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn download_secret_attachment(
        &self,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
    ) -> Result<SecretBytes, ClientError> {
        let path = format!(
            "/api/v1/vaults/{vault_id}/secrets/{secret_id}/attachments/{attachment_id}/download"
        );
        let resp = self
            .send_raw(Method::GET, &path, Option::<&()>::None)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_status_error(status));
        }
        let bytes = resp.bytes().await.map_err(|_| ClientError::Transport)?;
        Ok(SecretBytes::from_slice(&bytes))
    }

    /// Delete an attachment manifest (`DELETE .../attachments/{attachment_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_secret_attachment(
        &self,
        vault_id: Id,
        secret_id: Id,
        attachment_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/secrets/{secret_id}/attachments/{attachment_id}"),
            body.as_ref(),
        )
        .await
    }

    /// Replace a secret's strict `key=value` tags.
    ///
    /// The Mark 2 API has no dedicated tags route; this performs a CAS
    /// metadata-only [`UpdateSecretDto`] carrying only `tags` (all other
    /// patch fields stay unchanged and sealed fields are preserved via the
    /// server-side `Keep` semantics).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn set_secret_tags(
        &self,
        vault_id: Id,
        secret_id: Id,
        tags: &[SecretTagDto],
    ) -> Result<SecretSummaryDto, ClientError> {
        let detail = self.get_secret(vault_id, secret_id).await?;
        let req = UpdateSecretDto {
            expected_row_version: detail.secret.row_version,
            tags: Some(tags.to_vec()),
            ..UpdateSecretDto::default()
        };
        self.update_secret(vault_id, secret_id, &req).await
    }

    /// List a secret's strict `key=value` tags (from its summary projection).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secret_tags(
        &self,
        vault_id: Id,
        secret_id: Id,
    ) -> Result<Vec<SecretTagDto>, ClientError> {
        Ok(self.get_secret(vault_id, secret_id).await?.secret.tags)
    }

    /// Set or clear a secret's icon without resealing payloads (CAS metadata update).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn set_secret_icon(
        &self,
        vault_id: Id,
        secret_id: Id,
        icon_id: Option<&str>,
        expected_row_version: u64,
    ) -> Result<SecretSummaryDto, ClientError> {
        let req = UpdateSecretDto {
            expected_row_version,
            icon_id: match icon_id {
                Some(icon) => vaelguard_core::PatchField::Set(icon.to_owned()),
                None => vaelguard_core::PatchField::Clear,
            },
            ..UpdateSecretDto::default()
        };
        self.update_secret(vault_id, secret_id, &req).await
    }

    // -- Certs & keys ------------------------------------------------------------------

    /// List certificate summaries (`GET /api/v1/vaults/{vault_id}/certs`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_certs(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<CertSummaryDto>, ClientError> {
        let path = if include_deleted {
            format!("/api/v1/vaults/{vault_id}/certs?include_deleted=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/certs")
        };
        let resp: ListCertsWire = self
            .request_json(Method::GET, &path, Option::<&()>::None)
            .await?;
        Ok(resp.certs)
    }

    /// Fetch one certificate detail (public leaf/chain; never private keys).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_cert(&self, vault_id: Id, cert_id: Id) -> Result<CertDetailDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/certs/{cert_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Create a certificate (`POST /api/v1/vaults/{vault_id}/certs`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_cert(
        &self,
        vault_id: Id,
        req: &CreateCertDto,
    ) -> Result<CertDetailDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/certs"),
            Some(req),
        )
        .await
    }

    /// Update a certificate (`PATCH /api/v1/vaults/{vault_id}/certs/{cert_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_cert(
        &self,
        vault_id: Id,
        cert_id: Id,
        req: &UpdateCertDto,
    ) -> Result<CertDetailDto, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/certs/{cert_id}"),
            Some(req),
        )
        .await
    }

    /// Trash (or hard-purge with `purge = true`) a certificate
    /// (`DELETE /api/v1/vaults/{vault_id}/certs/{cert_id}[?purge=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_cert(
        &self,
        vault_id: Id,
        cert_id: Id,
        purge: bool,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let path = if purge {
            format!("/api/v1/vaults/{vault_id}/certs/{cert_id}?purge=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/certs/{cert_id}")
        };
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(Method::DELETE, &path, body.as_ref())
            .await
    }

    /// Reveal a certificate's public leaf and chain.
    ///
    /// The Mark 2 server has no separate cert-reveal route: `GET .../certs/{id}`
    /// already returns the public material, so this is [`Self::get_cert`].
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reveal_cert(
        &self,
        vault_id: Id,
        cert_id: Id,
    ) -> Result<CertDetailDto, ClientError> {
        self.get_cert(vault_id, cert_id).await
    }

    /// List key summaries (`GET /api/v1/vaults/{vault_id}/keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_keys(
        &self,
        vault_id: Id,
        include_deleted: bool,
    ) -> Result<Vec<KeySummaryDto>, ClientError> {
        let path = if include_deleted {
            format!("/api/v1/vaults/{vault_id}/keys?include_deleted=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/keys")
        };
        let resp: ListKeysWire = self
            .request_json(Method::GET, &path, Option::<&()>::None)
            .await?;
        Ok(resp.keys)
    }

    /// Fetch one key summary (metadata only; private material needs reveal).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_key(&self, vault_id: Id, key_id: Id) -> Result<KeySummaryDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Create a key (`POST /api/v1/vaults/{vault_id}/keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_key(
        &self,
        vault_id: Id,
        req: &CreateKeyDto,
    ) -> Result<KeySummaryDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys"),
            Some(req),
        )
        .await
    }

    /// Update a key (`PATCH /api/v1/vaults/{vault_id}/keys/{key_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_key(
        &self,
        vault_id: Id,
        key_id: Id,
        req: &UpdateKeyDto,
    ) -> Result<KeySummaryDto, ClientError> {
        self.request_json(
            Method::PATCH,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}"),
            Some(req),
        )
        .await
    }

    /// Revoke a key (`POST .../keys/{key_id}/revoke`); fails with
    /// [`ClientError::KeyRevoked`] (`410`) once reveal is attempted afterwards.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_key(
        &self,
        vault_id: Id,
        key_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}/revoke"),
            body.as_ref(),
        )
        .await
    }

    /// Trash (or hard-purge with `purge = true`) a key
    /// (`DELETE /api/v1/vaults/{vault_id}/keys/{key_id}[?purge=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_key(
        &self,
        vault_id: Id,
        key_id: Id,
        purge: bool,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let path = if purge {
            format!("/api/v1/vaults/{vault_id}/keys/{key_id}?purge=true")
        } else {
            format!("/api/v1/vaults/{vault_id}/keys/{key_id}")
        };
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(Method::DELETE, &path, body.as_ref())
            .await
    }

    /// Reveal a key's private material (`POST .../keys/{key_id}/reveal`, redacted in `Debug`).
    ///
    /// # Errors
    /// Returns [`ClientError::KeyRevoked`] on `410 Gone`, or [`ClientError`] on HTTP failure.
    pub async fn reveal_key(&self, vault_id: Id, key_id: Id) -> Result<KeyDetailDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/keys/{key_id}/reveal"),
            Option::<&()>::None,
        )
        .await
    }

    // -- Templates & icons -------------------------------------------------------------

    /// List visible templates (`GET /api/v1/templates[?include_retired=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_templates(
        &self,
        include_retired: bool,
    ) -> Result<Vec<TemplateDto>, ClientError> {
        let path = if include_retired {
            "/api/v1/templates?include_retired=true"
        } else {
            "/api/v1/templates"
        };
        let resp: ListTemplatesResponseDto = self
            .request_json(Method::GET, path, Option::<&()>::None)
            .await?;
        Ok(resp.templates)
    }

    /// Fetch one template revision (`GET /api/v1/templates/{secret_type}/{revision}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<TemplateDto, ClientError> {
        let seg = encode_path_segment(secret_type)?;
        self.request_json(
            Method::GET,
            &format!("/api/v1/templates/{seg}/{revision}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Publish one immutable template revision (`POST /api/v1/templates`, admin only).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn publish_template(&self, req: &TemplateDto) -> Result<TemplateDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/templates", Some(req))
            .await
    }

    /// Retire a published template revision (`POST /api/v1/templates/{secret_type}/retire`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn retire_template(
        &self,
        secret_type: &str,
        revision: i64,
    ) -> Result<RetiredTemplateDto, ClientError> {
        #[derive(Serialize)]
        struct RetireBody {
            revision: i64,
        }
        let seg = encode_path_segment(secret_type)?;
        self.request_json(
            Method::POST,
            &format!("/api/v1/templates/{seg}/retire"),
            Some(&RetireBody { revision }),
        )
        .await
    }

    /// Fetch icon metadata for one icon id.
    ///
    /// Custom icons are served as raw PNG bytes by this route; the metadata
    /// (dimensions + SHA-256) is then derived locally from the validated PNG.
    /// Built-in icons return the JSON metadata form directly.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_icon_meta(
        &self,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<IconMetaDto, ClientError> {
        let seg = encode_path_segment(icon_id)?;
        let path = format!("/api/v1/vaults/{vault_id}/icons/{seg}");
        let resp = self
            .send_raw(Method::GET, &path, Option::<&()>::None)
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_status_error(status));
        }
        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if content_type.contains("image/png") {
            let bytes = resp.bytes().await.map_err(|_| ClientError::Transport)?;
            let normalized = vaelguard_core::validate_and_normalize_icon(&bytes)
                .map_err(|_| ClientError::Decode)?;
            let mut sha_hex = String::with_capacity(64);
            for b in normalized.sha256 {
                use std::fmt::Write as _;
                let _ = write!(&mut sha_hex, "{b:02x}");
            }
            return Ok(IconMetaDto {
                id: icon_id.to_owned(),
                kind: "custom_png".to_owned(),
                width: Some(normalized.width),
                height: Some(normalized.height),
                sha256: Some(sha_hex),
            });
        }
        resp.json::<IconMetaDto>()
            .await
            .map_err(|_| ClientError::Decode)
    }

    /// List icon metadata for every icon referenced by the vault's groups and
    /// secrets (the server exposes no icon enumeration route).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_icons(&self, vault_id: Id) -> Result<Vec<IconMetaDto>, ClientError> {
        let mut ids: Vec<String> = Vec::new();
        for group in self.list_groups(vault_id).await? {
            if let Some(icon) = group.icon_id
                && !ids.contains(&icon)
            {
                ids.push(icon);
            }
        }
        for secret in self.list_secrets(vault_id, false).await? {
            if let Some(icon) = secret.icon_id
                && !ids.contains(&icon)
            {
                ids.push(icon);
            }
        }
        let mut out = Vec::with_capacity(ids.len());
        for icon_id in ids {
            match self.get_icon_meta(vault_id, &icon_id).await {
                Ok(meta) => out.push(meta),
                Err(ClientError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Upload (or replace) a custom PNG icon (`PUT /api/v1/vaults/{vault_id}/icons/{icon_id}`).
    ///
    /// `icon_id` must be a canonical `UUIDv7` string; the server validates
    /// and normalizes the PNG before storing it.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn upsert_icon(
        &self,
        vault_id: Id,
        icon_id: &str,
        png_bytes: &[u8],
    ) -> Result<IconMetaDto, ClientError> {
        let seg = encode_path_segment(icon_id)?;
        let path = format!("/api/v1/vaults/{vault_id}/icons/{seg}");
        let resp = self
            .send_raw_bytes(Method::PUT, &path, png_bytes, "image/png")
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_status_error(status));
        }
        resp.json::<IconMetaDto>()
            .await
            .map_err(|_| ClientError::Decode)
    }

    /// Delete a custom icon (`DELETE /api/v1/vaults/{vault_id}/icons/{icon_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_icon(
        &self,
        vault_id: Id,
        icon_id: &str,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let seg = encode_path_segment(icon_id)?;
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/icons/{seg}"),
            Option::<&()>::None,
        )
        .await
    }

    // -- Member shares, grants, changes, audit, search, resolve ------------------------

    /// List member shares visible to the caller (`GET /api/v1/member-shares`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_member_shares(&self) -> Result<Vec<MemberShareSummaryDto>, ClientError> {
        let resp: ListMemberSharesWire = self
            .request_json(Method::GET, "/api/v1/member-shares", Option::<&()>::None)
            .await?;
        Ok(resp.shares)
    }

    /// Create a member share (`POST /api/v1/member-shares`); the token is
    /// returned once in the response (redacted in `Debug`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_member_share(
        &self,
        req: &MemberShareCreateDto,
    ) -> Result<MemberShareCreatedDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/member-shares", Some(req))
            .await
    }

    /// Revoke a member share (`POST /api/v1/member-shares/{share_id}/revoke`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_member_share(&self, share_id: Id) -> Result<(), ClientError> {
        self.request_empty(
            Method::POST,
            &format!("/api/v1/member-shares/{share_id}/revoke"),
            Option::<&()>::None,
        )
        .await
    }

    /// Redeem a member share (`POST /api/v1/member-shares/redeem`).
    ///
    /// The opaque token travels in the JSON body (never on a `GET`), and the
    /// revealed projection is redacted in `Debug`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn redeem_member_share(
        &self,
        req: &MemberShareRedeemDto,
    ) -> Result<MemberShareRedeemResponseDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/member-shares/redeem", Some(req))
            .await
    }

    /// List ACL grants on a vault (`GET /api/v1/vaults/{vault_id}/grants`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_grants(&self, vault_id: Id) -> Result<Vec<GrantDto>, ClientError> {
        let resp: ListGrantsResponseDto = self
            .request_json(
                Method::GET,
                &format!("/api/v1/vaults/{vault_id}/grants"),
                Option::<&()>::None,
            )
            .await?;
        Ok(resp.grants)
    }

    /// Create an ACL grant (`POST /api/v1/vaults/{vault_id}/grants`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_grant(
        &self,
        vault_id: Id,
        req: &CreateGrantDto,
    ) -> Result<GrantDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/grants"),
            Some(req),
        )
        .await
    }

    /// Revoke an ACL grant (`DELETE /api/v1/vaults/{vault_id}/grants/{grant_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_grant(
        &self,
        vault_id: Id,
        grant_id: Id,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/grants/{grant_id}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Fetch vault change log (`GET /api/v1/vaults/{vault_id}/changes`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_changes(
        &self,
        vault_id: Id,
        since_seq: u64,
        limit: usize,
    ) -> Result<ListChangesResponseDto, ClientError> {
        self.request_json(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/changes?since_seq={since_seq}&limit={limit}"),
            Option::<&()>::None,
        )
        .await
    }

    /// Fetch audit entries (`GET /api/v1/audit`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_audit(
        &self,
        vault_id: Option<Id>,
        after_seq: u64,
        limit: usize,
    ) -> Result<ListAuditResponseDto, ClientError> {
        let path = match vault_id {
            Some(vid) => {
                format!("/api/v1/audit?vault_id={vid}&after_seq={after_seq}&limit={limit}")
            }
            None => format!("/api/v1/audit?after_seq={after_seq}&limit={limit}"),
        };
        self.request_json(Method::GET, &path, Option::<&()>::None)
            .await
    }

    /// Search authorized metadata without revealing secret values (`GET /api/v1/search`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn search(
        &self,
        query: &RemoteSearchQuery,
    ) -> Result<RemoteSearchResponse, ClientError> {
        let mut url = Url::parse(&format!("{}/api/v1/search", self.base_url))
            .map_err(|_| ClientError::InvalidInput("invalid url"))?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs.append_pair("q", &query.query);
            if let Some(kind) = &query.kind {
                pairs.append_pair("kind", kind);
            }
            if let Some(vault) = &query.vault {
                pairs.append_pair("vault", vault);
            }
            if let Some(backend) = &query.backend {
                pairs.append_pair("backend", backend);
            }
            if let Some(group) = &query.group {
                pairs.append_pair("group", group);
            }
            if let Some(secret_type) = &query.secret_type {
                pairs.append_pair("secret_type", secret_type);
            }
            if let Some(url_origin) = &query.url_origin {
                pairs.append_pair("url_origin", url_origin);
            }
            if let Some(tag) = &query.tag {
                pairs.append_pair("tag", tag);
            }
            if let Some(status) = &query.status {
                pairs.append_pair("status", status);
            }
            if let Some(days) = query.expiring_within_days {
                pairs.append_pair("expiring_within_days", &days.to_string());
            }
            if let Some(sort) = &query.sort {
                pairs.append_pair("sort", sort);
            }
            if let Some(limit) = query.limit {
                pairs.append_pair("limit", &limit.to_string());
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        self.request_json(Method::GET, &path, Option::<&()>::None)
            .await
    }

    /// Resolve a `vg://<vault>/<key>[#<selector>]` or
    /// `vg://~<mount>/<key>[#<selector>]` URI via `POST /api/v1/vg/resolve`.
    ///
    /// The server canonicalizes the selector through the pinned template
    /// before policy evaluation, so `#<alias>` forms resolve identically to
    /// their canonical targets. Attachment selectors return manifest metadata
    /// from the resolve route; the blob bytes are then fetched through the
    /// capability-gated download route. The result is a zeroizing
    /// [`SecretBytes`].
    ///
    /// # Errors
    /// Returns [`ClientError`] if the target is missing, disabled, expired,
    /// denied, or transport/decode fails.
    pub async fn resolve_vg_uri(&self, uri: &VgUri) -> Result<SecretBytes, ClientError> {
        let req = VgResolveRequest {
            uri: uri.as_str().to_owned(),
        };
        let resolved: VgResolveResponse = self
            .request_json(Method::POST, "/api/v1/vg/resolve", Some(&req))
            .await?;
        if let Some(bytes) = resolved.value_bytes {
            return Ok(bytes.into_inner());
        }
        if let Some(text) = resolved.value_text {
            return Ok(SecretBytes::from_slice(text.as_secret().as_bytes()));
        }
        if let Some(attachment) = resolved.attachment {
            let (Some(vault_id), Some(secret_id)) = (resolved.vault_id, resolved.secret_id) else {
                return Err(ClientError::Decode);
            };
            return self
                .download_secret_attachment(vault_id, secret_id, attachment.attachment_id)
                .await;
        }
        Err(ClientError::Decode)
    }

    // -- Transport core ---------------------------------------------------------------

    async fn request_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<R, ClientError> {
        let resp = self.send_raw(method, path, body).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_status_error(status));
        }
        resp.json::<R>().await.map_err(|_| ClientError::Decode)
    }

    async fn request_empty<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<(), ClientError> {
        let resp = self.send_raw(method, path, body).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(map_status_error(status));
        }
        Ok(())
    }

    async fn send_raw<B: Serialize>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
    ) -> Result<Response, ClientError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method.clone(), url);

        let is_unsafe = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        let headers = self.build_auth_headers(is_unsafe)?;
        req = req.headers(headers);
        if let Some(b) = body {
            req = req.json(b);
        }

        let resp = req.send().await.map_err(|_| ClientError::Transport)?;
        self.remember_cookies(resp.headers())?;
        Ok(resp)
    }

    async fn send_raw_bytes(
        &self,
        method: Method,
        path: &str,
        bytes: &[u8],
        content_type: &str,
    ) -> Result<Response, ClientError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self.http.request(method.clone(), url);
        let is_unsafe = matches!(
            method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        let headers = self.build_auth_headers(is_unsafe)?;
        req = req.headers(headers);
        let ct = HeaderValue::from_str(content_type)
            .map_err(|_| ClientError::InvalidInput("invalid content type"))?;
        req = req.header(header::CONTENT_TYPE, ct);
        req = req.body(bytes.to_vec());

        let resp = req.send().await.map_err(|_| ClientError::Transport)?;
        self.remember_cookies(resp.headers())?;
        Ok(resp)
    }

    fn build_auth_headers(&self, is_unsafe: bool) -> Result<HeaderMap, ClientError> {
        let mut headers = HeaderMap::new();
        let guard = self.auth.read().map_err(|_| ClientError::Transport)?;
        match &*guard {
            RemoteAuth::Anonymous => {}
            RemoteAuth::ApiKey(key) => {
                let auth_val = Zeroizing::new(format!("Bearer {}", key.as_str()));
                let hv = HeaderValue::from_str(&auth_val)
                    .map_err(|_| ClientError::InvalidInput("invalid api key header"))?;
                headers.insert(header::AUTHORIZATION, hv);
            }
            RemoteAuth::Session {
                session_cookie_name,
                csrf_cookie_name,
                session,
                csrf,
            } => {
                let mut pairs: Vec<Zeroizing<String>> = Vec::new();
                if let Some(s) = session {
                    pairs.push(Zeroizing::new(format!(
                        "{session_cookie_name}={}",
                        s.as_str()
                    )));
                }
                if let Some(c) = csrf {
                    pairs.push(Zeroizing::new(format!("{csrf_cookie_name}={}", c.as_str())));
                }
                if !pairs.is_empty() {
                    let mut joined = Zeroizing::new(String::new());
                    for (idx, pair) in pairs.iter().enumerate() {
                        if idx > 0 {
                            joined.push_str("; ");
                        }
                        joined.push_str(pair);
                    }
                    let hv = HeaderValue::from_str(&joined)
                        .map_err(|_| ClientError::InvalidInput("invalid cookie header"))?;
                    headers.insert(header::COOKIE, hv);
                }
                if is_unsafe {
                    let origin_hv = HeaderValue::from_str(&self.origin)
                        .map_err(|_| ClientError::InvalidInput("invalid origin"))?;
                    headers.insert(header::ORIGIN, origin_hv);
                    if let Some(c) = csrf {
                        let csrf_hv = HeaderValue::from_str(c.as_str())
                            .map_err(|_| ClientError::InvalidInput("invalid csrf token"))?;
                        headers.insert("x-csrf-token", csrf_hv);
                    }
                }
            }
        }
        Ok(headers)
    }

    fn remember_cookies(&self, resp_headers: &HeaderMap) -> Result<(), ClientError> {
        let mut guard = self.auth.write().map_err(|_| ClientError::Transport)?;
        let RemoteAuth::Session {
            session_cookie_name,
            csrf_cookie_name,
            session,
            csrf,
        } = &mut *guard
        else {
            return Ok(());
        };
        for value in resp_headers.get_all(header::SET_COOKIE) {
            let Ok(text) = value.to_str() else {
                continue;
            };
            let pair = text.split(';').next().unwrap_or("");
            let Some((name, val)) = pair.split_once('=') else {
                continue;
            };
            if name == "neotales.session" || name == "__Host-neotales.session" {
                name.clone_into(session_cookie_name);
                *session = if val.is_empty() {
                    None
                } else {
                    Some(SecretText::new(val))
                };
            } else if name == "neotales.csrf" || name == "__Host-neotales.csrf" {
                name.clone_into(csrf_cookie_name);
                *csrf = if val.is_empty() {
                    None
                } else {
                    Some(SecretText::new(val))
                };
            }
        }
        Ok(())
    }
}

fn encode_path_segment(raw: &str) -> Result<String, ClientError> {
    if raw.is_empty() {
        return Err(ClientError::InvalidInput("path segment cannot be empty"));
    }
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    Ok(out)
}

fn micros_now() -> Result<vaelguard_core::Timestamp, ClientError> {
    Ok(vaelguard_core::floor_micros(
        vaelguard_core::Timestamp::now_utc(),
    )?)
}

fn map_status_error(status: StatusCode) -> ClientError {
    match status {
        StatusCode::BAD_REQUEST => ClientError::InvalidInput("bad request"),
        StatusCode::UNAUTHORIZED => ClientError::AuthFailed,
        StatusCode::FORBIDDEN => ClientError::Forbidden,
        StatusCode::NOT_FOUND => ClientError::NotFound,
        StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => ClientError::Conflict,
        StatusCode::GONE => ClientError::KeyRevoked,
        StatusCode::SERVICE_UNAVAILABLE => ClientError::VaultLocked,
        other => ClientError::HttpStatus(other.as_u16()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_and_search_decode_metadata() {
        let mode: AuthModeDto = serde_json::from_str(
            r#"{"mode":"hybrid","standalone_enabled":true,"vaelspire_enabled":true}"#,
        )
        .unwrap();
        assert_eq!(mode.mode, "hybrid");
        assert!(mode.standalone_enabled && mode.vaelspire_enabled);

        // Native Mark 2 search hit + facets/total shape.
        let response: RemoteSearchResponse = serde_json::from_str(
            r#"{"hits":[{"secret_id":"018f0000-0000-7000-8000-000000000001","vault_id":"018f0000-0000-7000-8000-000000000002","key":"prod/db","leaf_key":"db","group_id":null,"secret_type":"login","tags":["env=prod"],"username":"svc","url_origin":"https://db.example.com","matched_fields":["path"]}],"facets":{"secret_types":{"login":1},"tags":{"env=prod":1},"vaults":{"work":1},"kinds":{"secret":1}},"total":1}"#,
        )
        .unwrap();
        assert_eq!(response.hits.len(), 1);
        assert_eq!(response.hits[0].key, "prod/db");
        assert_eq!(response.hits[0].tags[0].as_pair(), "env=prod");
        assert_eq!(response.total, 1);
        assert_eq!(response.facets.secret_types.get("login"), Some(&1));
        assert!(!response.incomplete);
    }

    #[test]
    fn status_mapping_covers_precondition_revoked_and_locked() {
        assert!(matches!(
            map_status_error(StatusCode::PRECONDITION_FAILED),
            ClientError::Conflict
        ));
        assert!(matches!(
            map_status_error(StatusCode::CONFLICT),
            ClientError::Conflict
        ));
        assert!(matches!(
            map_status_error(StatusCode::GONE),
            ClientError::KeyRevoked
        ));
        assert!(matches!(
            map_status_error(StatusCode::SERVICE_UNAVAILABLE),
            ClientError::VaultLocked
        ));
        assert!(matches!(
            map_status_error(StatusCode::UNAUTHORIZED),
            ClientError::AuthFailed
        ));
    }

    #[test]
    fn member_share_created_debug_redacts_token() {
        let created: MemberShareCreatedDto = serde_json::from_str(
            r#"{"share_id":"018f0000-0000-7000-8000-000000000001","token":"vgshare-secret-token","expires_at":"2027-01-01T00:00:00Z","max_views":null,"pinned_row_version":3,"projection":["value"]}"#,
        )
        .unwrap();
        let debug = format!("{created:?}");
        assert!(!debug.contains("vgshare-secret-token"));
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn version_detail_flattens_summary() {
        let detail: SecretVersionDetailDto = serde_json::from_str(
            r#"{"secret_id":"018f0000-0000-7000-8000-000000000001","row_version":2,"secret_type":"login","template_revision":1,"group_id":null,"leaf_key":"db","disabled":false,"deleted_at":null,"recorded_at":"2026-01-01T00:00:00Z","fields":[]}"#,
        )
        .unwrap();
        assert_eq!(detail.version.row_version, 2);
        assert_eq!(detail.version.leaf_key, "db");
    }
}
