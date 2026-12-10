//! Async HTTP client for `vaelguard-server` supporting both browser-session+CSRF and API key auth.

use std::fmt;
use std::sync::{Arc, RwLock};

use reqwest::header::{self, HeaderMap, HeaderValue};
use reqwest::{Client, Method, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use vaelguard_core::api::{
    AssignMemberRoleRequestDto, CreateApiKeyRequestDto, CreateApiKeyResponseDto,
    CreateFolderRequestDto, CreateGrantRequestDto, CreateSecretLinkRequestDto,
    CreateSecretRequestDto, CreateVaultRequestDto, FolderDto, GrantDto, ListApiKeysResponseDto,
    ListAuditResponseDto, ListChangesResponseDto, ListFoldersResponseDto, ListGrantsResponseDto,
    ListItemsResponseDto, ListLinksResponseDto, ListMembersResponseDto, ListRolesResponseDto,
    ListSecretVersionsResponseDto, ListVaultsResponseDto, MeResponseDto, RevealSecretRequestDto,
    RevealSecretResponseDto, RowVersionRequestDto, SecretDetailDto, SecretLinkDto,
    SecretSummaryDto, SecretVersionMetaDto, SyncSeqResponseDto, SystemStatusDto, UnlockRequestDto,
    UpdateFolderRequestDto, UpdateSecretRequestDto, VaultDto, VaultHealthDto, WireSecretText,
};
use vaelguard_core::{
    Id, SecretBytes, SecretText, Timestamp, VaultSecretKind, VgUri, floor_micros,
    parse_rfc3339_micros,
};
use zeroize::Zeroizing;

use crate::error::ClientError;
use crate::uri_extract::extract_vg_field;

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

/// Public authentication capabilities advertised by a server.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthModeDto {
    /// Authentication mode: standalone, vaelspire, or hybrid.
    pub mode: String,
    /// Whether built-in identity is enabled.
    pub standalone_enabled: bool,
    /// Whether external identity is enabled.
    pub vaelspire_enabled: bool,
}

/// Metadata search filters.
#[derive(Debug, Clone, Default)]
pub struct RemoteSearchQuery {
    /// Text to match against metadata.
    pub query: String,
    /// Optional server search kind.
    pub kind: Option<String>,
    /// Optional vault ID or slug.
    pub vault: Option<String>,
    /// Maximum number of results.
    pub limit: Option<usize>,
}

/// A metadata tag on a search hit.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteSearchTag {
    /// Tag name.
    pub key: String,
    /// Optional tag value.
    pub value: Option<String>,
}

/// A metadata-only search hit.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteSearchHit {
    /// Source type.
    pub source: String,
    /// Source identifier, when available.
    pub source_id: Option<String>,
    /// Vault slug or backend name.
    pub source_name: String,
    /// Entry kind.
    pub kind: String,
    /// Entry identifier.
    pub id: String,
    /// Entry path.
    pub path: String,
    /// Optional display title.
    pub title: Option<String>,
    /// Metadata tags.
    pub tags: Vec<RemoteSearchTag>,
    /// Optional expiry timestamp.
    pub expires_at: Option<String>,
    /// Entry status.
    pub status: String,
    /// Names of matching metadata fields.
    pub matched: Vec<String>,
    /// Canonical URI.
    pub uri: String,
}

/// Search results and completeness indication.
#[derive(Debug, Clone, Deserialize)]
pub struct RemoteSearchResponse {
    /// Authorized metadata hits.
    pub hits: Vec<RemoteSearchHit>,
    /// Whether a bounded external source was searched.
    pub incomplete: bool,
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

    /// Discover the server's public authentication mode.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn auth_mode(&self) -> Result<AuthModeDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/auth/mode", Option::<&()>::None)
            .await
    }

    /// Search authorized metadata without revealing secret values.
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
            if let Some(limit) = query.limit {
                pairs.append_pair("limit", &limit.to_string());
            }
        }
        let path = format!("{}?{}", url.path(), url.query().unwrap_or_default());
        self.request_json(Method::GET, &path, Option::<&()>::None)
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

    /// Query `GET /api/v1/me`.
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP or decode failure.
    pub async fn me(&self) -> Result<MeResponseDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/me", Option::<&()>::None)
            .await
    }

    /// List API keys (`GET /api/v1/api-keys`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_api_keys(&self) -> Result<ListApiKeysResponseDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/api-keys", Option::<&()>::None)
            .await
    }

    /// Create an API key (`POST /api/v1/api-keys`).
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

    /// List tenant members (`GET /api/v1/members`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_members(&self) -> Result<ListMembersResponseDto, ClientError> {
        self.request_json(Method::GET, "/api/v1/members", Option::<&()>::None)
            .await
    }

    /// Assign a role to a member (`POST /api/v1/members/{user_id}/roles`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn assign_member_role(&self, user_id: Id, role: &str) -> Result<(), ClientError> {
        let req = AssignMemberRoleRequestDto {
            role: role.to_owned(),
        };
        self.request_empty(
            Method::POST,
            &format!("/api/v1/members/{user_id}/roles"),
            Some(&req),
        )
        .await
    }

    /// Remove a role from a member (`DELETE /api/v1/members/{user_id}/roles/{role}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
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

    /// Create a vault (`POST /api/v1/vaults`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_vault(&self, req: &CreateVaultRequestDto) -> Result<VaultDto, ClientError> {
        self.request_json(Method::POST, "/api/v1/vaults", Some(req))
            .await
    }

    /// Delete (trash) a vault (`DELETE /api/v1/vaults/{vault_id}`).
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

    /// List folders in a vault (`GET /api/v1/vaults/{vault_id}/folders`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_folders(&self, vault_id: Id) -> Result<Vec<FolderDto>, ClientError> {
        let resp: ListFoldersResponseDto = self
            .request_json(
                Method::GET,
                &format!("/api/v1/vaults/{vault_id}/folders"),
                Option::<&()>::None,
            )
            .await?;
        Ok(resp.folders)
    }

    /// Create a folder (`POST /api/v1/vaults/{vault_id}/folders`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_folder(
        &self,
        vault_id: Id,
        req: &CreateFolderRequestDto,
    ) -> Result<FolderDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/folders"),
            Some(req),
        )
        .await
    }

    /// Rename, move, or update a folder with atomic descendant path cascade
    /// (`PUT /api/v1/vaults/{vault_id}/folders/{folder_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_folder(
        &self,
        vault_id: Id,
        folder_id: Id,
        req: &UpdateFolderRequestDto,
    ) -> Result<FolderDto, ClientError> {
        self.request_json(
            Method::PUT,
            &format!("/api/v1/vaults/{vault_id}/folders/{folder_id}"),
            Some(req),
        )
        .await
    }

    /// Delete (trash) a folder (`DELETE /api/v1/vaults/{vault_id}/folders/{folder_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_folder(
        &self,
        vault_id: Id,
        folder_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/folders/{folder_id}"),
            body.as_ref(),
        )
        .await
    }

    /// List generic vault entries across all kinds (`GET /api/v1/vaults/{vault_id}/items`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_items(
        &self,
        vault_id: Id,
        kind: Option<VaultSecretKind>,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<SecretSummaryDto>, ClientError> {
        let path_and_query = self.build_items_list_path(
            &format!("/api/v1/vaults/{vault_id}/items"),
            kind,
            include_deleted,
            query,
        )?;
        let resp: ListItemsResponseDto = self
            .request_json(Method::GET, &path_and_query, Option::<&()>::None)
            .await?;
        Ok(resp.items)
    }

    fn build_items_list_path(
        &self,
        api_path: &str,
        kind: Option<VaultSecretKind>,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<String, ClientError> {
        let mut url = Url::parse(&format!("{}{}", self.base_url, api_path))
            .map_err(|_| ClientError::InvalidInput("invalid url"))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(k) = kind {
                pairs.append_pair("kind", k.as_str());
            }
            if include_deleted {
                pairs.append_pair("include_deleted", "true");
            }
            if let Some(q) = query {
                pairs.append_pair("q", q);
            }
        }
        Ok(match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_owned(),
        })
    }

    /// List secrets of a single kind via the typed resource route
    /// (`GET /api/v1/vaults/{vault}/{kind_segment}`).
    ///
    /// `vault` may be a vault UUID or slug.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn list_by_kind(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<SecretSummaryDto>, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let base_path = format!("/api/v1/vaults/{vault_seg}/{}", kind.uri_segment());
        let path_and_query =
            self.build_items_list_path(&base_path, None, include_deleted, query)?;
        let resp: ListItemsResponseDto = self
            .request_json(Method::GET, &path_and_query, Option::<&()>::None)
            .await?;
        Ok(resp.items)
    }

    /// Create a secret via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/{kind_segment}`).
    ///
    /// `vault` may be a vault UUID or slug.
    ///
    /// # Errors
    /// Returns [`ClientError::InvalidInput`] if `req.secret_kind != kind` or `vault` is empty,
    /// or [`ClientError`] on HTTP failure.
    pub async fn create_by_kind(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        req: &CreateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        if req.secret_kind != kind {
            return Err(ClientError::InvalidInput("secret_kind mismatch"));
        }
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_seg}/{}", kind.uri_segment()),
            Some(req),
        )
        .await
    }

    /// Fetch secret metadata + aux metadata + links via the typed resource route
    /// (`GET /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}`).
    ///
    /// `vault` may be a vault UUID or slug; `name_or_id` may be a path or secret UUID.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn get_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
    ) -> Result<SecretDetailDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        self.request_json(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}",
                kind.uri_segment()
            ),
            Option::<&()>::None,
        )
        .await
    }

    /// Update a secret via the typed resource route
    /// (`PUT /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn update_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        req: &UpdateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        self.request_json(
            Method::PUT,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}",
                kind.uri_segment()
            ),
            Some(req),
        )
        .await
    }

    /// Trash or purge a secret via the typed resource route
    /// (`DELETE /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}[?purge=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn delete_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        purge: bool,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let path = if purge {
            format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}?purge=true",
                kind.uri_segment()
            )
        } else {
            format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}",
                kind.uri_segment()
            )
        };
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(Method::DELETE, &path, body.as_ref())
            .await
    }

    /// Restore a trashed secret via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/restore`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn restore_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/restore",
                kind.uri_segment()
            ),
            body.as_ref(),
        )
        .await
    }

    /// List version metadata via the typed resource route
    /// (`GET /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/versions`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn list_versions_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
    ) -> Result<ListSecretVersionsResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        self.request_json(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/versions",
                kind.uri_segment()
            ),
            Option::<&()>::None,
        )
        .await
    }

    /// Fetch specific version metadata via the typed resource route
    /// (`GET /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/{version}`).
    ///
    /// `version` may be `"latest"`, a positive version number (`"1"`, `"2"`), or a `version_id` UUID.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn get_version(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        version: &str,
    ) -> Result<SecretVersionMetaDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let ver_seg = encode_non_empty_segment(version, "version cannot be empty")?;
        self.request_json(
            Method::GET,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/{ver_seg}",
                kind.uri_segment()
            ),
            Option::<&()>::None,
        )
        .await
    }

    /// Restore a historical version by creating a new latest version via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/{version}/restore`).
    ///
    /// `version` may be `"latest"`, a positive version number (`"1"`, `"2"`), or a `version_id` UUID.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn restore_version_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        version: &str,
        expected_row_version: Option<u64>,
    ) -> Result<SecretSummaryDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let ver_seg = encode_non_empty_segment(version, "version cannot be empty")?;
        let body = expected_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/{ver_seg}/restore",
                kind.uri_segment()
            ),
            body.as_ref(),
        )
        .await
    }

    /// Reveal a secret payload via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/reveal`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn reveal_by_name_or_id(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        version_num: Option<u64>,
    ) -> Result<RevealSecretResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let req = RevealSecretRequestDto { version_num };
        self.request_json(
            Method::POST,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/reveal",
                kind.uri_segment()
            ),
            Some(&req),
        )
        .await
    }

    /// Reveal a specific secret version via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/{kind_segment}/{name_or_id}/{version}/reveal`).
    ///
    /// `version` may be `"latest"`, a positive version number (`"1"`, `"2"`), or a `version_id` UUID.
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn reveal_version(
        &self,
        vault: &str,
        kind: VaultSecretKind,
        name_or_id: &str,
        version: &str,
    ) -> Result<RevealSecretResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let ver_seg = encode_non_empty_segment(version, "version cannot be empty")?;
        self.request_json(
            Method::POST,
            &format!(
                "/api/v1/vaults/{vault_seg}/{}/{secret_seg}/{ver_seg}/reveal",
                kind.uri_segment()
            ),
            Option::<&()>::None,
        )
        .await
    }

    /// Revoke a `Key` secret via the typed resource route
    /// (`POST /api/v1/vaults/{vault}/keys/{name_or_id}/revoke`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn revoke_key_by_name_or_id(
        &self,
        vault: &str,
        name_or_id: &str,
        expected_key_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        let vault_seg = encode_non_empty_segment(vault, "vault cannot be empty")?;
        let secret_seg = encode_non_empty_segment(name_or_id, "name_or_id cannot be empty")?;
        let body = expected_key_row_version.map(|v| RowVersionRequestDto {
            expected_row_version: v,
        });
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_seg}/keys/{secret_seg}/revoke"),
            body.as_ref(),
        )
        .await
    }

    /// Create a secret (`POST /api/v1/vaults/{vault_id}/{kind_segment}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_secret(
        &self,
        vault_id: Id,
        req: &CreateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        self.create_by_kind(&vault_id.to_string(), req.secret_kind, req)
            .await
    }

    /// Fetch secret metadata + aux metadata + links
    /// (`GET /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn get_secret(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
    ) -> Result<SecretDetailDto, ClientError> {
        self.get_by_name_or_id(&vault_id.to_string(), kind, &secret_id.to_string())
            .await
    }

    /// Update a secret (`PUT /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn update_secret(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
        req: &UpdateSecretRequestDto,
    ) -> Result<SecretSummaryDto, ClientError> {
        self.update_by_name_or_id(&vault_id.to_string(), kind, &secret_id.to_string(), req)
            .await
    }

    /// Reveal a secret payload (`POST /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}/reveal`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn reveal_secret(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
        version_num: Option<u64>,
    ) -> Result<RevealSecretResponseDto, ClientError> {
        self.reveal_by_name_or_id(
            &vault_id.to_string(),
            kind,
            &secret_id.to_string(),
            version_num,
        )
        .await
    }

    /// List secret version metadata
    /// (`GET /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}/versions`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_secret_versions(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
    ) -> Result<ListSecretVersionsResponseDto, ClientError> {
        self.list_versions_by_name_or_id(&vault_id.to_string(), kind, &secret_id.to_string())
            .await
    }

    /// Trash or hard-purge a secret
    /// (`DELETE /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}[?purge=true]`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_secret(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
        purge: bool,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        self.delete_by_name_or_id(
            &vault_id.to_string(),
            kind,
            &secret_id.to_string(),
            purge,
            expected_row_version,
        )
        .await
    }

    /// Restore a trashed secret
    /// (`POST /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}/restore`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn restore_secret(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
        expected_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        self.restore_by_name_or_id(
            &vault_id.to_string(),
            kind,
            &secret_id.to_string(),
            expected_row_version,
        )
        .await
    }

    /// Restore a historical secret version by creating a new latest version
    /// (`POST /api/v1/vaults/{vault_id}/{kind_segment}/{secret_id}/{version}/restore`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on invalid input or HTTP failure.
    pub async fn restore_secret_version(
        &self,
        vault_id: Id,
        kind: VaultSecretKind,
        secret_id: Id,
        version: &str,
        expected_row_version: Option<u64>,
    ) -> Result<SecretSummaryDto, ClientError> {
        self.restore_version_by_name_or_id(
            &vault_id.to_string(),
            kind,
            &secret_id.to_string(),
            version,
            expected_row_version,
        )
        .await
    }

    /// Revoke a `Key` secret (`POST /api/v1/vaults/{vault_id}/keys/{secret_id}/revoke`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn revoke_key_secret(
        &self,
        vault_id: Id,
        secret_id: Id,
        expected_key_row_version: Option<u64>,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        self.revoke_key_by_name_or_id(
            &vault_id.to_string(),
            &secret_id.to_string(),
            expected_key_row_version,
        )
        .await
    }

    /// List links in a vault (`GET /api/v1/vaults/{vault_id}/links`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn list_links(
        &self,
        vault_id: Id,
        secret_id: Option<Id>,
    ) -> Result<Vec<SecretLinkDto>, ClientError> {
        let path = match secret_id {
            Some(id) => format!("/api/v1/vaults/{vault_id}/links?secret_id={id}"),
            None => format!("/api/v1/vaults/{vault_id}/links"),
        };
        let resp: ListLinksResponseDto = self
            .request_json(Method::GET, &path, Option::<&()>::None)
            .await?;
        Ok(resp.links)
    }

    /// Create a secret link (`POST /api/v1/vaults/{vault_id}/links`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn create_link(
        &self,
        vault_id: Id,
        req: &CreateSecretLinkRequestDto,
    ) -> Result<SecretLinkDto, ClientError> {
        self.request_json(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/links"),
            Some(req),
        )
        .await
    }

    /// Delete a secret link (`DELETE /api/v1/vaults/{vault_id}/links/{composite_id}`).
    ///
    /// # Errors
    /// Returns [`ClientError`] on HTTP failure.
    pub async fn delete_link(
        &self,
        vault_id: Id,
        link: &SecretLinkDto,
    ) -> Result<SyncSeqResponseDto, ClientError> {
        self.request_json(
            Method::DELETE,
            &format!("/api/v1/vaults/{vault_id}/links/{}", link.composite_id()),
            Option::<&()>::None,
        )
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
        req: &CreateGrantRequestDto,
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

    /// Resolve a `vg://<vault-slug>/<kind>/<path>[#<field>]` URI against a `ServerSealed` vault.
    ///
    /// # Errors
    /// Returns [`ClientError`] if the vault or item is missing, disabled, revoked, locked,
    /// `client_e2ee_double` (requires local DEK), or `#field` is not found.
    pub async fn resolve_vg_uri(&self, uri: &VgUri) -> Result<SecretBytes, ClientError> {
        let detail = self
            .get_by_name_or_id(uri.vault_slug.as_str(), uri.kind, uri.path.as_str())
            .await?;
        if detail.secret.disabled {
            return Err(ClientError::Forbidden);
        }
        if let Some(exp_str) = &detail.secret.expires_at {
            let exp = parse_rfc3339_micros(exp_str)?;
            let now = floor_micros(Timestamp::now_utc())?;
            if exp <= now {
                return Err(ClientError::Forbidden);
            }
        }
        match self
            .reveal_by_name_or_id(uri.vault_slug.as_str(), uri.kind, uri.path.as_str(), None)
            .await?
        {
            RevealSecretResponseDto::ServerSealed { payload, .. } => {
                extract_vg_field(payload, uri.field.as_deref())
            }
            RevealSecretResponseDto::ClientE2eeDouble { .. } => Err(ClientError::InvalidInput(
                "cannot resolve client_e2ee_double URI without local vault DEK",
            )),
        }
    }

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

fn encode_non_empty_segment(raw: &str, empty_msg: &'static str) -> Result<String, ClientError> {
    if raw.is_empty() {
        return Err(ClientError::InvalidInput(empty_msg));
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

fn map_status_error(status: StatusCode) -> ClientError {
    match status {
        StatusCode::BAD_REQUEST => ClientError::InvalidInput("bad request"),
        StatusCode::UNAUTHORIZED => ClientError::AuthFailed,
        StatusCode::FORBIDDEN => ClientError::Forbidden,
        StatusCode::NOT_FOUND => ClientError::NotFound,
        StatusCode::CONFLICT => ClientError::Conflict,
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
        let response: RemoteSearchResponse = serde_json::from_str(
            r#"{"hits":[{"source":"vault","source_id":"v","source_name":"work","kind":"login","id":"i","path":"a","title":null,"tags":[],"expires_at":null,"status":"live","matched":["path"],"uri":"vg://work/logins/a"}],"incomplete":false}"#,
        ).unwrap();
        assert_eq!(response.hits[0].path, "a");
        assert!(!response.incomplete);
    }
}
