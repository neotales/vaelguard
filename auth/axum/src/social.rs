//! GitHub, Google, and Microsoft sign-in through the router's session cookie.
//!
//! The provider set is closed. Configuration chooses the endpoints and the client
//! credentials; it cannot add a provider. The raw state value is bound to both a
//! server-stored keyed digest and an `HttpOnly; SameSite=Lax` browser state cookie
//! carrying the PKCE `code_verifier` (and OIDC `nonce`) protected by a keyed MAC.

use std::fmt;
use std::time::Duration as StdDuration;

use axum::extract::{Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use neotales_x_auth::token_digest;
use neotales_x_auth_core::{AuthError, AuthStore, SocialProvider};
use reqwest::Client;
use serde_json::{Value, json};
use time::Duration;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    AuthState, append_cookie, auth_error, call_for, cleared_oauth_state_cookie, constant_time_eq,
    cookie, fail, now, oauth_state_cookie, oauth_state_cookie_name,
};

const HTTP_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const HTTP_CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(5);
const OAUTH_COOKIE_MAC_DOMAIN: &str = "oauth-state-cookie";

/// A provider's endpoints and the application's client credentials.
///
/// `new` fills in that provider's public endpoints and a ten-minute state lifetime.
/// Replace any endpoint with the builder methods, which is how a test points the token
/// exchange and user-info request at a local fake. The client secret is held in
/// [`Zeroizing`] and omitted from [`Debug`]; it is never placed in a response body, a
/// log line, or an audit row.
pub struct SocialConfig {
    provider: SocialProvider,
    client_id: String,
    client_secret: Zeroizing<String>,
    redirect_uri: String,
    authorization_url: String,
    token_url: String,
    user_info_url: String,
    email_url: Option<String>,
    scopes: Vec<String>,
    state_ttl: Duration,
    client: Client,
}

impl fmt::Debug for SocialConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialConfig")
            .field("provider", &self.provider)
            .field("client_id", &self.client_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("authorization_url", &self.authorization_url)
            .field("token_url", &self.token_url)
            .field("user_info_url", &self.user_info_url)
            .field("email_url", &self.email_url)
            .field("scopes", &self.scopes)
            .field("state_ttl", &self.state_ttl)
            .finish_non_exhaustive()
    }
}

impl Clone for SocialConfig {
    fn clone(&self) -> Self {
        Self {
            provider: self.provider,
            client_id: self.client_id.clone(),
            client_secret: self.client_secret.clone(),
            redirect_uri: self.redirect_uri.clone(),
            authorization_url: self.authorization_url.clone(),
            token_url: self.token_url.clone(),
            user_info_url: self.user_info_url.clone(),
            email_url: self.email_url.clone(),
            scopes: self.scopes.clone(),
            state_ttl: self.state_ttl,
            client: self.client.clone(),
        }
    }
}

impl SocialConfig {
    /// Configure one provider.
    ///
    /// `redirect_uri` is the library callback the application mounted. It is sent to
    /// the provider at start and again at the token exchange; the callback never reads
    /// a `redirect_uri` from the query string.
    #[must_use]
    pub fn new(
        provider: SocialProvider,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let (authorization_url, token_url, user_info_url, scopes) = match provider {
            SocialProvider::GitHub => (
                "https://github.com/login/oauth/authorize",
                "https://github.com/login/oauth/access_token",
                "https://api.github.com/user",
                vec!["read:user".to_owned(), "user:email".to_owned()],
            ),
            SocialProvider::Google => (
                "https://accounts.google.com/o/oauth2/v2/auth",
                "https://oauth2.googleapis.com/token",
                "https://openidconnect.googleapis.com/v1/userinfo",
                vec![
                    "openid".to_owned(),
                    "email".to_owned(),
                    "profile".to_owned(),
                ],
            ),
            SocialProvider::Microsoft => (
                "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                "https://login.microsoftonline.com/common/oauth2/v2.0/token",
                "https://graph.microsoft.com/oidc/userinfo",
                vec![
                    "openid".to_owned(),
                    "email".to_owned(),
                    "profile".to_owned(),
                ],
            ),
        };
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            provider,
            client_id: client_id.into(),
            client_secret: Zeroizing::new(client_secret.into()),
            redirect_uri: redirect_uri.into(),
            authorization_url: authorization_url.to_owned(),
            token_url: token_url.to_owned(),
            user_info_url: user_info_url.to_owned(),
            email_url: None,
            scopes,
            state_ttl: Duration::minutes(10),
            client,
        }
    }

    /// Replace the browser-facing authorization endpoint.
    #[must_use]
    pub fn authorization_url(mut self, url: impl Into<String>) -> Self {
        self.authorization_url = url.into();
        self
    }

    /// Replace the endpoint the callback posts the authorization code to.
    #[must_use]
    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = url.into();
        self
    }

    /// Replace the endpoint that returns the provider's subject, email, and
    /// `email_verified` flag.
    #[must_use]
    pub fn user_info_url(mut self, url: impl Into<String>) -> Self {
        self.user_info_url = url.into();
        self
    }

    /// Point GitHub's verified-email list at a URL. Off by default, so a callback
    /// whose user-info response carries `email_verified` makes no second request.
    #[must_use]
    pub fn email_url(mut self, url: Option<impl Into<String>>) -> Self {
        self.email_url = url.map(Into::into);
        self
    }

    /// Replace the requested scopes.
    #[must_use]
    pub fn scopes<I, S>(mut self, scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    /// Replace the state lifetime. The default is ten minutes.
    #[must_use]
    pub fn state_ttl(mut self, ttl: Duration) -> Self {
        self.state_ttl = ttl;
        self
    }

    /// The provider this configuration signs in.
    #[must_use]
    pub fn provider(&self) -> SocialProvider {
        self.provider
    }

    /// The state lifetime supplied to [`neotales_x_auth::Auth::start_social_state`].
    #[must_use]
    pub fn state_ttl_value(&self) -> Duration {
        self.state_ttl
    }

    #[cfg(feature = "oidc")]
    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    #[cfg(feature = "oidc")]
    pub(crate) fn client_secret(&self) -> &str {
        &self.client_secret
    }

    /// The authorization URL the start route redirects to, with the configured
    /// callback, one-time state, PKCE S256 challenge, and optional OIDC nonce.
    pub(crate) fn authorization_redirect(
        &self,
        state: &str,
        code_challenge: &str,
        nonce: Option<&str>,
    ) -> Result<String, AuthError> {
        let mut url = Url::parse(&self.authorization_url).map_err(|_| AuthError::Store)?;
        {
            let mut pairs = url.query_pairs_mut();
            pairs
                .append_pair("response_type", "code")
                .append_pair("client_id", &self.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.scopes.join(" "))
                .append_pair("state", state)
                .append_pair("code_challenge", code_challenge)
                .append_pair("code_challenge_method", "S256");
            if let Some(nonce) = nonce {
                pairs.append_pair("nonce", nonce);
            }
        }
        Ok(url.into())
    }

    /// Exchange the code at the configured token endpoint using PKCE `code_verifier`.
    pub(crate) async fn exchange_code(
        &self,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, AuthError> {
        let response = self
            .client
            .post(&self.token_url)
            .header(header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("code_verifier", code_verifier),
            ])
            .send()
            .await
            .map_err(|_| AuthError::Store)?;
        if !response.status().is_success() {
            return Err(AuthError::Unauthorized);
        }
        let body: Value = response.json().await.map_err(|_| AuthError::Unauthorized)?;
        let access_token = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
            .ok_or(AuthError::Unauthorized)?;
        let id_token = body
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
            .map(str::to_owned);
        Ok(TokenResponse {
            access_token,
            id_token,
        })
    }

    /// Read the provider's subject and email. GitHub's public user object can omit the
    /// address, so a configured `email_url` fills it in when the address is not already
    /// marked verified.
    pub(crate) async fn user_info(&self, access_token: &str) -> Result<SocialUser, AuthError> {
        let response = self
            .client
            .get(&self.user_info_url)
            .bearer_auth(access_token)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| AuthError::Store)?;
        if !response.status().is_success() {
            return Err(AuthError::Unauthorized);
        }
        let body: Value = response.json().await.map_err(|_| AuthError::Unauthorized)?;
        let mut user = parse_user(&body)?;
        if self.provider == SocialProvider::GitHub
            && !user.email_verified
            && let Some(email_url) = &self.email_url
            && let Some((email, verified)) = self.github_email(access_token, email_url).await?
        {
            user.email = Some(email);
            user.email_verified = verified;
        }
        if user.email.is_none() {
            return Err(AuthError::Invalid);
        }
        Ok(user)
    }

    /// The verified address from GitHub's email list, preferring the primary one.
    async fn github_email(
        &self,
        access_token: &str,
        url: &str,
    ) -> Result<Option<(String, bool)>, AuthError> {
        let response = self
            .client
            .get(url)
            .bearer_auth(access_token)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|_| AuthError::Store)?;
        if !response.status().is_success() {
            return Err(AuthError::Store);
        }
        let list: Vec<Value> = response.json().await.map_err(|_| AuthError::Store)?;
        let mut fallback = None;
        for item in list {
            if item.get("verified").and_then(Value::as_bool) != Some(true) {
                continue;
            }
            let Some(email) = item.get("email").and_then(Value::as_str) else {
                continue;
            };
            if item.get("primary").and_then(Value::as_bool) == Some(true) {
                return Ok(Some((email.to_owned(), true)));
            }
            fallback.get_or_insert_with(|| (email.to_owned(), true));
        }
        Ok(fallback)
    }
}

pub(crate) struct TokenResponse {
    pub(crate) access_token: String,
    #[cfg_attr(not(feature = "oidc"), allow(dead_code))]
    pub(crate) id_token: Option<String>,
}

/// The provider fields the library signs in with.
#[derive(Debug)]
pub(crate) struct SocialUser {
    pub(crate) subject: String,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: bool,
}

fn parse_user(body: &Value) -> Result<SocialUser, AuthError> {
    let subject = body
        .get("sub")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| {
            body.get("id").map(|id| match id {
                Value::String(value) => value.clone(),
                other => other.to_string(),
            })
        })
        .filter(|subject| !subject.is_empty())
        .ok_or(AuthError::Unauthorized)?;
    let email = body
        .get("email")
        .and_then(Value::as_str)
        .or_else(|| body.get("mail").and_then(Value::as_str))
        .or_else(|| body.get("userPrincipalName").and_then(Value::as_str))
        .filter(|email| !email.is_empty())
        .map(str::to_owned);
    let email_verified = body
        .get("email_verified")
        .and_then(Value::as_bool)
        .or_else(|| body.get("verified_email").and_then(Value::as_bool))
        .unwrap_or(false);
    Ok(SocialUser {
        subject,
        email,
        email_verified,
    })
}

pub(crate) fn query_param(request: &Request, name: &str) -> Option<String> {
    url::form_urlencoded::parse(request.uri().query()?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(crate) struct BoundOAuthCookie {
    pub(crate) code_verifier: String,
    pub(crate) nonce: Option<String>,
}

fn random_b64_token() -> String {
    let mut bytes = [0u8; 32];
    bytes[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    base64url_encode(&bytes)
}

fn sign_oauth_cookie<S>(
    state: &AuthState<S>,
    provider: &str,
    state_secret: &str,
    code_verifier: &str,
    nonce: Option<&str>,
) -> String {
    let payload = json!({
        "p": provider,
        "s": state_secret,
        "v": code_verifier,
        "n": nonce,
    })
    .to_string();
    let payload_b64 = base64url_encode(payload.as_bytes());
    let (_, tag) = token_digest(&state.key, OAUTH_COOKIE_MAC_DOMAIN, &payload_b64);
    format!("{payload_b64}.{tag}")
}

fn verify_oauth_cookie<S>(
    state: &AuthState<S>,
    request: &Request,
    expected_provider: &str,
    expected_state: &str,
) -> Option<BoundOAuthCookie> {
    let raw = cookie(request, oauth_state_cookie_name(state))?;
    let (payload_b64, tag) = raw.split_once('.')?;
    if payload_b64.is_empty() || tag.is_empty() {
        return None;
    }
    let (_, expected_tag) = token_digest(&state.key, OAUTH_COOKIE_MAC_DOMAIN, payload_b64);
    if !constant_time_eq(tag.as_bytes(), expected_tag.as_bytes()) {
        return None;
    }
    let payload_bytes = base64url_decode(payload_b64).ok()?;
    let payload: Value = serde_json::from_slice(&payload_bytes).ok()?;
    let provider = payload.get("p").and_then(Value::as_str)?;
    let bound_state = payload.get("s").and_then(Value::as_str)?;
    let code_verifier = payload.get("v").and_then(Value::as_str)?;
    if provider != expected_provider
        || code_verifier.is_empty()
        || !constant_time_eq(bound_state.as_bytes(), expected_state.as_bytes())
    {
        return None;
    }
    let nonce = payload
        .get("n")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    Some(BoundOAuthCookie {
        code_verifier: code_verifier.to_owned(),
        nonce,
    })
}

pub(crate) async fn start_oauth_redirect<S: AuthStore + 'static>(
    state: &AuthState<S>,
    config: &SocialConfig,
    provider_name: &str,
    with_nonce: bool,
) -> Response {
    let state_secret = match state
        .auth()
        .start_social_state(
            state.tenant(),
            provider_name,
            config.state_ttl_value(),
            now(),
        )
        .await
    {
        Ok(secret) => secret,
        Err(error) => return auth_error(error),
    };
    let code_verifier = random_b64_token();
    let code_challenge = base64url_encode(&sha256(code_verifier.as_bytes()));
    let nonce = with_nonce.then(random_b64_token);
    let location = match config.authorization_redirect(
        state_secret.expose(),
        &code_challenge,
        nonce.as_deref(),
    ) {
        Ok(location) => location,
        Err(error) => return auth_error(error),
    };
    let cookie_value = sign_oauth_cookie(
        state,
        provider_name,
        state_secret.expose(),
        &code_verifier,
        nonce.as_deref(),
    );
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    append_cookie(&mut response, &oauth_state_cookie(state, &cookie_value));
    response
}

pub(crate) struct CallbackValidated {
    pub(crate) state_value: String,
    pub(crate) token: TokenResponse,
    pub(crate) user: SocialUser,
    pub(crate) email: String,
    pub(crate) nonce: Option<String>,
}

pub(crate) struct ExtractedOAuthParams {
    pub(crate) code: String,
    pub(crate) state_value: String,
    pub(crate) bound: BoundOAuthCookie,
}

pub(crate) fn extract_oauth_callback_params<S: AuthStore + 'static>(
    state: &AuthState<S>,
    provider_name: &str,
    request: &Request,
) -> Result<ExtractedOAuthParams, Response> {
    let Some(code) = query_param(request, "code") else {
        return Err(fail(StatusCode::BAD_REQUEST, "invalid request"));
    };
    let Some(state_value) = query_param(request, "state") else {
        return Err(auth_error(AuthError::Unauthorized));
    };
    let Some(bound) = verify_oauth_cookie(state, request, provider_name, &state_value) else {
        return Err(auth_error(AuthError::Unauthorized));
    };
    Ok(ExtractedOAuthParams {
        code,
        state_value,
        bound,
    })
}

pub(crate) async fn validate_oauth_callback<S: AuthStore + 'static>(
    state: &AuthState<S>,
    config: &SocialConfig,
    provider_name: &str,
    params: ExtractedOAuthParams,
) -> Result<CallbackValidated, Response> {
    let ExtractedOAuthParams {
        code,
        state_value,
        bound,
    } = params;
    if let Err(error) = state
        .auth()
        .check_social_state(state.tenant(), provider_name, &state_value, now())
        .await
    {
        return Err(auth_error(error));
    }
    let token = match config.exchange_code(&code, &bound.code_verifier).await {
        Ok(token) => token,
        Err(AuthError::Unauthorized) => return Err(auth_error(AuthError::Unauthorized)),
        Err(_) => return Err(auth_error(AuthError::Store)),
    };
    let user = match config.user_info(&token.access_token).await {
        Ok(user) => user,
        Err(AuthError::Unauthorized) => return Err(auth_error(AuthError::Unauthorized)),
        Err(AuthError::Invalid) => return Err(auth_error(AuthError::Invalid)),
        Err(_) => return Err(auth_error(AuthError::Store)),
    };
    if !user.email_verified {
        return Err(auth_error(AuthError::Unauthorized));
    }
    let Some(email) = user.email.clone() else {
        return Err(auth_error(AuthError::Invalid));
    };
    Ok(CallbackValidated {
        state_value,
        token,
        user,
        email,
        nonce: bound.nonce,
    })
}

/// Redirect to the provider's authorization endpoint.
///
/// The configured callback is the `redirect_uri`; a value in the query string is
/// ignored because this route takes no query parameters. An unknown provider is 404
/// and a feature-enabled router without that provider's configuration is 503.
pub async fn social_start<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    Path(provider): Path<String>,
) -> Response {
    let Ok(provider) = SocialProvider::parse(&provider) else {
        return fail(StatusCode::NOT_FOUND, "not found");
    };
    let Some(config) = state.social_config(provider) else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "social sign-in is not configured",
        );
    };
    start_oauth_redirect(&state, config, provider.as_str(), false).await
}

/// Spend the state, exchange the code, and set the session cookie.
///
/// A missing, unknown, expired, or already-spent state, missing/mismatched state
/// cookie, or unverified email is 401 and issues no session. A provider email that
/// belongs to another live account is 409 and also issues none. The response body is
/// the session shape; no access token, refresh token, or client secret is placed in it.
pub async fn social_callback<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    Path(provider): Path<String>,
    request: Request,
) -> Response {
    let Ok(provider) = SocialProvider::parse(&provider) else {
        return fail(StatusCode::NOT_FOUND, "not found");
    };
    let Some(config) = state.social_config(provider) else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "social sign-in is not configured",
        );
    };
    let params = match extract_oauth_callback_params(&state, provider.as_str(), &request) {
        Ok(params) => params,
        Err(mut response) => {
            append_cookie(&mut response, &cleared_oauth_state_cookie(&state));
            return response;
        }
    };
    let call = call_for(&state, &request);
    let mut response =
        match validate_oauth_callback(&state, config, provider.as_str(), params).await {
            Ok(validated) => {
                let result = call
                    .complete_social_sign_in(
                        state.tenant(),
                        provider.as_str(),
                        &validated.user.subject,
                        &validated.email,
                        validated.user.email_verified,
                        &validated.state_value,
                        now(),
                    )
                    .await;
                crate::handlers::sign_in_completion_response(&state, result).await
            }
            Err(response) => response,
        };
    append_cookie(&mut response, &cleared_oauth_state_cookie(&state));
    response
}

const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut index = 0;
    while index + 3 <= input.len() {
        let word = (u32::from(input[index]) << 16)
            | (u32::from(input[index + 1]) << 8)
            | u32::from(input[index + 2]);
        out.push(char::from(B64_URL[((word >> 18) & 63) as usize]));
        out.push(char::from(B64_URL[((word >> 12) & 63) as usize]));
        out.push(char::from(B64_URL[((word >> 6) & 63) as usize]));
        out.push(char::from(B64_URL[(word & 63) as usize]));
        index += 3;
    }
    let rem = input.len() - index;
    if rem == 1 {
        let word = u32::from(input[index]) << 16;
        out.push(char::from(B64_URL[((word >> 18) & 63) as usize]));
        out.push(char::from(B64_URL[((word >> 12) & 63) as usize]));
    } else if rem == 2 {
        let word = (u32::from(input[index]) << 16) | (u32::from(input[index + 1]) << 8);
        out.push(char::from(B64_URL[((word >> 18) & 63) as usize]));
        out.push(char::from(B64_URL[((word >> 12) & 63) as usize]));
        out.push(char::from(B64_URL[((word >> 6) & 63) as usize]));
    }
    out
}

pub(crate) fn base64url_decode(input: &str) -> Result<Vec<u8>, ()> {
    let input = input.trim_end_matches('=');
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for byte in input.bytes() {
        let val = match byte {
            b'A'..=b'Z' => u32::from(byte - b'A'),
            b'a'..=b'z' => u32::from(byte - b'a') + 26,
            b'0'..=b'9' => u32::from(byte - b'0') + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return Err(()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if bits >= 6 || (bits > 0 && (buf & ((1 << bits) - 1)) != 0) {
        return Err(());
    }
    Ok(out)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let (blocks, _) = padded.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }

    let mut digest = [0u8; 32];
    let (chunks, _) = digest.as_chunks_mut::<4>();
    for (chunk, word) in chunks.iter_mut().zip(state) {
        *chunk = word.to_be_bytes();
    }
    digest
}

const SHA256_ROUND_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut schedule = [0u32; 64];
    let (words, _) = block.as_chunks::<4>();
    for (index, chunk) in words.iter().enumerate() {
        schedule[index] = u32::from_be_bytes(*chunk);
    }
    for index in 16..64 {
        let s0 = schedule[index - 15].rotate_right(7)
            ^ schedule[index - 15].rotate_right(18)
            ^ (schedule[index - 15] >> 3);
        let s1 = schedule[index - 2].rotate_right(17)
            ^ schedule[index - 2].rotate_right(19)
            ^ (schedule[index - 2] >> 10);
        schedule[index] = schedule[index - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[index - 7])
            .wrapping_add(s1);
    }
    let [
        mut va,
        mut vb,
        mut vc,
        mut vd,
        mut ve,
        mut vf,
        mut vg,
        mut vh,
    ] = *state;
    for index in 0..64 {
        let s1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
        let ch = (ve & vf) ^ ((!ve) & vg);
        let temp1 = vh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_ROUND_K[index])
            .wrapping_add(schedule[index]);
        let s0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
        let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
        let temp2 = s0.wrapping_add(maj);
        vh = vg;
        vg = vf;
        vf = ve;
        ve = vd.wrapping_add(temp1);
        vd = vc;
        vc = vb;
        vb = va;
        va = temp1.wrapping_add(temp2);
    }
    state[0] = state[0].wrapping_add(va);
    state[1] = state[1].wrapping_add(vb);
    state[2] = state[2].wrapping_add(vc);
    state[3] = state[3].wrapping_add(vd);
    state[4] = state[4].wrapping_add(ve);
    state[5] = state[5].wrapping_add(vf);
    state[6] = state[6].wrapping_add(vg);
    state[7] = state[7].wrapping_add(vh);
}

#[cfg(feature = "oidc")]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + data.len()));
    for &byte in k_block.iter() {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256(&inner);

    let mut outer = Zeroizing::new(Vec::with_capacity(64 + 32));
    for &byte in k_block.iter() {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha256(&outer)
}

#[cfg(test)]
mod tests {
    use super::{base64url_decode, base64url_encode, sha256};

    #[test]
    fn sha256_matches_nist_and_rfc7636_vectors() {
        use sha2::{Digest as _, Sha256};
        for sample in [
            b"".as_slice(),
            b"abc".as_slice(),
            b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk".as_slice(),
        ] {
            let expected: [u8; 32] = Sha256::digest(sample).into();
            assert_eq!(sha256(sample), expected);
        }
        let challenge = base64url_encode(&sha256(b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn base64url_round_trips() {
        for sample in [
            b"".as_slice(),
            b"f".as_slice(),
            b"fo".as_slice(),
            b"foo".as_slice(),
            b"foobar".as_slice(),
            b"\xff\x00\xfe\x01".as_slice(),
        ] {
            let encoded = base64url_encode(sample);
            assert!(!encoded.contains('='));
            assert_eq!(base64url_decode(&encoded).expect("decode"), sample);
        }
    }
}
