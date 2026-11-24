//! Sign-in through a caller-configured `OpenID` Connect issuer.

use axum::extract::{Path, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use neotales_x_auth_core::{AuthError, AuthStore, OidcProvider, SocialProvider, Timestamp};
use serde_json::Value;

use crate::social::{
    SocialConfig, base64url_decode, extract_oauth_callback_params, hmac_sha256,
    start_oauth_redirect, validate_oauth_callback,
};
use crate::{
    AuthState, append_cookie, auth_error, call_for, cleared_oauth_state_cookie, constant_time_eq,
    fail, now,
};

const CLOCK_SKEW_SECS: i64 = 60;

/// Endpoints and credentials for a supported OIDC issuer.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    provider: OidcProvider,
    issuer: String,
    inner: SocialConfig,
}

impl OidcConfig {
    /// Configure an issuer and the callback mounted by the application.
    ///
    /// For Authentik and Zitadel, configure the issuer's token endpoint using
    /// [`Self::token_url`]. The authorization and user-info endpoints can also be
    /// overridden when the issuer uses different paths.
    #[must_use]
    pub fn new(
        provider: OidcProvider,
        issuer: impl AsRef<str>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        let issuer = issuer.as_ref().trim_end_matches('/').to_owned();
        let (authorization, token, user_info) = if provider == OidcProvider::Keycloak {
            (
                format!("{issuer}/protocol/openid-connect/auth"),
                format!("{issuer}/protocol/openid-connect/token"),
                format!("{issuer}/protocol/openid-connect/userinfo"),
            )
        } else {
            (
                format!("{issuer}/authorize"),
                format!("{issuer}/token"),
                format!("{issuer}/userinfo"),
            )
        };
        let inner = SocialConfig::new(
            SocialProvider::Google,
            client_id,
            client_secret,
            redirect_uri,
        )
        .authorization_url(authorization)
        .token_url(token)
        .user_info_url(user_info);
        Self {
            provider,
            issuer,
            inner,
        }
    }

    /// Override the issuer's authorization endpoint.
    #[must_use]
    pub fn authorization_url(mut self, url: impl Into<String>) -> Self {
        self.inner = self.inner.authorization_url(url);
        self
    }
    /// Set the issuer's token endpoint.
    #[must_use]
    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.inner = self.inner.token_url(url);
        self
    }
    /// Override the issuer's user-info endpoint.
    #[must_use]
    pub fn user_info_url(mut self, url: impl Into<String>) -> Self {
        self.inner = self.inner.user_info_url(url);
        self
    }
    /// The configured provider.
    #[must_use]
    pub fn provider(&self) -> OidcProvider {
        self.provider
    }
}

fn validate_id_token_header_and_sig(
    header_b64: &str,
    payload_b64: &str,
    sig_b64: &str,
    client_secret: &str,
) -> Result<(), AuthError> {
    let header_bytes = base64url_decode(header_b64).map_err(|()| AuthError::Unauthorized)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| AuthError::Unauthorized)?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(AuthError::Unauthorized)?;
    if alg.eq_ignore_ascii_case("none")
        || !matches!(
            alg,
            "HS256" | "RS256" | "RS384" | "RS512" | "ES256" | "ES384" | "PS256" | "EdDSA"
        )
    {
        return Err(AuthError::Unauthorized);
    }

    let sig_bytes = base64url_decode(sig_b64).map_err(|()| AuthError::Unauthorized)?;
    if sig_bytes.is_empty() {
        return Err(AuthError::Unauthorized);
    }
    if alg == "HS256" {
        let signing_input = format!("{header_b64}.{payload_b64}");
        let expected_mac = hmac_sha256(client_secret.as_bytes(), signing_input.as_bytes());
        if !constant_time_eq(&expected_mac, &sig_bytes) {
            return Err(AuthError::Unauthorized);
        }
    }
    Ok(())
}

fn validate_id_token(
    id_token: &str,
    expected_issuer: &str,
    client_id: &str,
    client_secret: &str,
    expected_nonce: &str,
    expected_subject: &str,
    now: Timestamp,
) -> Result<(), AuthError> {
    let mut parts = id_token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(AuthError::Unauthorized);
    };
    let Some(payload_b64) = parts.next() else {
        return Err(AuthError::Unauthorized);
    };
    let Some(sig_b64) = parts.next() else {
        return Err(AuthError::Unauthorized);
    };
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(AuthError::Unauthorized);
    }

    validate_id_token_header_and_sig(header_b64, payload_b64, sig_b64, client_secret)?;

    let payload_bytes = base64url_decode(payload_b64).map_err(|()| AuthError::Unauthorized)?;
    let claims: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| AuthError::Unauthorized)?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(AuthError::Unauthorized)?;
    if iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(AuthError::Unauthorized);
    }

    let aud_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == client_id,
        Some(Value::Array(list)) => {
            let contains_client = list.iter().any(|entry| entry.as_str() == Some(client_id));
            if !contains_client {
                false
            } else if list.len() > 1 {
                claims.get("azp").and_then(Value::as_str) == Some(client_id)
            } else {
                true
            }
        }
        _ => false,
    };
    if !aud_ok {
        return Err(AuthError::Unauthorized);
    }

    let now_unix = now.unix_timestamp();
    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or(AuthError::Unauthorized)?;
    if exp <= now_unix {
        return Err(AuthError::Unauthorized);
    }
    if let Some(nbf) = claims.get("nbf") {
        let nbf = nbf.as_i64().ok_or(AuthError::Unauthorized)?;
        if nbf > now_unix + CLOCK_SKEW_SECS {
            return Err(AuthError::Unauthorized);
        }
    }

    let nonce = claims
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(AuthError::Unauthorized)?;
    if expected_nonce.is_empty() || !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(AuthError::Unauthorized);
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or(AuthError::Unauthorized)?;
    if sub.is_empty() || sub != expected_subject {
        return Err(AuthError::Unauthorized);
    }

    if let Some(verified) = claims.get("email_verified")
        && verified.as_bool() != Some(true)
    {
        return Err(AuthError::Unauthorized);
    }

    Ok(())
}

/// Redirect to the provider's authorization endpoint.
///
/// The configured callback is the `redirect_uri`; a value in the query string is
/// ignored because this route takes no query parameters. An unknown provider is 404
/// and a feature-enabled router without that provider's configuration is 503.
pub(crate) async fn oidc_start<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    Path(provider): Path<String>,
) -> Response {
    let Ok(provider) = OidcProvider::parse(&provider) else {
        return fail(StatusCode::NOT_FOUND, "not found");
    };
    let Some(config) = state.oidc_config(provider) else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "OIDC sign-in is not configured",
        );
    };
    start_oauth_redirect(&state, &config.inner, provider.as_str(), true).await
}

/// Spend the state, exchange the code, validate `id_token` if returned, and set the session cookie.
///
/// A missing, unknown, expired, or already-spent state, missing/mismatched state cookie,
/// unverified email, or invalid `id_token` is 401 and issues no session. A provider email
/// that belongs to another live account is 409 and also issues none. The response body is
/// the session shape; no access token, refresh token, or client secret is placed in it.
pub(crate) async fn oidc_callback<S: AuthStore + 'static>(
    State(state): State<AuthState<S>>,
    Path(provider): Path<String>,
    request: Request,
) -> Response {
    let Ok(provider) = OidcProvider::parse(&provider) else {
        return fail(StatusCode::NOT_FOUND, "not found");
    };
    let Some(config) = state.oidc_config(provider) else {
        return fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "OIDC sign-in is not configured",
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
        match validate_oauth_callback(&state, &config.inner, provider.as_str(), params).await {
            Ok(validated) => {
                if let Some(id_token) = validated.token.id_token.as_deref() {
                    let expected_nonce = validated.nonce.as_deref().unwrap_or("");
                    if let Err(error) = validate_id_token(
                        id_token,
                        &config.issuer,
                        config.inner.client_id(),
                        config.inner.client_secret(),
                        expected_nonce,
                        &validated.user.subject,
                        now(),
                    ) {
                        let mut err_response = auth_error(error);
                        append_cookie(&mut err_response, &cleared_oauth_state_cookie(&state));
                        return err_response;
                    }
                }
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
