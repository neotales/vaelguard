//! Shared remote transport and metadata presentation for extension commands.
#![forbid(unsafe_code)]

use clap::ArgMatches;
use reqwest::{Method, Url};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use vaelguard::{error::CliError, fs_safe::read_bounded_regular_file};
use vaelguard_client::ClientError;
use vaelguard_core::SecretText;
use zeroize::Zeroizing;

const MAX: usize = 96 * 1024 * 1024;
const MAX_WRAP_HTTP_BODY: usize = 64 * 1024;
const MAX_WRAP_RESPONSE: usize = MAX_WRAP_HTTP_BODY + 2 * 1024;

struct SecretBuffer(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for SecretBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

struct BoundedSecretWriter<'a> {
    bytes: &'a mut Vec<u8>,
    limit: usize,
}
impl std::io::Write for BoundedSecretWriter<'_> {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if input.len() > self.limit.saturating_sub(self.bytes.len()) {
            return Err(std::io::Error::other("request body exceeds limit"));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) struct Api {
    http: reqwest::Client,
    base: String,
    credential: Option<SecretText>,
}

impl Api {
    pub(super) fn new(root: &ArgMatches, auth: bool) -> Result<Self, CliError> {
        let validated = super::connect_remote(root, auth)?;
        let token = crate::factors::resolve_access_token(root)?;
        let key = crate::factors::resolve_api_key(root)?;
        Ok(Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(10))
                .timeout(std::time::Duration::from_secs(120))
                .build()
                .map_err(|_| ClientError::Transport)?,
            base: validated.base_url().to_owned(),
            credential: token.or(key),
        })
    }

    pub(super) async fn bytes<B: Serialize>(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<Zeroizing<Vec<u8>>, CliError> {
        let mut url = Url::parse(&format!("{}/api/v1/", self.base))
            .map_err(|_| ClientError::InvalidInput("invalid server URL"))?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|()| ClientError::InvalidInput("invalid server URL"))?;
            path.pop_if_empty();
            for segment in segments {
                // URL libraries normalize dot segments, so reject them before joining.
                if segment.is_empty() || matches!(*segment, "." | "..") {
                    return Err(CliError::InvalidArgs("empty or dot route segment".into()));
                }
                path.push(segment);
            }
        }
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (*k, v.as_str())));
        let is_wrap = segments.first() == Some(&"wrap") || segments.first() == Some(&"unwrap");
        let limit = if is_wrap { MAX_WRAP_HTTP_BODY } else { MAX };
        let request_capacity = if is_wrap { limit } else { 4096 };
        let response_limit = if segments.first() == Some(&"unwrap") {
            MAX_WRAP_RESPONSE
        } else {
            limit
        };
        let response_capacity = if is_wrap { response_limit } else { 8192 };
        let mut request = self.http.request(method, url);
        if let Some(credential) = &self.credential {
            let header = Zeroizing::new(format!("Bearer {}", credential.as_str()));
            let owned =
                bytes::Bytes::from_owner(SecretBuffer(Zeroizing::new(header.as_bytes().to_vec())));
            let mut value = reqwest::header::HeaderValue::from_maybe_shared(owned)
                .map_err(|_| ClientError::InvalidInput("invalid Bearer credential"))?;
            value.set_sensitive(true);
            request = request.header(reqwest::header::AUTHORIZATION, value);
        }
        // Serialize directly into a zeroizing writer. Never retain a secret JSON Value.
        let encoded = if let Some(body) = body {
            let mut bytes = Zeroizing::new(Vec::with_capacity(request_capacity));
            serde_json::to_writer(
                BoundedSecretWriter {
                    bytes: &mut bytes,
                    limit,
                },
                body,
            )
            .map_err(|_| ClientError::Decode)?;
            Some(bytes)
        } else {
            None
        };
        if let Some(encoded) = encoded {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes::Bytes::from_owner(SecretBuffer(encoded)));
        }
        let mut response = request.send().await.map_err(|_| ClientError::Transport)?;
        let status = response.status();
        if !status.is_success() {
            // Never forward response bodies: they may contain upstream credentials.
            let hint = match status.as_u16() {
                401 => "authentication failed; check the credential and server auth-mode",
                403 => "access denied; check scopes, policy bindings, and approval identity",
                409 => "conflict; refresh row-version or check administrator-lockout protection",
                503 => "server locked or unavailable; check server status",
                _ => "request rejected; check command arguments and server configuration",
            };
            return Err(CliError::Io(format!("HTTP {}: {hint}", status.as_u16())));
        }
        if response
            .content_length()
            .is_some_and(|n| n > response_limit as u64)
        {
            return Err(ClientError::Decode.into());
        }
        let mut out = Zeroizing::new(Vec::with_capacity(response_capacity));
        while let Some(chunk) = response.chunk().await.map_err(|_| ClientError::Transport)? {
            if chunk.len() > response_limit.saturating_sub(out.len()) {
                return Err(ClientError::Decode.into());
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub(super) async fn json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<R, CliError> {
        let bytes = self.bytes(method, segments, query, body).await?;
        serde_json::from_slice(&bytes).map_err(|_| ClientError::Decode.into())
    }
    pub(super) async fn get<R: DeserializeOwned>(
        &self,
        segments: &[&str],
        query: &[(&str, String)],
    ) -> Result<R, CliError> {
        self.json(Method::GET, segments, query, None::<&()>).await
    }
    pub(super) async fn empty<B: Serialize>(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, String)],
        body: Option<&B>,
    ) -> Result<(), CliError> {
        self.bytes(method, segments, query, body).await?;
        Ok(())
    }
}

pub(super) fn text<'a>(args: &'a ArgMatches, key: &str) -> Option<&'a str> {
    args.try_get_one::<String>(key)
        .ok()
        .flatten()
        .map(String::as_str)
}
pub(super) fn required<'a>(args: &'a ArgMatches, key: &str) -> Result<&'a str, CliError> {
    text(args, key).ok_or_else(|| CliError::InvalidArgs(format!("{key} is required")))
}
pub(super) fn many(args: &ArgMatches, key: &str) -> Vec<String> {
    args.get_many::<String>(key)
        .map_or_else(Vec::new, |v| v.cloned().collect())
}
pub(super) fn num(args: &ArgMatches, key: &str) -> Option<u64> {
    args.get_one::<u64>(key).copied()
}
pub(super) fn read_json(args: &ArgMatches, key: &str) -> Result<Value, CliError> {
    let path = args
        .get_one::<std::path::PathBuf>(key)
        .ok_or_else(|| CliError::InvalidArgs(format!("--{key} is required")))?;
    let bytes = read_bounded_regular_file(path, 1024 * 1024, "JSON file")?;
    serde_json::from_slice(&bytes)
        .map_err(|_| CliError::Json("invalid JSON file; check its schema".into()))
}
pub(super) fn read_text(args: &ArgMatches, key: &str) -> Result<String, CliError> {
    let path = args
        .get_one::<std::path::PathBuf>(key)
        .ok_or_else(|| CliError::InvalidArgs(format!("--{key} is required")))?;
    let bytes = read_bounded_regular_file(path, 1024 * 1024, "public input file")?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| CliError::InvalidArgs("public input must be UTF-8".into()))
}

pub(super) fn show(json: bool, value: &Value) -> Result<(), CliError> {
    crate::output::emit(json, value, |v| {
        let rows = v.as_array().or_else(|| {
            [
                "policies", "bindings", "items", "backends", "cas", "roles", "certs",
            ]
            .iter()
            .find_map(|key| v.get(key).and_then(Value::as_array))
        });
        if let Some(rows) = rows {
            if rows.is_empty() {
                println!("No results.");
                return;
            }
            let keys = [
                "id",
                "name",
                "kind",
                "path",
                "status",
                "serial",
                "target_id",
                "principal_kind",
                "external_name",
                "row_version",
            ];
            let columns: Vec<_> = keys
                .into_iter()
                .filter(|key| rows.iter().any(|r| !r[*key].is_null()))
                .collect();
            if columns.is_empty() {
                for row in rows {
                    println!("{row}");
                }
            } else {
                let headers: Vec<_> = columns.iter().map(|s| s.to_uppercase()).collect();
                let refs: Vec<_> = headers.iter().map(String::as_str).collect();
                let cells = rows
                    .iter()
                    .map(|row| columns.iter().map(|key| cell(&row[*key])).collect())
                    .collect::<Vec<_>>();
                crate::output::table(&refs, &cells);
            }
        } else if let Some(object) = v.as_object() {
            let rows = object
                .iter()
                .map(|(k, v)| vec![k.clone(), cell(v)])
                .collect::<Vec<_>>();
            crate::output::table(&["FIELD", "VALUE"], &rows);
        } else {
            println!("{v}");
        }
    })
}
fn cell(v: &Value) -> String {
    if v.is_null() {
        "-".into()
    } else {
        v.as_str().map_or_else(|| v.to_string(), str::to_owned)
    }
}
