//! Named-policy-gated X.509 and SSH CA HTTP API.
#![allow(clippy::result_large_err)]
use super::{
    authz::{evaluate_access_for_caller, require_access},
    common::{fail, make_audit_input, map_store_error, now_micros, require_scope},
};
use crate::{
    pki_ssh_signer::{algorithm, fips_mode, role_policy},
    vault_auth::CallerContext,
    vault_state::VaultServerState,
};
use axum::{
    Json, Router,
    extract::{Extension, Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use vaelguard_access::{AccessCapability as Cap, AccessKind, AccessRequest, Effect, EmptyPolicy};
use vaelguard_core::{AuditOutcome, Id, StoreError, Timestamp, api::WireSecretText};
use vaelguard_pki::{
    CaSpec, IssueRequest, PkiError, PkiRolePolicy, RevokedEntry, SshSignRequest,
    build_crl_with_fips, build_ssh_krl, create_intermediate_ca, create_root_ca, create_ssh_ca,
    crl_to_pem, issue_leaf_cert, open_ca_key, seal_ca_key, sign_csr,
};
use vaelguard_store::ext::pki::{PkiCa, PkiCert, PkiCrl, PkiRole, SshCa, SshCert, SshRole};
use zeroize::Zeroizing;

type ApiResult = Result<Response, Response>;
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    after: Option<Id>,
    limit: Option<u64>,
}
impl ListQuery {
    fn limit(&self) -> Result<u64, Response> {
        let n = self.limit.unwrap_or(100);
        if !(1..=500).contains(&n) {
            return Err(bad());
        }
        Ok(n)
    }
}
pub(super) fn router() -> Router<VaultServerState> {
    Router::new()
        .route("/pki/cas", post(create_ca).get(list_cas))
        .route("/pki/cas/{id}", get(get_ca))
        .route("/pki/cas/{id}/roles", post(create_role).get(list_roles))
        .route("/pki/cas/{id}/issue", post(issue))
        .route("/pki/cas/{id}/sign-csr", post(csr))
        .route("/pki/cas/{id}/certs", get(list_certs))
        .route("/pki/cas/{id}/crl", get(crl))
        .route("/pki/certs/{serial}/revoke", post(revoke))
        .route("/pki/certs/{serial}/status", get(status))
        .route("/ssh-ca/cas", post(create_ssh).get(list_ssh))
        .route(
            "/ssh-ca/cas/{id}/roles",
            post(create_ssh_role).get(list_ssh_roles),
        )
        .route("/ssh-ca/cas/{id}/sign", post(sign_ssh))
        .route("/ssh-ca/cas/{id}/certs", get(list_ssh_certs))
        .route("/ssh-ca/cas/{id}/krl", get(krl))
        .route("/ssh-ca/certs/{serial}/revoke", post(revoke_ssh))
        .route("/ssh-ca/certs/{serial}/status", get(ssh_status))
}
fn request(ssh: bool, ca: Option<Id>, cap: Cap) -> AccessRequest {
    AccessRequest {
        targets: vec![if ssh { "backend:ssh-ca" } else { "backend:pki" }.into()],
        entry_id: ca.map(|v| v.to_string()),
        path: None,
        kind: AccessKind::Pki,
        capability: cap,
    }
}
async fn gate(
    s: &VaultServerState,
    c: &CallerContext,
    ssh: bool,
    ca: Option<Id>,
    cap: Cap,
) -> Result<(), Response> {
    require_scope(
        c,
        match cap {
            Cap::Read => "vault:read",
            Cap::Admin => "vault:admin",
            Cap::IssueCert | Cap::Sign => "vault:write",
            Cap::RevokeCert => "vault:delete",
            _ => return Err(fail(StatusCode::FORBIDDEN, "forbidden")),
        },
    )?;
    require_access(s, c, &request(ssh, ca, cap), EmptyPolicy::Deny).await?;
    Ok(())
}
async fn visible(
    s: &VaultServerState,
    c: &CallerContext,
    ssh: bool,
    ca: Id,
) -> Result<bool, Response> {
    Ok(
        evaluate_access_for_caller(s, c, &request(ssh, Some(ca), Cap::Read), EmptyPolicy::Deny)
            .await?
            .effect
            == Effect::Allow,
    )
}
async fn audit(
    s: &VaultServerState,
    c: &CallerContext,
    action: &str,
    ca: Id,
) -> Result<(), Response> {
    s.vault_store
        .append_audit(make_audit_input(
            c,
            None,
            action,
            Some("pki_ca"),
            Some(ca),
            AuditOutcome::Ok,
            None,
            now_micros()?,
        ))
        .await
        .map_err(map_store_error)?;
    Ok(())
}
fn bad() -> Response {
    fail(StatusCode::BAD_REQUEST, "invalid_input")
}
fn crypto_error(e: PkiError) -> Response {
    match e {
        PkiError::PolicyDenied => fail(StatusCode::FORBIDDEN, "role_denied"),
        PkiError::Seal | PkiError::Crypto => {
            fail(StatusCode::INTERNAL_SERVER_ERROR, "pki_unavailable")
        }
        _ => bad(),
    }
}
fn reply<T: Serialize>(code: StatusCode, data: T) -> Response {
    (code, [(header::CACHE_CONTROL, "no-store")], Json(data)).into_response()
}
fn binary(data: Vec<u8>, content_type: &'static str) -> Response {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::CONTENT_TYPE, content_type),
        ],
        data,
    )
        .into_response()
}
fn pem(label: &str, data: &[u8]) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    let encoded = STANDARD.encode(data);
    for chunk in encoded.as_bytes().chunks(64) {
        out.extend(chunk.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}
fn private_pem(data: &[u8]) -> WireSecretText {
    let mut encoded = Zeroizing::new(String::new());
    STANDARD.encode_string(data, &mut encoded);
    let mut out = Zeroizing::new(String::from("-----BEGIN PRIVATE KEY-----\n"));
    for chunk in encoded.as_bytes().chunks(64) {
        out.extend(chunk.iter().map(|b| char::from(*b)));
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    WireSecretText::from_str_slice(&out)
}
fn ca_json(ca: &PkiCa) -> serde_json::Value {
    let mut v = serde_json::to_value(ca).expect("public metadata");
    v["certificate_pem"] = pem("CERTIFICATE", &ca.cert_der).into();
    // DER is available through the certificate PEM; do not duplicate large blobs.
    v.as_object_mut().expect("row object").remove("cert_der");
    v
}
fn cert_json(cert: &PkiCert) -> serde_json::Value {
    let mut v = serde_json::to_value(cert).expect("public metadata");
    v.as_object_mut().expect("row object").remove("cert_der");
    v
}
async fn active_ca(s: &VaultServerState, tenant: Id, id: Id) -> Result<PkiCa, Response> {
    let ca: PkiCa = s.ext.pki().get(tenant, id).await.map_err(map_store_error)?;
    if ca.status != "active" || ca.revoked_at.is_some() {
        return Err(fail(StatusCode::FORBIDDEN, "ca_inactive"));
    }
    Ok(ca)
}
async fn ca_key(s: &VaultServerState, ca: &PkiCa) -> Result<vaelguard_pki::KeyBytes, Response> {
    let (kid, kek) = s.require_unlocked_kek().await?;
    if kid != ca.kek_id {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "pki_unavailable"));
    }
    open_ca_key(&ca.ca_key_cipher, &kek, ca.tenant_id, ca.id, "pki").map_err(crypto_error)
}
fn build_crl(
    ca: &PkiCa,
    key: &vaelguard_pki::KeyBytes,
    seq: u64,
    now: Timestamp,
    revoked: &[PkiCert],
) -> Result<PkiCrl, StoreError> {
    let entries = revoked
        .iter()
        .map(|c| {
            Ok(RevokedEntry {
                serial: hex::decode(&c.serial).map_err(|_| StoreError::Corrupt)?,
                revoked_at: c.revoked_at.ok_or(StoreError::Corrupt)?,
                reason: c
                    .revocation_reason
                    .as_deref()
                    .map(|v| {
                        let reason = v.parse::<u8>().map_err(|_| StoreError::Corrupt)?;
                        if !matches!(reason, 0..=6 | 9..=10) {
                            return Err(StoreError::Corrupt);
                        }
                        Ok(reason)
                    })
                    .transpose()?,
            })
        })
        .collect::<Result<Vec<_>, StoreError>>()?;
    let next = now + time::Duration::days(7);
    let der = build_crl_with_fips(
        &ca.cert_der,
        key.as_bytes(),
        seq,
        now,
        next,
        &entries,
        fips_mode(),
    )
    .map_err(|_| StoreError::Invalid)?;
    Ok(PkiCrl {
        id: Id::now_v7(),
        tenant_id: ca.tenant_id,
        ca_id: ca.id,
        crl_seq: seq,
        crl_sha256: Sha256::digest(&der).into(),
        crl_der: der,
        this_update: now,
        next_update: next,
        created_at: now,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaInput {
    name: String,
    common_name: String,
    #[serde(default = "default_alg")]
    algorithm: String,
    #[serde(default)]
    parent_ca_id: Option<Id>,
    #[serde(default)]
    path_len: Option<u8>,
}
fn default_alg() -> String {
    "ed25519".into()
}
async fn create_ca(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Json(input): Json<CaInput>,
) -> ApiResult {
    gate(&s, &c, false, input.parent_ca_id, Cap::Admin).await?;
    let spec = CaSpec {
        common_name: input.common_name,
        path_len: input.path_len,
        algorithm: algorithm(&input.algorithm).map_err(crypto_error)?,
    };
    let generated = if let Some(id) = input.parent_ca_id {
        let parent = active_ca(&s, c.tenant_id, id).await?;
        let key = ca_key(&s, &parent).await?;
        create_intermediate_ca(&parent.cert_der, key.as_bytes(), &spec, fips_mode())
    } else {
        create_root_ca(&spec, fips_mode())
    }
    .map_err(crypto_error)?;
    let id = Id::now_v7();
    // Hold the same lock used by rotation until the sealed row commits.
    let lease = s.lock_key.read().await;
    let active = lease
        .as_ref()
        .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked"))?;
    let kek_id = active.kek_id.clone();
    let cipher = seal_ca_key(
        &generated.private_key_pkcs8,
        &active.kek,
        c.tenant_id,
        id,
        "pki",
        fips_mode(),
    )
    .map_err(crypto_error)?;
    let meta =
        vaelguard_seal::parse_cert_metadata(&generated.certificate_der, None).map_err(|_| bad())?;
    let now = now_micros()?;
    let ca = PkiCa {
        id,
        tenant_id: c.tenant_id,
        name: input.name,
        ca_level: if input.parent_ca_id.is_some() {
            "intermediate"
        } else {
            "root"
        }
        .into(),
        parent_ca_id: input.parent_ca_id,
        algorithm: input.algorithm,
        cert_der: generated.certificate_der,
        cert_sha256: Sha256::digest(generated.certificate_pem.as_bytes()).into(),
        serial: meta.serial,
        subject: meta.subject,
        not_before: meta.not_before,
        not_after: meta.not_after,
        path_len: input.path_len.map(u64::from),
        ca_key_cipher: cipher,
        kek_id,
        status: "active".into(),
        created_by_kind: c.principal_kind.as_str().into(),
        created_by_id: Some(c.user_id),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let mut ca = ca;
    ca.cert_sha256 = Sha256::digest(&ca.cert_der).into();
    let crl = build_crl(&ca, &generated.private_key_pkcs8, 1, now, &[]).map_err(map_store_error)?;
    s.ext
        .pki()
        .create_ca(&ca, &crl)
        .await
        .map_err(map_store_error)?;
    drop(lease);
    audit(&s, &c, "pki.ca.create", ca.id).await?;
    audit(&s, &c, "pki.crl", ca.id).await?;
    Ok(reply(StatusCode::CREATED, ca_json(&ca)))
}
async fn list_cas(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, false, None, Cap::Read).await?;
    let mut out = Vec::new();
    for ca in s
        .ext
        .pki()
        .list_page::<PkiCa>(c.tenant_id, None, q.after, q.limit()?)
        .await
        .map_err(map_store_error)?
    {
        if visible(&s, &c, false, ca.id).await? {
            out.push(ca_json(&ca));
        }
    }
    Ok(reply(StatusCode::OK, json!({"cas":out})))
}
async fn get_ca(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::Read).await?;
    let ca: PkiCa = s
        .ext
        .pki()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    let mut chain = Vec::new();
    let mut parent = ca.parent_ca_id;
    let mut seen = std::collections::BTreeSet::from([ca.id]);
    while let Some(id) = parent {
        if !seen.insert(id) || seen.len() > 256 {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "pki_unavailable"));
        }
        gate(&s, &c, false, Some(id), Cap::Read).await?;
        let ancestor: PkiCa = s
            .ext
            .pki()
            .get(c.tenant_id, id)
            .await
            .map_err(map_store_error)?;
        chain.push(pem("CERTIFICATE", &ancestor.cert_der));
        parent = ancestor.parent_ca_id;
    }
    let mut value = ca_json(&ca);
    value["chain_pem"] = json!(chain);
    Ok(reply(StatusCode::OK, value))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleInput {
    name: String,
    ttl_secs: u64,
    max_ttl_secs: u64,
    algorithms: Vec<String>,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default)]
    allow_any_name: bool,
    #[serde(default)]
    server_flag: bool,
    #[serde(default)]
    client_flag: bool,
}
fn pki_policy(role: &PkiRole) -> Result<PkiRolePolicy, Response> {
    if role.status != "active" || role.revoked_at.is_some() {
        return Err(fail(StatusCode::FORBIDDEN, "role_inactive"));
    }
    let algorithms: Vec<String> = serde_json::from_str(&role.algorithms_json).map_err(|_| bad())?;
    let p = PkiRolePolicy {
        ttl_secs: role.ttl_secs,
        max_ttl_secs: role.max_ttl_secs,
        algorithms: algorithms
            .iter()
            .map(|v| algorithm(v))
            .collect::<Result<_, _>>()
            .map_err(crypto_error)?,
        allowed_domains: serde_json::from_str(&role.allowed_domains_json).map_err(|_| bad())?,
        allow_any_name: role.allow_any_name,
        server_flag: role.server_flag,
        client_flag: role.client_flag,
    };
    p.validate().map_err(crypto_error)?;
    Ok(p)
}
async fn create_role(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(input): Json<RoleInput>,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::Admin).await?;
    active_ca(&s, c.tenant_id, id).await?;
    let now = now_micros()?;
    let role = PkiRole {
        id: Id::now_v7(),
        tenant_id: c.tenant_id,
        ca_id: id,
        name: input.name,
        ttl_secs: input.ttl_secs,
        max_ttl_secs: input.max_ttl_secs,
        algorithms_json: json!(input.algorithms).to_string(),
        allowed_domains_json: json!(input.allowed_domains).to_string(),
        allow_any_name: input.allow_any_name,
        server_flag: input.server_flag,
        client_flag: input.client_flag,
        status: "active".into(),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    pki_policy(&role)?;
    s.ext.pki().create(&role).await.map_err(map_store_error)?;
    audit(&s, &c, "pki.role.create", id).await?;
    Ok(reply(StatusCode::CREATED, role))
}
async fn list_roles(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::Read).await?;
    Ok(reply(
        StatusCode::OK,
        json!({"roles":s.ext.pki().list_page::<PkiRole>(c.tenant_id, Some(id), q.after, q.limit()?).await.map_err(map_store_error)?}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueInput {
    role_id: Id,
    common_name: String,
    #[serde(default)]
    sans: Vec<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    csr_pem: Option<String>,
}
#[derive(Serialize)]
struct IssueOutput {
    serial: String,
    certificate_pem: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    private_key_pem: Option<WireSecretText>,
}
async fn issue(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(input): Json<IssueInput>,
) -> ApiResult {
    issue_inner(s, c, id, input, false).await
}
async fn csr(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(input): Json<IssueInput>,
) -> ApiResult {
    issue_inner(s, c, id, input, true).await
}
async fn issue_inner(
    s: VaultServerState,
    c: CallerContext,
    id: Id,
    input: IssueInput,
    csr: bool,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::IssueCert).await?;
    let ca = active_ca(&s, c.tenant_id, id).await?;
    let role: PkiRole = s
        .ext
        .pki()
        .get(c.tenant_id, input.role_id)
        .await
        .map_err(map_store_error)?;
    if role.ca_id != id {
        return Err(bad());
    }
    let policy = pki_policy(&role)?;
    let req = IssueRequest {
        common_name: input.common_name,
        sans: input.sans,
        ttl_secs: input.ttl_secs.unwrap_or(role.ttl_secs),
    };
    let key = ca_key(&s, &ca).await?;
    let generated = if csr {
        sign_csr(
            &ca.cert_der,
            key.as_bytes(),
            &policy,
            input.csr_pem.as_ref().ok_or_else(bad)?.as_bytes(),
            &req,
            fips_mode(),
        )
    } else {
        if input.csr_pem.is_some() {
            return Err(bad());
        }
        issue_leaf_cert(&ca.cert_der, key.as_bytes(), &policy, &req, fips_mode())
    }
    .map_err(crypto_error)?;
    let meta =
        vaelguard_seal::parse_cert_metadata(&generated.certificate_der, None).map_err(|_| bad())?;
    let now = now_micros()?;
    let cert = PkiCert {
        id: Id::now_v7(),
        tenant_id: c.tenant_id,
        ca_id: id,
        role_id: role.id,
        serial: meta.serial,
        cert_sha256: Sha256::digest(&generated.certificate_der).into(),
        cert_der: generated.certificate_der,
        subject: meta.subject,
        sans_json: json!(meta.sans).to_string(),
        not_before: meta.not_before,
        not_after: meta.not_after,
        // Generated subject keys are returned once, not retained for later reveal.
        subject_key_cipher: None,
        kek_id: None,
        status: "good".into(),
        revoked_at: None,
        revocation_reason: None,
        created_at: now,
        updated_at: now,
    };
    s.ext
        .pki()
        .issue(&cert, role.row_version)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, if csr { "pki.sign_csr" } else { "pki.issue" }, id).await?;
    Ok(reply(
        StatusCode::CREATED,
        IssueOutput {
            serial: cert.serial,
            certificate_pem: generated.certificate_pem,
            private_key_pem: generated
                .private_key_pkcs8
                .as_ref()
                .map(|k| private_pem(k.as_bytes())),
        },
    ))
}
async fn list_certs(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::Read).await?;
    let certs = s
        .ext
        .pki()
        .list_page::<PkiCert>(c.tenant_id, Some(id), q.after, q.limit()?)
        .await
        .map_err(map_store_error)?;
    Ok(reply(
        StatusCode::OK,
        json!({"certs":certs.iter().map(cert_json).collect::<Vec<_>>()}),
    ))
}
// Serial numbers are issuer-local. Explicit ca_id avoids cross-CA ambiguity,
// especially SSH serial 1, and binds policy evaluation before any row lookup.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SerialQuery {
    ca_id: Id,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeInput {
    #[serde(default)]
    reason: Option<u8>,
}
async fn revoke(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(serial): Path<String>,
    Query(q): Query<SerialQuery>,
    Json(input): Json<RevokeInput>,
) -> ApiResult {
    gate(&s, &c, false, Some(q.ca_id), Cap::RevokeCert).await?;
    if input.reason.is_some_and(|v| !matches!(v, 0..=6 | 9..=10)) {
        return Err(bad());
    }
    let ca = active_ca(&s, c.tenant_id, q.ca_id).await?;
    let key = ca_key(&s, &ca).await?;
    let reason = input.reason.map(|v| v.to_string());
    let crl = s
        .ext
        .pki()
        .revoke_pki(
            c.tenant_id,
            ca.id,
            &serial,
            reason.as_deref(),
            |seq, published_at, revoked| build_crl(&ca, &key, seq, published_at, revoked),
        )
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "pki.revoke", ca.id).await?;
    audit(&s, &c, "pki.crl", ca.id).await?;
    Ok(reply(
        StatusCode::OK,
        json!({"status":"revoked", "crl_seq":crl.crl_seq}),
    ))
}
async fn status(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(serial): Path<String>,
    Query(q): Query<SerialQuery>,
) -> ApiResult {
    gate(&s, &c, false, Some(q.ca_id), Cap::Read).await?;
    let status = s
        .ext
        .pki()
        .pki_status(c.tenant_id, q.ca_id, &serial)
        .await
        .map_err(map_store_error)?;
    Ok(reply(StatusCode::OK, json!({"status":status})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CrlQuery {
    format: Option<String>,
}
async fn crl(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Query(q): Query<CrlQuery>,
) -> ApiResult {
    gate(&s, &c, false, Some(id), Cap::Read).await?;
    let ca: PkiCa = s
        .ext
        .pki()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    let key = ca_key(&s, &ca).await?;
    let crl = s
        .ext
        .pki()
        .refresh_crl(c.tenant_id, id, |seq, published_at, revoked| {
            build_crl(&ca, &key, seq, published_at, revoked)
        })
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "pki.crl", id).await?;
    match q.format.as_deref() {
        None | Some("der") => Ok(binary(crl.crl_der, "application/pkix-crl")),
        Some("pem") => Ok(binary(
            crl_to_pem(&crl.crl_der).into_bytes(),
            "application/x-pem-file",
        )),
        _ => Err(bad()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshCaInput {
    name: String,
    #[serde(default = "default_alg")]
    algorithm: String,
}
async fn create_ssh(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Json(input): Json<SshCaInput>,
) -> ApiResult {
    gate(&s, &c, true, None, Cap::Admin).await?;
    let generated = create_ssh_ca(
        algorithm(&input.algorithm).map_err(crypto_error)?,
        fips_mode(),
    )
    .map_err(crypto_error)?;
    let id = Id::now_v7();
    let now = now_micros()?;
    let lease = s.lock_key.read().await;
    let active = lease
        .as_ref()
        .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "vault_locked"))?;
    let kek_id = active.kek_id.clone();
    let ca = SshCa {
        id,
        tenant_id: c.tenant_id,
        name: input.name,
        algorithm: input.algorithm,
        public_key_wire: generated.public_key,
        public_key_line: generated.public_key_line,
        ca_key_cipher: seal_ca_key(
            &generated.private_key_pkcs8,
            &active.kek,
            c.tenant_id,
            id,
            "ssh-ca",
            fips_mode(),
        )
        .map_err(crypto_error)?,
        kek_id,
        status: "active".into(),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    s.ext.pki().create(&ca).await.map_err(map_store_error)?;
    drop(lease);
    audit(&s, &c, "ssh.ca.create", id).await?;
    Ok(reply(StatusCode::CREATED, ca))
}
async fn list_ssh(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, true, None, Cap::Read).await?;
    let mut out = Vec::new();
    for ca in s
        .ext
        .pki()
        .list_page::<SshCa>(c.tenant_id, None, q.after, q.limit()?)
        .await
        .map_err(map_store_error)?
    {
        if visible(&s, &c, true, ca.id).await? {
            out.push(ca);
        }
    }
    Ok(reply(StatusCode::OK, json!({"cas":out})))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshRoleInput {
    name: String,
    cert_type: String,
    ttl_secs: u64,
    max_ttl_secs: u64,
    allowed_principals: Vec<String>,
    #[serde(default = "default_extensions")]
    allowed_extensions: Vec<String>,
    #[serde(default)]
    force_command: Option<String>,
    #[serde(default)]
    source_address: Option<String>,
}
fn default_extensions() -> Vec<String> {
    vec!["permit-pty".into()]
}
async fn create_ssh_role(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(input): Json<SshRoleInput>,
) -> ApiResult {
    gate(&s, &c, true, Some(id), Cap::Admin).await?;
    let ca: SshCa = s
        .ext
        .pki()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    if ca.status != "active" || ca.revoked_at.is_some() {
        return Err(bad());
    }
    let now = now_micros()?;
    let role = SshRole {
        id: Id::now_v7(),
        tenant_id: c.tenant_id,
        ca_id: id,
        name: input.name,
        cert_type: input.cert_type,
        ttl_secs: input.ttl_secs,
        max_ttl_secs: input.max_ttl_secs,
        allowed_principals_json: json!(input.allowed_principals).to_string(),
        allowed_extensions_json: json!(input.allowed_extensions).to_string(),
        force_command: input.force_command,
        source_address: input.source_address,
        status: "active".into(),
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    role_policy(&role).map_err(crypto_error)?;
    s.ext.pki().create(&role).await.map_err(map_store_error)?;
    audit(&s, &c, "ssh.role.create", id).await?;
    Ok(reply(StatusCode::CREATED, role))
}
async fn list_ssh_roles(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, true, Some(id), Cap::Read).await?;
    Ok(reply(
        StatusCode::OK,
        json!({"roles":s.ext.pki().list_page::<SshRole>(c.tenant_id, Some(id), q.after, q.limit()?).await.map_err(map_store_error)?}),
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SshSignInput {
    role_id: Id,
    public_key: String,
    principals: Vec<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
}
async fn sign_ssh(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Json(input): Json<SshSignInput>,
) -> ApiResult {
    gate(&s, &c, true, Some(id), Cap::Sign).await?;
    let role: SshRole = s
        .ext
        .pki()
        .get(c.tenant_id, input.role_id)
        .await
        .map_err(map_store_error)?;
    let key_alg = input
        .public_key
        .split_ascii_whitespace()
        .next()
        .ok_or_else(bad)?
        .to_owned();
    let req = SshSignRequest {
        public_key: input.public_key.into_bytes(),
        principals: input.principals,
        ttl_secs: input.ttl_secs.unwrap_or(role.ttl_secs),
    };
    let cert = s
        .ext
        .ssh_ca
        .issue(&s, c.tenant_id, id, input.role_id, &req, now_micros()?)
        .await
        .map_err(map_store_error)?;
    let line = format!(
        "{key_alg}-cert-v01@openssh.com {}",
        STANDARD.encode(&cert.cert_blob)
    );
    audit(&s, &c, "ssh.sign", id).await?;
    Ok(reply(
        StatusCode::CREATED,
        json!({"serial":cert.serial,"certificate_line":line,"cert_blob":STANDARD.encode(&cert.cert_blob),"valid_after":cert.valid_after,"valid_before":cert.valid_before}),
    ))
}
async fn list_ssh_certs(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
    Query(q): Query<ListQuery>,
) -> ApiResult {
    gate(&s, &c, true, Some(id), Cap::Read).await?;
    let mut certs = Vec::new();
    for cert in s
        .ext
        .pki()
        .list_page::<SshCert>(c.tenant_id, Some(id), q.after, q.limit()?)
        .await
        .map_err(map_store_error)?
    {
        let mut value = serde_json::to_value(cert).expect("public cert");
        value.as_object_mut().expect("object").remove("cert_blob");
        certs.push(value);
    }
    Ok(reply(StatusCode::OK, json!({"certs":certs})))
}
async fn revoke_ssh(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(serial): Path<u64>,
    Query(q): Query<SerialQuery>,
) -> ApiResult {
    gate(&s, &c, true, Some(q.ca_id), Cap::RevokeCert).await?;
    s.ext
        .ssh_ca
        .revoke(c.tenant_id, q.ca_id, serial, now_micros()?)
        .await
        .map_err(map_store_error)?;
    audit(&s, &c, "ssh.revoke", q.ca_id).await?;
    Ok(reply(StatusCode::OK, json!({"status":"revoked"})))
}
async fn ssh_status(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(serial): Path<u64>,
    Query(q): Query<SerialQuery>,
) -> ApiResult {
    gate(&s, &c, true, Some(q.ca_id), Cap::Read).await?;
    let status = s
        .ext
        .pki()
        .ssh_status(c.tenant_id, q.ca_id, serial)
        .await
        .map_err(map_store_error)?;
    Ok(reply(StatusCode::OK, json!({"status":status})))
}
async fn krl(
    State(s): State<VaultServerState>,
    Extension(c): Extension<CallerContext>,
    Path(id): Path<Id>,
) -> ApiResult {
    gate(&s, &c, true, Some(id), Cap::Read).await?;
    let ca: SshCa = s
        .ext
        .pki()
        .get(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    let revoked = s
        .ext
        .pki()
        .revoked_ssh_serials(c.tenant_id, id)
        .await
        .map_err(map_store_error)?;
    let data = build_ssh_krl(
        u64::try_from(revoked.len()).map_err(|_| bad())?,
        u64::try_from(now_micros()?.unix_timestamp()).map_err(|_| bad())?,
        &ca.public_key_wire,
        &revoked,
    )
    .map_err(crypto_error)?;
    audit(&s, &c, "ssh.krl", id).await?;
    Ok(binary(data, "application/octet-stream"))
}

/// Exercise the exact serde input schemas used by the HTTP handlers.
/// Public so cargo-fuzz can cover all newly accepted untrusted JSON shapes;
/// this performs no authorization, key access, or signing.
#[must_use]
pub fn validate_pki_http_json(bytes: &[u8]) -> bool {
    if bytes.len() > super::MAX_API_BODY_BYTES {
        return false;
    }
    serde_json::from_slice::<CaInput>(bytes).is_ok()
        || serde_json::from_slice::<RoleInput>(bytes).is_ok()
        || serde_json::from_slice::<IssueInput>(bytes).is_ok()
        || serde_json::from_slice::<RevokeInput>(bytes).is_ok()
        || serde_json::from_slice::<SshCaInput>(bytes).is_ok()
        || serde_json::from_slice::<SshRoleInput>(bytes).is_ok()
        || serde_json::from_slice::<SshSignInput>(bytes).is_ok()
}
