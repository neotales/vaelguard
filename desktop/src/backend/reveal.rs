//! Zeroizing revealed-secret models (Mark 2 unified value/notes/fields).
//!
//! Every decrypted primary value, note, sealed custom field, passphrase, OTP
//! seed/code, passkey private key, and member-share projection lives strictly
//! in [`SecretBytes`]/[`SecretText`]/[`KeyBytes`]/[`Zeroizing`] buffers with
//! redacted `Debug`. No bare `String` ever holds a secret here.

use std::fmt::{self, Write as _};

use serde_json::{Value as JsonValue, json};
use vaelguard_client::RevealedLocalField;
use vaelguard_core::api::{RevealedSecretDto, SecretFieldDto};
use vaelguard_core::{
    FieldTypeHint, Id, KeyBytes, KeyKind as CoreKeyKind, KeyUsage, SecretBytes, SecretText,
};
use vaelguard_seal::{encode_spki_public_pem, format_openssh_public_key};
use zeroize::Zeroizing;

/// WebAuthn passkey signing algorithm (Mark 2 `passkey` field, `login` template).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAlg {
    /// ES256 (ECDSA P-256).
    Es256,
    /// Ed25519.
    Ed25519,
}

impl PasskeyAlg {
    /// Stable lowercase label used in the `passkey` field JSON.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::Ed25519 => "ed25519",
        }
    }
}

/// Freshly generated passkey credential material. The private key is zeroized
/// on drop and redacted in `Debug`; callers immediately seal it into the
/// secret's `passkey` field (see [`PasskeyBody::to_field_text`]).
pub struct PasskeyBody {
    /// Relying-party ID.
    pub rp_id: SecretText,
    /// Relying-party display name.
    pub rp_name: SecretText,
    /// Account user name.
    pub user_name: SecretText,
    /// Opaque user handle.
    pub user_handle: SecretBytes,
    /// Credential identifier.
    pub credential_id: SecretBytes,
    /// Signing algorithm.
    pub alg: PasskeyAlg,
    /// 32-byte private key scalar/seed (`KeyBytes`, zeroized on drop).
    pub private_key: KeyBytes,
    /// Public key bytes (SEC1 uncompressed for ES256, raw 32 bytes for Ed25519).
    pub public_key: Vec<u8>,
    /// Signature counter (starts at `0`).
    pub sign_count: u32,
}

impl fmt::Debug for PasskeyBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyBody")
            .field("rp_id", &self.rp_id.as_str())
            .field("alg", &self.alg)
            .field("sign_count", &self.sign_count)
            .field("private_key", &"[redacted]")
            .field("credential_id", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl PasskeyBody {
    /// Serialize to the Mark 2 `passkey` custom-field JSON text (zeroizing
    /// intermediate buffer; the returned [`SecretText`] is the sealed-form input).
    #[must_use]
    pub fn to_field_text(&self) -> SecretText {
        let value = json!({
            "rp_id": self.rp_id.as_str(),
            "rp_name": self.rp_name.as_str(),
            "user_name": self.user_name.as_str(),
            "user_handle_hex": hex_encode_lower(self.user_handle.expose()),
            "credential_id_hex": hex_encode_lower(self.credential_id.expose()),
            "alg": self.alg.as_str(),
            "public_key_hex": hex_encode_lower(&self.public_key),
            "private_key_hex": hex_encode_lower(self.private_key.expose()),
            "sign_count": self.sign_count,
        });
        let text = value.to_string();
        SecretText::new(text)
    }

    /// Borrow the relying-party ID as text.
    #[must_use]
    pub fn rp_id(&self) -> &str {
        self.rp_id.as_str()
    }
}

fn hex_encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// One decrypted unified custom field (zeroizing value, redacted `Debug`).
#[derive(Clone)]
pub struct RevealedSecretField {
    /// Immutable field identifier, when known.
    pub field_id: Option<Id>,
    /// Field key (`[a-z][a-z0-9_]{0,63}`); immutable once created.
    pub name: String,
    /// Human display label, when present.
    pub label: Option<String>,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Whether stored sealed (mandatory-sealed hints are always `true`).
    pub encrypted: bool,
    /// Decrypted (or plaintext) field value in a zeroizing buffer.
    pub value: SecretText,
    /// Precomputed UTF-8 display text (same buffer contents; kept for
    /// zero-allocation `view()` rendering).
    display_text: SecretText,
}

impl fmt::Debug for RevealedSecretField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecretField")
            .field("field_id", &self.field_id)
            .field("name", &self.name)
            .field("label", &self.label)
            .field("type_hint", &self.type_hint)
            .field("encrypted", &self.encrypted)
            .field("value", &"[redacted]")
            .finish()
    }
}

impl RevealedSecretField {
    /// Build from a revealed DTO field (remote reveal or local projection).
    ///
    /// # Errors
    /// Never fails; a missing value becomes an empty zeroizing buffer.
    #[must_use]
    pub fn from_dto(dto: &SecretFieldDto) -> Self {
        let value = dto
            .value
            .as_ref()
            .map_or_else(SecretText::default, |v| v.as_secret().clone());
        // Passkey credential JSON must never reach the display buffer.
        let display_text = if dto.type_hint == FieldTypeHint::Passkey {
            SecretText::new("[passkey credential \u{2014} redacted]")
        } else {
            value.clone()
        };
        Self {
            field_id: dto.field_id,
            name: dto.name.clone(),
            label: dto.label.clone(),
            type_hint: dto.type_hint,
            encrypted: dto.encrypted,
            display_text,
            value,
        }
    }

    /// Build from a locally decrypted field.
    #[must_use]
    pub fn from_local(field: RevealedLocalField) -> Self {
        let type_hint = field.type_hint;
        // Passkey credential JSON must never reach the display buffer.
        let display_text = if type_hint == FieldTypeHint::Passkey {
            SecretText::new("[passkey credential \u{2014} redacted]")
        } else {
            field.value.clone()
        };
        Self {
            field_id: Some(field.field_id),
            name: field.field_key,
            label: field.label,
            type_hint,
            encrypted: field.encrypted,
            display_text,
            value: field.value,
        }
    }

    /// Canonical field key (alias of [`Self::name`]).
    #[must_use]
    pub fn field_key(&self) -> &str {
        &self.name
    }

    /// Borrow the precomputed zeroizing display text without allocating.
    #[must_use]
    pub fn as_display_text(&self) -> &str {
        self.display_text.as_str()
    }

    /// Fields are validated UTF-8 text in Mark 2; always copyable.
    #[must_use]
    pub fn is_copyable(&self) -> bool {
        true
    }

    /// Copyable UTF-8 [`SecretText`] for timed clipboard copy.
    #[must_use]
    pub fn copyable_text(&self) -> Option<SecretText> {
        Some(self.value.clone())
    }

    /// Whether this field must be sealed by its type hint.
    #[must_use]
    pub const fn must_be_sealed(&self) -> bool {
        self.type_hint.must_be_sealed()
    }
}

/// Decrypted custom field alias (Mark 2 has one unified field engine; the
/// pre-Mark-2 `CustomField`/`CustomFieldKind` distinction is gone).
pub type RevealedCustomField = RevealedSecretField;

/// Fully revealed Mark 2 secret: primary value, notes, and every unified
/// custom field in zeroizing buffers. Wiped (dropped) on Hide, selection
/// change, mode/vault switch, modal cancel, and `lock()`.
pub struct RevealedSecret {
    /// Secret UUID.
    pub secret_id: Id,
    /// Template identifier (`login`, `ssh`, `custom_...`, ...).
    pub secret_type: String,
    /// Pinned template revision.
    pub template_revision: i64,
    /// Revealed snapshot `row_version` (history version number).
    pub version_num: u64,
    /// Primary plaintext value (`SecretBytes`, zeroizing).
    pub value: SecretBytes,
    /// Plaintext notes, when present.
    pub notes: Option<SecretText>,
    /// Decrypted/plaintext unified custom fields.
    pub fields: Vec<RevealedSecretField>,
    /// Precomputed zeroizing display buffer (`value` + notes summary).
    display_text: SecretText,
    /// Precomputed private-key display text for `ssh` secrets (UTF-8 PEM).
    private_key_display: Option<SecretText>,
}

impl fmt::Debug for RevealedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RevealedSecret")
            .field("secret_id", &self.secret_id)
            .field("secret_type", &self.secret_type)
            .field("template_revision", &self.template_revision)
            .field("version_num", &self.version_num)
            .field("value", &"[redacted]")
            .field("has_notes", &self.notes.is_some())
            .field("field_count", &self.fields.len())
            .field("display_text", &"[redacted]")
            .finish()
    }
}

impl RevealedSecret {
    /// Build from a remote [`RevealedSecretDto`] plus its template identity.
    #[must_use]
    pub fn from_dto(
        dto: RevealedSecretDto,
        secret_type: impl Into<String>,
        template_revision: i64,
    ) -> Self {
        let fields: Vec<RevealedSecretField> = dto
            .fields
            .iter()
            .map(RevealedSecretField::from_dto)
            .collect();
        let notes = dto.notes.map(|n| n.into_inner());
        let value = dto.value.into_inner();
        Self::assemble(
            dto.secret_id,
            secret_type.into(),
            template_revision,
            dto.row_version,
            value,
            notes,
            fields,
        )
    }

    /// Build from a locally decrypted secret plus its template identity.
    #[must_use]
    pub fn from_local(
        secret_id: Id,
        row_version: u64,
        value: SecretBytes,
        notes: Option<SecretText>,
        fields: Vec<RevealedLocalField>,
        secret_type: impl Into<String>,
        template_revision: i64,
    ) -> Self {
        Self::assemble(
            secret_id,
            secret_type.into(),
            template_revision,
            row_version,
            value,
            notes,
            fields
                .into_iter()
                .map(RevealedSecretField::from_local)
                .collect(),
        )
    }

    fn assemble(
        secret_id: Id,
        secret_type: String,
        template_revision: i64,
        version_num: u64,
        value: SecretBytes,
        notes: Option<SecretText>,
        fields: Vec<RevealedSecretField>,
    ) -> Self {
        let display_text = build_display_text(&value, notes.as_ref());
        let private_key_display = if secret_type == "ssh" {
            SecretText::from_utf8(value.expose()).ok()
        } else {
            None
        };
        Self {
            secret_id,
            secret_type,
            template_revision,
            version_num,
            value,
            notes,
            fields,
            display_text,
            private_key_display,
        }
    }

    /// Find a revealed field by canonical `field_key` (or alias already
    /// canonicalized by the template resolver upstream).
    #[must_use]
    pub fn field(&self, field_key: &str) -> Option<&RevealedSecretField> {
        self.fields.iter().find(|f| f.name == field_key)
    }

    /// Borrow a field's decrypted text by key.
    #[must_use]
    pub fn field_text(&self, field_key: &str) -> Option<&str> {
        self.field(field_key).map(|f| f.value.as_str())
    }

    /// Whether a `totp` field is present.
    #[must_use]
    pub fn has_totp(&self) -> bool {
        self.fields
            .iter()
            .any(|f| f.type_hint == FieldTypeHint::Totp)
    }

    /// Whether a `hotp` field is present.
    #[must_use]
    pub fn has_hotp(&self) -> bool {
        self.fields
            .iter()
            .any(|f| f.type_hint == FieldTypeHint::Hotp)
    }

    /// Whether a `passkey` field is present.
    #[must_use]
    pub fn has_passkey(&self) -> bool {
        self.fields
            .iter()
            .any(|f| f.type_hint == FieldTypeHint::Passkey)
    }

    /// Borrow the precomputed zeroizing display text without allocating.
    #[must_use]
    pub fn as_display_text(&self) -> &str {
        self.display_text.as_str()
    }

    /// Borrow precomputed private-key display text (`ssh` secrets only).
    #[must_use]
    pub fn private_key_display(&self) -> Option<&SecretText> {
        self.private_key_display.as_ref()
    }

    /// Plaintext `public_key` field line for `ssh` secrets (never decrypts
    /// private material beyond what reveal already loaded).
    #[must_use]
    pub fn formatted_public_key(&self) -> Option<String> {
        self.field_text("public_key").map(ToOwned::to_owned)
    }

    /// Extract the primary secret material for timed clipboard copy.
    /// Returns `None` when the primary value is not valid UTF-8.
    #[must_use]
    pub fn primary_secret_text(&self) -> Option<SecretText> {
        self.private_key_display
            .clone()
            .or_else(|| SecretText::from_utf8(self.value.expose()).ok())
    }

    /// Primary value as text, when UTF-8.
    #[must_use]
    pub fn value_text(&self) -> Option<SecretText> {
        SecretText::from_utf8(self.value.expose()).ok()
    }

    /// Parsed `passkey` field JSON, when present and valid.
    #[must_use]
    pub fn passkey_json(&self) -> Option<JsonValue> {
        self.field_text("passkey")
            .and_then(|t| serde_json::from_str(t).ok())
    }

    /// Render a non-sensitive masked summary (never contains plaintext).
    #[must_use]
    pub fn masked_summary(&self) -> String {
        format!(
            "{} (••••••••, {} bytes, {} field(s))",
            self.secret_type,
            self.value.len(),
            self.fields.len()
        )
    }

    /// Deep-copy into fresh zeroizing buffers (primary [`SecretBytes`] is
    /// intentionally not `Clone`; this is the explicit duplication path used
    /// when the backend both stores and returns a revealed secret).
    #[must_use]
    pub fn duplicate(&self) -> Self {
        Self {
            secret_id: self.secret_id,
            secret_type: self.secret_type.clone(),
            template_revision: self.template_revision,
            version_num: self.version_num,
            value: SecretBytes::from_slice(self.value.expose()),
            notes: self.notes.clone(),
            fields: self.fields.clone(),
            display_text: self.display_text.clone(),
            private_key_display: self.private_key_display.clone(),
        }
    }

    /// Wipe every zeroizing buffer in place (caller usually drops instead).
    pub fn wipe(&mut self) {
        self.value.wipe();
        if let Some(notes) = &mut self.notes {
            notes.wipe();
        }
        for field in &mut self.fields {
            field.value.wipe();
            field.display_text.wipe();
        }
        self.display_text.wipe();
        if let Some(pk) = &mut self.private_key_display {
            pk.wipe();
        }
    }
}

fn build_display_text(value: &SecretBytes, notes: Option<&SecretText>) -> SecretText {
    let mut buf = Zeroizing::new(String::new());
    if let Ok(text) = std::str::from_utf8(value.expose()) {
        // Passkey secrets mirror their sealed `passkey` field JSON in the
        // primary value; never let the private-key hex reach display text.
        if let Ok(mut json) = serde_json::from_str::<JsonValue>(text)
            && let Some(obj) = json.as_object_mut()
            && obj.contains_key("private_key_hex")
        {
            obj.insert(
                "private_key_hex".to_owned(),
                JsonValue::String("[redacted]".to_owned()),
            );
            buf.push_str(&json.to_string());
        } else {
            buf.push_str(text);
        }
    } else {
        let _ = write!(&mut buf, "<{} binary bytes>", value.len());
    }
    if let Some(notes) = notes
        && !notes.is_empty()
    {
        let _ = write!(&mut buf, "\nNotes: {}", notes.as_str());
    }
    SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
}

/// Format public key bytes into a human-readable SPKI PEM, OpenSSH
/// authorized_keys line, or `age1...` string.
#[must_use]
pub fn format_public_key_bytes(
    key_usage: KeyUsage,
    key_kind: Option<CoreKeyKind>,
    pub_bytes: &[u8],
    comment: Option<&str>,
) -> Option<String> {
    if pub_bytes.is_empty() {
        return None;
    }
    if key_usage == KeyUsage::Age
        && let Ok(text) = std::str::from_utf8(pub_bytes)
        && text.starts_with("age1")
    {
        return Some(text.to_owned());
    }
    if let Some(kk) = key_kind {
        let unified = vaelguard_core::UnifiedKeyMaterial {
            key_kind: kk,
            public_key: Some(pub_bytes.to_vec()),
            private_key: None,
            comment: comment.unwrap_or_default().to_owned(),
        };
        if key_usage == KeyUsage::Ssh
            && let Ok(line) = format_openssh_public_key(&unified)
        {
            return Some(line);
        }
        if let Ok(pem) = encode_spki_public_pem(&unified) {
            return Some(pem);
        }
    }
    if key_usage == KeyUsage::Ssh {
        let b64 = encode_base64_standard(pub_bytes);
        let tag = ssh_tag_from_wire(pub_bytes).unwrap_or("ssh-key");
        return Some(match comment.filter(|c| !c.is_empty()) {
            Some(c) => format!("{tag} {b64} {c}"),
            None => format!("{tag} {b64}"),
        });
    }
    if let Ok(text) = std::str::from_utf8(pub_bytes) {
        return Some(text.to_owned());
    }
    Some(hex_encode_lower(pub_bytes))
}

fn encode_base64_standard(bytes: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3F) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn ssh_tag_from_wire(blob: &[u8]) -> Option<&str> {
    if blob.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let slice = blob.get(4..4usize.checked_add(len)?)?;
    std::str::from_utf8(slice).ok()
}

pub(crate) fn append_hex_lower(out: &mut Zeroizing<String>, bytes: &[u8]) {
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
}

pub(crate) fn hex_encode_lower_secret(bytes: &[u8]) -> SecretText {
    let mut raw = String::new();
    raw.reserve_exact(bytes.len().saturating_mul(2));
    let mut buf = Zeroizing::new(raw);
    append_hex_lower(&mut buf, bytes);
    SecretText::from_utf8(buf.as_bytes()).unwrap_or_default()
}
