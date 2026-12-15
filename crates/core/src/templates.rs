//! Data-driven Mark 2 secret template manifests, the 9 seeded built-ins, and selector
//! canonicalization.
//!
//! Every built-in secret type and every future user-defined template uses **one** descriptor
//! schema (`SecretTemplateManifest`) loaded through **one** validated loader
//! ([`validate_template_manifest`]) — there are no nine separate forms, codecs, or routes.
//!
//! Common slots (`value`, `username`, `url`, `notes`) always exist on every secret. A template
//! describes them as [`TemplateFieldDef`] rows with [`TemplateFieldTarget::Value`] and friends so
//! the `featured` flag can choose which appear on the primary form, and it describes additional
//! stored fields with [`TemplateFieldTarget::Custom`]. A value key such as `password` or
//! `private_key` is the template's canonical name for the primary value: `vg://...#password`
//! resolves to the same sealed `value` slot that `#value` resolves to.

#![forbid(unsafe_code)]

use std::fmt;

use time::{Date, Month};

use crate::types::Id;
use crate::uri::{AttachmentKey, FieldKey, VgSelector, validate_plaintext_url};

/// Maximum number of field definitions in one template revision (`64`).
pub const MAX_TEMPLATE_FIELDS: usize = 64;
/// Maximum number of aliases in one template revision (`64`).
pub const MAX_TEMPLATE_ALIASES: usize = 64;
/// Maximum UTF-8 byte length of any display label (`128`).
pub const MAX_TEMPLATE_LABEL_BYTES: usize = 128;
/// Maximum UTF-8 byte length of a standard field value (`16 KiB`).
pub const MAX_FIELD_VALUE_BYTES: usize = 16_384;
/// Maximum UTF-8 byte length of a `passkey` or `recovery_codes` field value (`32 KiB`).
pub const MAX_FIELD_VALUE_BYTES_EXTENDED: usize = 32_768;
/// Number of seeded built-in secret templates (`9`).
pub const BUILTIN_TEMPLATE_COUNT: usize = 9;

/// The 9 seeded built-in `secret_type` identifiers (`owner_scope_id IS NULL`).
pub const BUILTIN_SECRET_TYPES: [&str; BUILTIN_TEMPLATE_COUNT] = [
    "login",
    "api_key",
    "ssh",
    "device",
    "wifi",
    "database",
    "credit_card",
    "bank_account",
    "ssn",
];

/// Prefix reserved for user-defined template identifiers (`custom_<32 lowercase hex>`).
const CUSTOM_SECRET_TYPE_PREFIX: &str = "custom_";
/// Reserved common targets that a template alias may never shadow.
const RESERVED_TARGETS: [&str; 4] = ["value", "username", "url", "notes"];

/// Sanitized template validation error.
///
/// Variants are static categories. `Display` and `Debug` never embed field keys, labels, or values,
/// so a validation failure cannot leak secret material or unvalidated input into logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateError {
    /// `secret_type` is not one of the 9 built-ins (no owner) or `custom_<32 lowercase hex>`.
    InvalidSecretType,
    /// `revision` is below `1`.
    InvalidRevision,
    /// A display label is empty, longer than [`MAX_TEMPLATE_LABEL_BYTES`], or contains controls.
    InvalidLabel,
    /// The template declares no field definitions.
    NoFields,
    /// The template declares more than [`MAX_TEMPLATE_FIELDS`] field definitions.
    TooManyFields,
    /// The template declares more than [`MAX_TEMPLATE_ALIASES`] aliases.
    TooManyAliases,
    /// Two field definitions share the same `field_key`.
    DuplicateFieldKey,
    /// Two field definitions share the same non-custom `target`.
    DuplicateFieldTarget,
    /// A custom field key uses one of the reserved target names.
    ReservedFieldKey,
    /// A mandatory-sealed `type_hint` is stored as `plain`.
    MandatorySealed,
    /// An alias shadows one of the reserved target names.
    AliasShadowsReservedTarget,
    /// An alias collides with a template field key.
    AliasShadowsField,
    /// Two aliases share the same alias key.
    DuplicateAlias,
    /// An alias points at a `field_key` the revision does not define.
    AliasFieldMissing,
    /// A selector did not resolve to a reserved target, template field, alias, or custom field.
    UnknownSelector,
    /// A field value is not a valid value for its `type_hint`.
    InvalidValue,
    /// A field value is not a strict ISO calendar date.
    InvalidDate,
    /// A field value is not a canonical ASCII integer/decimal string.
    InvalidNumber,
    /// A field value exceeds [`FieldTypeHint::max_value_bytes`].
    ValueTooLarge,
}

impl fmt::Display for TemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretType => f.write_str("invalid template secret type"),
            Self::InvalidRevision => f.write_str("invalid template revision"),
            Self::InvalidLabel => f.write_str("invalid template display label"),
            Self::NoFields => f.write_str("template declares no fields"),
            Self::TooManyFields => f.write_str("template declares too many fields"),
            Self::TooManyAliases => f.write_str("template declares too many aliases"),
            Self::DuplicateFieldKey => f.write_str("duplicate template field key"),
            Self::DuplicateFieldTarget => f.write_str("duplicate template field target"),
            Self::ReservedFieldKey => f.write_str("custom field uses a reserved target name"),
            Self::MandatorySealed => f.write_str("mandatory-sealed field is stored as plain"),
            Self::AliasShadowsReservedTarget => f.write_str("alias shadows a reserved target"),
            Self::AliasShadowsField => f.write_str("alias collides with a template field"),
            Self::DuplicateAlias => f.write_str("duplicate template alias"),
            Self::AliasFieldMissing => f.write_str("alias references a missing field"),
            Self::UnknownSelector => f.write_str("selector did not match any field or target"),
            Self::InvalidValue => f.write_str("invalid field value for type hint"),
            Self::InvalidDate => f.write_str("invalid ISO calendar date"),
            Self::InvalidNumber => f.write_str("invalid canonical number"),
            Self::ValueTooLarge => f.write_str("field value exceeds the type-hint cap"),
        }
    }
}

impl std::error::Error for TemplateError {}

/// Field value type hint (`vault_secret_field.type_hint`, closed set).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldTypeHint {
    /// Free-form single-line text.
    Text,
    /// Opaque secret text (must be sealed).
    Secret,
    /// Password text (must be sealed).
    Password,
    /// ISO calendar date (`YYYY-MM-DD`, or `YYYY-MM` for month-only fields).
    Date,
    /// Canonical ASCII integer/decimal string preserving leading zeros (never `f64`).
    Number,
    /// TOTP configuration (must be sealed).
    Totp,
    /// HOTP configuration (must be sealed).
    Hotp,
    /// Plaintext URL.
    Url,
    /// Email address.
    Email,
    /// Multi-line text.
    Multiline,
    /// WebAuthn/FIDO2 passkey credential (must be sealed).
    Passkey,
    /// Recovery codes list (must be sealed).
    RecoveryCodes,
    /// OpenSSH/`authorized_keys` public key material.
    SshPublicKey,
}

impl FieldTypeHint {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Secret => "secret",
            Self::Password => "password",
            Self::Date => "date",
            Self::Number => "number",
            Self::Totp => "totp",
            Self::Hotp => "hotp",
            Self::Url => "url",
            Self::Email => "email",
            Self::Multiline => "multiline",
            Self::Passkey => "passkey",
            Self::RecoveryCodes => "recovery_codes",
            Self::SshPublicKey => "ssh_public_key",
        }
    }

    /// Parse a persisted `type_hint` code.
    ///
    /// # Errors
    /// Returns [`TemplateError::InvalidValue`] for any value outside the closed set.
    pub fn parse(raw: &str) -> Result<Self, TemplateError> {
        match raw {
            "text" => Ok(Self::Text),
            "secret" => Ok(Self::Secret),
            "password" => Ok(Self::Password),
            "date" => Ok(Self::Date),
            "number" => Ok(Self::Number),
            "totp" => Ok(Self::Totp),
            "hotp" => Ok(Self::Hotp),
            "url" => Ok(Self::Url),
            "email" => Ok(Self::Email),
            "multiline" => Ok(Self::Multiline),
            "passkey" => Ok(Self::Passkey),
            "recovery_codes" => Ok(Self::RecoveryCodes),
            "ssh_public_key" => Ok(Self::SshPublicKey),
            _ => Err(TemplateError::InvalidValue),
        }
    }

    /// Whether the schema `CHECK` requires `storage = 'sealed'` for this hint.
    #[must_use]
    pub const fn must_be_sealed(self) -> bool {
        matches!(
            self,
            Self::Secret
                | Self::Password
                | Self::Totp
                | Self::Hotp
                | Self::Passkey
                | Self::RecoveryCodes
        )
    }

    /// Maximum UTF-8 byte length of one value for this hint.
    #[must_use]
    pub const fn max_value_bytes(self) -> usize {
        match self {
            Self::Passkey | Self::RecoveryCodes => MAX_FIELD_VALUE_BYTES_EXTENDED,
            _ => MAX_FIELD_VALUE_BYTES,
        }
    }
}

/// Field storage mode (`vault_secret_field.storage`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldStorage {
    /// Queryable plaintext (`plain_value`, never for mandatory-sealed hints).
    Plain,
    /// AEAD-sealed ciphertext (`sealed_value`), never indexed.
    Sealed,
}

impl FieldStorage {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Plain => "plain",
            Self::Sealed => "sealed",
        }
    }

    /// Parse a persisted `storage` code.
    ///
    /// # Errors
    /// Returns [`TemplateError::InvalidValue`] for any value outside `plain`/`sealed`.
    pub fn parse(raw: &str) -> Result<Self, TemplateError> {
        match raw {
            "plain" => Ok(Self::Plain),
            "sealed" => Ok(Self::Sealed),
            _ => Err(TemplateError::InvalidValue),
        }
    }
}

/// Template field target (`vault_secret_template_field.target`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateFieldTarget {
    /// Primary sealed `value` slot.
    Value,
    /// Plaintext `username` column.
    Username,
    /// Plaintext `url` column.
    Url,
    /// Sealed `notes` slot.
    Notes,
    /// Additional stored `vault_secret_field` row.
    Custom,
}

impl TemplateFieldTarget {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Value => "value",
            Self::Username => "username",
            Self::Url => "url",
            Self::Notes => "notes",
            Self::Custom => "custom",
        }
    }

    /// Parse a persisted `target` code.
    ///
    /// # Errors
    /// Returns [`TemplateError::InvalidValue`] for any value outside the closed set.
    pub fn parse(raw: &str) -> Result<Self, TemplateError> {
        match raw {
            "value" => Ok(Self::Value),
            "username" => Ok(Self::Username),
            "url" => Ok(Self::Url),
            "notes" => Ok(Self::Notes),
            "custom" => Ok(Self::Custom),
            _ => Err(TemplateError::InvalidValue),
        }
    }
}

/// Template lifecycle state (`vault_secret_template.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TemplateState {
    /// Accepts new item writes.
    Published,
    /// Keeps pinned items readable while blocking new writes.
    Retired,
}

impl TemplateState {
    /// Stable SQL string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Retired => "retired",
        }
    }

    /// Parse a persisted `state` code.
    ///
    /// # Errors
    /// Returns [`TemplateError::InvalidValue`] for any value outside `published`/`retired`.
    pub fn parse(raw: &str) -> Result<Self, TemplateError> {
        match raw {
            "published" => Ok(Self::Published),
            "retired" => Ok(Self::Retired),
            _ => Err(TemplateError::InvalidValue),
        }
    }
}

/// Canonical resolution result for a `vg://` fragment selector.
///
/// Access policy is evaluated against this canonical target, never against the raw alias, so
/// `#password` cannot bypass a denial on `value`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CanonicalSelector {
    /// Primary sealed `value` slot.
    Value,
    /// Plaintext `username` column.
    Username,
    /// Plaintext `url` column.
    Url,
    /// Sealed `notes` slot.
    Notes,
    /// One stored `vault_secret_field` row.
    CustomField(FieldKey),
    /// One attachment blob (`#attachment:<attachment_key>`).
    Attachment(AttachmentKey),
}

impl fmt::Display for CanonicalSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Value => f.write_str("value"),
            Self::Username => f.write_str("username"),
            Self::Url => f.write_str("url"),
            Self::Notes => f.write_str("notes"),
            Self::CustomField(key) => f.write_str(key.as_str()),
            Self::Attachment(key) => {
                f.write_str("attachment:")?;
                f.write_str(key.as_str())
            }
        }
    }
}

/// Optional value-validation rule beyond the field's [`FieldTypeHint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldValueRule {
    /// Month-only date (`YYYY-MM`, e.g. `credit_card.exp`).
    DateMonthOnly,
    /// Canonical integer string within an inclusive range (e.g. `database.port` `1..=65535`).
    IntegerRange {
        /// Minimum permitted value (inclusive).
        min: i64,
        /// Maximum permitted value (inclusive).
        max: i64,
    },
}

impl FieldValueRule {
    /// Validate `raw` against this rule alone.
    ///
    /// # Errors
    /// Returns [`TemplateError::InvalidDate`] for a malformed month-only date and
    /// [`TemplateError::InvalidNumber`] for a non-canonical integer or an out-of-range value.
    pub fn validate(self, raw: &str) -> Result<(), TemplateError> {
        match self {
            Self::DateMonthOnly => validate_date(raw, true),
            Self::IntegerRange { min, max } => {
                if min > max {
                    return Err(TemplateError::InvalidValue);
                }
                validate_number(raw)?;
                let value: i64 = raw.parse().map_err(|_| TemplateError::InvalidNumber)?;
                if value < min || value > max {
                    return Err(TemplateError::InvalidNumber);
                }
                Ok(())
            }
        }
    }
}

/// One field definition in a template revision.
///
/// Serializes as-is; deserialization is deliberately not derived because [`FieldKey`] validation
/// must not be bypassed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TemplateFieldDef {
    /// Immutable field key (`[a-z][a-z0-9_]{0,63}`).
    pub field_key: FieldKey,
    /// Where the field reads from and writes to.
    pub target: TemplateFieldTarget,
    /// Human display label.
    pub label: String,
    /// Value type hint.
    pub type_hint: FieldTypeHint,
    /// Storage mode (must be `Sealed` for mandatory-sealed hints).
    pub storage: FieldStorage,
    /// Whether the field must be present on write.
    pub required: bool,
    /// Whether the field is featured on the primary template form.
    pub featured: bool,
    /// Display/ordering position.
    pub sort_order: i64,
    /// Optional extra value-validation rule (`None` = type hint alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_rule: Option<FieldValueRule>,
}

impl TemplateFieldDef {
    /// Validate `raw` against this field's `type_hint` and its optional [`FieldValueRule`].
    ///
    /// # Errors
    /// Returns the matching [`TemplateError`] from [`validate_field_value`] or
    /// [`FieldValueRule::validate`]; no input text is echoed.
    pub fn validate_value(&self, raw: &str) -> Result<(), TemplateError> {
        if let Some(rule) = self.value_rule {
            // Rule-aware path: month-only dates bypass the full-date hint check,
            // integer ranges are checked after the canonical number check.
            match rule {
                FieldValueRule::DateMonthOnly => {
                    if raw.len() > self.type_hint.max_value_bytes() {
                        return Err(TemplateError::ValueTooLarge);
                    }
                    return validate_date(raw, true);
                }
                FieldValueRule::IntegerRange { .. } => {
                    validate_field_value(self.type_hint, raw, false)?;
                    return rule.validate(raw);
                }
            }
        }
        validate_field_value(self.type_hint, raw, false)
    }

    /// Canonical selector this field resolves to.
    #[must_use]
    pub fn canonical_selector(&self) -> CanonicalSelector {
        match self.target {
            TemplateFieldTarget::Value => CanonicalSelector::Value,
            TemplateFieldTarget::Username => CanonicalSelector::Username,
            TemplateFieldTarget::Url => CanonicalSelector::Url,
            TemplateFieldTarget::Notes => CanonicalSelector::Notes,
            TemplateFieldTarget::Custom => CanonicalSelector::CustomField(self.field_key.clone()),
        }
    }
}

/// Alias mapping one alternate selector name onto a canonical `field_key`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TemplateAlias {
    /// Alternate selector name.
    pub alias: FieldKey,
    /// Canonical `field_key` it resolves to.
    pub field_key: FieldKey,
}

/// One template revision descriptor (`vault_secret_template` + fields + aliases).
///
/// Serializes as-is; deserialization must go through [`validate_template_manifest`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SecretTemplateManifest {
    /// `secret_type` (`login`, `ssh`, …, or `custom_<32 lowercase hex>`).
    pub secret_type: String,
    /// Revision (`>= 1`); published revisions are immutable.
    pub revision: i64,
    /// Owning `vault_scope.id`; `None` is reserved for the 9 seeded built-ins.
    pub owner_scope_id: Option<Id>,
    /// Human display name.
    pub display_name: String,
    /// Label for the item's `leaf_key` (`Title`, `Host`, `SSID`, `Name`).
    pub leaf_label: String,
    /// Label for the primary `value` slot.
    pub value_label: String,
    /// Lifecycle state.
    pub state: TemplateState,
    /// Field definitions (at least one, at most [`MAX_TEMPLATE_FIELDS`]).
    pub fields: Vec<TemplateFieldDef>,
    /// Selector aliases (at most [`MAX_TEMPLATE_ALIASES`]).
    pub aliases: Vec<TemplateAlias>,
}

impl SecretTemplateManifest {
    /// Return whether this is one of the 9 seeded built-in templates.
    #[must_use]
    pub fn is_builtin(&self) -> bool {
        self.owner_scope_id.is_none()
    }

    /// Find a field definition by its canonical `field_key`.
    #[must_use]
    pub fn field(&self, field_key: &str) -> Option<&TemplateFieldDef> {
        self.fields
            .iter()
            .find(|field| field.field_key.as_str() == field_key)
    }
}

/// Validate a template manifest exactly as the store persists it.
///
/// Enforces: the closed `secret_type` set (9 built-ins for unowned revisions,
/// `custom_<32 lowercase hex>` for owned revisions), `revision >= 1`, sane display labels, at least
/// one field, bounded field/alias counts, unique field keys and non-custom targets, reserved target
/// names used only by the field targeting that exact slot, target-to-storage parity
/// (`value`/`notes` sealed, `username`/`url` plain), mandatory-sealed hints stored as sealed, sane
/// [`FieldValueRule`] ranges, and aliases that resolve to a field without shadowing a field key,
/// another alias, or a reserved target name.
///
/// # Errors
/// Returns the matching [`TemplateError`] category; no input text is echoed.
pub fn validate_template_manifest(manifest: &SecretTemplateManifest) -> Result<(), TemplateError> {
    validate_secret_type(
        manifest.secret_type.as_str(),
        manifest.owner_scope_id.is_some(),
    )?;
    if manifest.revision < 1 {
        return Err(TemplateError::InvalidRevision);
    }
    for label in [
        &manifest.display_name,
        &manifest.leaf_label,
        &manifest.value_label,
    ] {
        validate_label(label)?;
    }
    if manifest.fields.is_empty() {
        return Err(TemplateError::NoFields);
    }
    if manifest.fields.len() > MAX_TEMPLATE_FIELDS {
        return Err(TemplateError::TooManyFields);
    }
    if manifest.aliases.len() > MAX_TEMPLATE_ALIASES {
        return Err(TemplateError::TooManyAliases);
    }

    let mut seen_field_keys: Vec<&str> = Vec::with_capacity(manifest.fields.len());
    let mut seen_targets: Vec<TemplateFieldTarget> = Vec::new();
    for field in &manifest.fields {
        validate_label(&field.label)?;
        // Target-to-storage parity: sealed common slots must be sealed, plaintext
        // common slots must be plain. Custom fields are governed by their hint alone.
        match field.target {
            TemplateFieldTarget::Value | TemplateFieldTarget::Notes => {
                if field.storage != FieldStorage::Sealed {
                    return Err(TemplateError::MandatorySealed);
                }
            }
            TemplateFieldTarget::Username | TemplateFieldTarget::Url => {
                if field.storage != FieldStorage::Plain {
                    return Err(TemplateError::InvalidValue);
                }
            }
            TemplateFieldTarget::Custom => {}
        }
        if field.type_hint.must_be_sealed() && field.storage != FieldStorage::Sealed {
            return Err(TemplateError::MandatorySealed);
        }
        match field.value_rule {
            Some(FieldValueRule::DateMonthOnly) if field.type_hint != FieldTypeHint::Date => {
                return Err(TemplateError::InvalidValue);
            }
            Some(FieldValueRule::IntegerRange { .. })
                if field.type_hint != FieldTypeHint::Number =>
            {
                return Err(TemplateError::InvalidValue);
            }
            _ => {}
        }
        if let Some(FieldValueRule::IntegerRange { min, max }) = field.value_rule
            && min > max
        {
            return Err(TemplateError::InvalidValue);
        }
        // A reserved target name may only be used by the field targeting that exact slot.
        if RESERVED_TARGETS.contains(&field.field_key.as_str())
            && field.field_key.as_str() != field.target.as_str()
        {
            return Err(TemplateError::ReservedFieldKey);
        }
        if seen_field_keys.contains(&field.field_key.as_str()) {
            return Err(TemplateError::DuplicateFieldKey);
        }
        if field.target != TemplateFieldTarget::Custom {
            if seen_targets.contains(&field.target) {
                return Err(TemplateError::DuplicateFieldTarget);
            }
            seen_targets.push(field.target);
        }
        seen_field_keys.push(field.field_key.as_str());
    }

    let mut seen_aliases: Vec<&str> = Vec::with_capacity(manifest.aliases.len());
    for alias in &manifest.aliases {
        let alias_key = alias.alias.as_str();
        if RESERVED_TARGETS.contains(&alias_key) {
            return Err(TemplateError::AliasShadowsReservedTarget);
        }
        if seen_field_keys.contains(&alias_key) {
            return Err(TemplateError::AliasShadowsField);
        }
        if seen_aliases.contains(&alias_key) {
            return Err(TemplateError::DuplicateAlias);
        }
        if !seen_field_keys.contains(&alias.field_key.as_str()) {
            return Err(TemplateError::AliasFieldMissing);
        }
        seen_aliases.push(alias_key);
    }
    Ok(())
}

/// Validate a `secret_type` against the built-in or custom identifier grammar.
fn validate_secret_type(secret_type: &str, has_owner: bool) -> Result<(), TemplateError> {
    if has_owner {
        let Some(hex) = secret_type.strip_prefix(CUSTOM_SECRET_TYPE_PREFIX) else {
            return Err(TemplateError::InvalidSecretType);
        };
        if hex.len() != 32 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(TemplateError::InvalidSecretType);
        }
        return Ok(());
    }
    if BUILTIN_SECRET_TYPES.contains(&secret_type) {
        Ok(())
    } else {
        Err(TemplateError::InvalidSecretType)
    }
}

/// Validate one display label (`1..=128` UTF-8 bytes, no control characters).
fn validate_label(label: &str) -> Result<(), TemplateError> {
    if label.is_empty()
        || label.len() > MAX_TEMPLATE_LABEL_BYTES
        || label.chars().any(char::is_control)
    {
        return Err(TemplateError::InvalidLabel);
    }
    Ok(())
}

/// Resolve a `vg://` fragment selector to its canonical policy target (Section 5 precedence).
///
/// Precedence, failing closed at every step:
/// 1. no selector -> [`CanonicalSelector::Value`];
/// 2. reserved common targets `value`, `username`, `url`, `notes`;
/// 3. the pinned template's canonical `field_key`, then its aliases;
/// 4. an exact user custom `field_key` from `custom_field_keys`;
/// 5. an `#attachment:<key>` selector.
///
/// A selector that matches none of these is refused; it never falls back to the primary value.
///
/// # Errors
/// Returns the [`validate_template_manifest`] error for an unvalidated manifest, or
/// [`TemplateError::UnknownSelector`] when nothing matches.
pub fn resolve_selector(
    template: &SecretTemplateManifest,
    selector: Option<&VgSelector>,
    custom_field_keys: &[FieldKey],
) -> Result<CanonicalSelector, TemplateError> {
    validate_template_manifest(template)?;
    let Some(selector) = selector else {
        return Ok(CanonicalSelector::Value);
    };
    match selector {
        VgSelector::Attachment(attachment) => Ok(CanonicalSelector::Attachment(attachment.clone())),
        VgSelector::Field(field) => {
            let raw = field.as_str();
            match raw {
                "value" => Ok(CanonicalSelector::Value),
                "username" => Ok(CanonicalSelector::Username),
                "url" => Ok(CanonicalSelector::Url),
                "notes" => Ok(CanonicalSelector::Notes),
                _ => resolve_field_name(template, raw, custom_field_keys),
            }
        }
    }
}

/// Resolve a non-reserved field name through template fields, template aliases, then custom fields.
fn resolve_field_name(
    template: &SecretTemplateManifest,
    raw: &str,
    custom_field_keys: &[FieldKey],
) -> Result<CanonicalSelector, TemplateError> {
    if let Some(field) = template.field(raw) {
        return Ok(field.canonical_selector());
    }
    if let Some(alias) = template
        .aliases
        .iter()
        .find(|alias| alias.alias.as_str() == raw)
    {
        let field = template
            .field(alias.field_key.as_str())
            .ok_or(TemplateError::UnknownSelector)?;
        return Ok(field.canonical_selector());
    }
    if let Some(key) = custom_field_keys.iter().find(|key| key.as_str() == raw) {
        return Ok(CanonicalSelector::CustomField(key.clone()));
    }
    Err(TemplateError::UnknownSelector)
}

/// Validate a raw field value against its `type_hint`.
///
/// Never trims generically: only `date` (strict ISO calendar), `number` (canonical ASCII
/// integer/decimal preserving leading zeros), `email`, `url`, `totp`/`hotp`, and `ssh_public_key`
/// apply structural rules beyond the byte cap. `date_month_only` selects `YYYY-MM` (card expiry)
/// instead of `YYYY-MM-DD`.
///
/// # Errors
/// Returns [`TemplateError::ValueTooLarge`] past [`FieldTypeHint::max_value_bytes`],
/// [`TemplateError::InvalidDate`] / [`TemplateError::InvalidNumber`] for structural date and number
/// failures, and [`TemplateError::InvalidValue`] for other hint violations.
pub fn validate_field_value(
    type_hint: FieldTypeHint,
    raw: &str,
    date_month_only: bool,
) -> Result<(), TemplateError> {
    if raw.len() > type_hint.max_value_bytes() {
        return Err(TemplateError::ValueTooLarge);
    }
    match type_hint {
        FieldTypeHint::Text
        | FieldTypeHint::Secret
        | FieldTypeHint::Password
        | FieldTypeHint::Multiline
        | FieldTypeHint::Passkey
        | FieldTypeHint::RecoveryCodes => Ok(()),
        FieldTypeHint::Date => validate_date(raw, date_month_only),
        FieldTypeHint::Number => validate_number(raw),
        FieldTypeHint::Email => validate_email(raw),
        FieldTypeHint::Url => validate_url(raw),
        FieldTypeHint::Totp | FieldTypeHint::Hotp => validate_otp_config(raw),
        FieldTypeHint::SshPublicKey => validate_ssh_public_key(raw),
    }
}

/// Validate a strict ISO calendar date (`YYYY-MM-DD`, or `YYYY-MM` when `month_only`).
fn validate_date(raw: &str, month_only: bool) -> Result<(), TemplateError> {
    let bytes = raw.as_bytes();
    let expected_len = if month_only { 7 } else { 10 };
    if bytes.len() != expected_len {
        return Err(TemplateError::InvalidDate);
    }
    for (index, &byte) in bytes.iter().enumerate() {
        let separator = index == 4 || (!month_only && index == 7);
        if separator {
            if byte != b'-' {
                return Err(TemplateError::InvalidDate);
            }
        } else if !byte.is_ascii_digit() {
            return Err(TemplateError::InvalidDate);
        }
    }
    let year: i32 = raw[0..4].parse().map_err(|_| TemplateError::InvalidDate)?;
    if year < 1 {
        return Err(TemplateError::InvalidDate);
    }
    let month: u8 = raw[5..7].parse().map_err(|_| TemplateError::InvalidDate)?;
    let month = Month::try_from(month).map_err(|_| TemplateError::InvalidDate)?;
    if month_only {
        return Ok(());
    }
    let day: u8 = raw[8..10].parse().map_err(|_| TemplateError::InvalidDate)?;
    Date::from_calendar_date(year, month, day).map_err(|_| TemplateError::InvalidDate)?;
    Ok(())
}

/// Validate a canonical ASCII integer/decimal string, preserving leading zeros.
fn validate_number(raw: &str) -> Result<(), TemplateError> {
    let body = raw.strip_prefix('-').unwrap_or(raw);
    if body.is_empty() {
        return Err(TemplateError::InvalidNumber);
    }
    let (integer, fraction) = match body.split_once('.') {
        Some((integer, fraction)) => (integer, Some(fraction)),
        None => (body, None),
    };
    if integer.is_empty() || !integer.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TemplateError::InvalidNumber);
    }
    if let Some(fraction) = fraction
        && (fraction.is_empty() || !fraction.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(TemplateError::InvalidNumber);
    }
    Ok(())
}

/// Validate a pragmatic email address (`local@domain`).
fn validate_email(raw: &str) -> Result<(), TemplateError> {
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
    {
        return Err(TemplateError::InvalidValue);
    }
    let (local, domain) = raw.split_once('@').ok_or(TemplateError::InvalidValue)?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
        || !local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-'))
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
        || !domain.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(TemplateError::InvalidValue);
    }
    Ok(())
}

/// Validate a `url`-hinted field value (bounded plaintext URL, no `http(s)` userinfo).
fn validate_url(raw: &str) -> Result<(), TemplateError> {
    if raw.is_empty() {
        return Err(TemplateError::InvalidValue);
    }
    validate_plaintext_url(raw).map_err(|_| TemplateError::InvalidValue)?;
    Ok(())
}

/// Validate a TOTP/HOTP configuration (base32 seed or `otpauth://` URI) as printable ASCII.
fn validate_otp_config(raw: &str) -> Result<(), TemplateError> {
    if raw.is_empty() || !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(TemplateError::InvalidValue);
    }
    Ok(())
}

/// Validate OpenSSH public key material as printable ASCII.
fn validate_ssh_public_key(raw: &str) -> Result<(), TemplateError> {
    if raw.is_empty() || !raw.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err(TemplateError::InvalidValue);
    }
    Ok(())
}

/// Builder used only to declare the seeded built-in manifests compactly.
struct FieldSpec(TemplateFieldDef);

impl FieldSpec {
    fn new(
        field_key: &str,
        target: TemplateFieldTarget,
        label: &str,
        type_hint: FieldTypeHint,
        storage: FieldStorage,
    ) -> Self {
        Self(TemplateFieldDef {
            field_key: FieldKey::parse(field_key).expect("built-in field keys are valid"),
            target,
            label: label.to_owned(),
            type_hint,
            storage,
            required: false,
            featured: false,
            sort_order: 0,
            value_rule: None,
        })
    }

    fn value_rule(mut self, value_rule: FieldValueRule) -> Self {
        self.0.value_rule = Some(value_rule);
        self
    }

    fn required(mut self) -> Self {
        self.0.required = true;
        self
    }

    fn featured(mut self) -> Self {
        self.0.featured = true;
        self
    }

    fn sort(mut self, sort_order: i64) -> Self {
        self.0.sort_order = sort_order;
        self
    }

    fn build(self) -> TemplateFieldDef {
        self.0
    }
}

/// Build one alias pair.
fn alias(alias: &str, field_key: &str) -> TemplateAlias {
    TemplateAlias {
        alias: FieldKey::parse(alias).expect("built-in aliases are valid"),
        field_key: FieldKey::parse(field_key).expect("built-in field keys are valid"),
    }
}

/// Return the 9 seeded built-in template revisions, each validated by
/// [`validate_template_manifest`].
///
/// # Panics
/// Panics only if an internal built-in constant violates the manifest validator, which is a
/// programming error asserted by the crate's golden tests.
#[must_use]
pub fn builtin_templates() -> Vec<SecretTemplateManifest> {
    [
        login_template(),
        api_key_template(),
        ssh_template(),
        device_template(),
        wifi_template(),
        database_template(),
        credit_card_template(),
        bank_account_template(),
        ssn_template(),
    ]
    .into_iter()
    .inspect(|manifest| {
        validate_template_manifest(manifest).expect("built-in template manifest is valid");
    })
    .collect()
}

fn login_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "login".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Login".to_owned(),
        leaf_label: "Title".to_owned(),
        value_label: "Password".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "password",
                TemplateFieldTarget::Value,
                "Password",
                FieldTypeHint::Password,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "username",
                TemplateFieldTarget::Username,
                "Username",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .featured()
            .sort(1)
            .build(),
            FieldSpec::new(
                "url",
                TemplateFieldTarget::Url,
                "URL",
                FieldTypeHint::Url,
                FieldStorage::Plain,
            )
            .featured()
            .sort(2)
            .build(),
            FieldSpec::new(
                "notes",
                TemplateFieldTarget::Notes,
                "Notes",
                FieldTypeHint::Multiline,
                FieldStorage::Sealed,
            )
            .featured()
            .sort(3)
            .build(),
            FieldSpec::new(
                "totp",
                TemplateFieldTarget::Custom,
                "One-time code (TOTP)",
                FieldTypeHint::Totp,
                FieldStorage::Sealed,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "hotp",
                TemplateFieldTarget::Custom,
                "One-time code (HOTP)",
                FieldTypeHint::Hotp,
                FieldStorage::Sealed,
            )
            .sort(11)
            .build(),
            FieldSpec::new(
                "passkey",
                TemplateFieldTarget::Custom,
                "Passkey",
                FieldTypeHint::Passkey,
                FieldStorage::Sealed,
            )
            .sort(12)
            .build(),
            FieldSpec::new(
                "recovery_codes",
                TemplateFieldTarget::Custom,
                "Recovery codes",
                FieldTypeHint::RecoveryCodes,
                FieldStorage::Sealed,
            )
            .sort(13)
            .build(),
        ],
        aliases: vec![],
    }
}

fn api_key_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "api_key".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "API Key".to_owned(),
        leaf_label: "Title".to_owned(),
        value_label: "Key".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "key",
                TemplateFieldTarget::Value,
                "Key",
                FieldTypeHint::Secret,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
        ],
        aliases: vec![],
    }
}

fn ssh_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "ssh".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "SSH Key".to_owned(),
        leaf_label: "Title".to_owned(),
        value_label: "Private Key".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "private_key",
                TemplateFieldTarget::Value,
                "Private Key",
                FieldTypeHint::Secret,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "username",
                TemplateFieldTarget::Username,
                "Username",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .featured()
            .sort(1)
            .build(),
            FieldSpec::new(
                "passphrase",
                TemplateFieldTarget::Custom,
                "Passphrase",
                FieldTypeHint::Password,
                FieldStorage::Sealed,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "public_key",
                TemplateFieldTarget::Custom,
                "Public Key",
                FieldTypeHint::SshPublicKey,
                FieldStorage::Plain,
            )
            .required()
            .sort(11)
            .build(),
            FieldSpec::new(
                "host",
                TemplateFieldTarget::Custom,
                "Host",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(12)
            .build(),
        ],
        aliases: vec![alias("password", "passphrase")],
    }
}

fn device_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "device".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Device".to_owned(),
        leaf_label: "Host".to_owned(),
        value_label: "Password".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "pass",
                TemplateFieldTarget::Value,
                "Password",
                FieldTypeHint::Password,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "username",
                TemplateFieldTarget::Username,
                "Username",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .featured()
            .sort(1)
            .build(),
            FieldSpec::new(
                "host",
                TemplateFieldTarget::Custom,
                "Host",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "ip",
                TemplateFieldTarget::Custom,
                "IP address",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(11)
            .build(),
            FieldSpec::new(
                "operating_system",
                TemplateFieldTarget::Custom,
                "Operating system",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(12)
            .build(),
        ],
        aliases: vec![alias("password", "pass"), alias("user", "username")],
    }
}

fn wifi_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "wifi".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Wi-Fi".to_owned(),
        leaf_label: "SSID".to_owned(),
        value_label: "Password".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "password",
                TemplateFieldTarget::Value,
                "Password",
                FieldTypeHint::Password,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "type",
                TemplateFieldTarget::Custom,
                "Security type",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(10)
            .build(),
        ],
        aliases: vec![],
    }
}

fn database_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "database".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Database".to_owned(),
        leaf_label: "Title".to_owned(),
        value_label: "Password".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "password",
                TemplateFieldTarget::Value,
                "Password",
                FieldTypeHint::Password,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "username",
                TemplateFieldTarget::Username,
                "Username",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .featured()
            .sort(1)
            .build(),
            FieldSpec::new(
                "host",
                TemplateFieldTarget::Custom,
                "Host",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "port",
                TemplateFieldTarget::Custom,
                "Port",
                FieldTypeHint::Number,
                FieldStorage::Plain,
            )
            .value_rule(FieldValueRule::IntegerRange {
                min: 1,
                max: 65_535,
            })
            .sort(11)
            .build(),
            FieldSpec::new(
                "type",
                TemplateFieldTarget::Custom,
                "Database type",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(12)
            .build(),
        ],
        aliases: vec![],
    }
}

fn credit_card_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "credit_card".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Credit Card".to_owned(),
        leaf_label: "Name".to_owned(),
        value_label: "Card Number".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "number",
                TemplateFieldTarget::Value,
                "Card Number",
                FieldTypeHint::Number,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "cvv",
                TemplateFieldTarget::Custom,
                "CVV",
                FieldTypeHint::Secret,
                FieldStorage::Sealed,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "exp",
                TemplateFieldTarget::Custom,
                "Expiry",
                FieldTypeHint::Date,
                FieldStorage::Sealed,
            )
            .value_rule(FieldValueRule::DateMonthOnly)
            .sort(11)
            .build(),
        ],
        aliases: vec![alias("csv", "cvv")],
    }
}

fn bank_account_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "bank_account".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Bank Account".to_owned(),
        leaf_label: "Name".to_owned(),
        value_label: "Account Number".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "account",
                TemplateFieldTarget::Value,
                "Account Number",
                FieldTypeHint::Number,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "routing",
                TemplateFieldTarget::Custom,
                "Routing number",
                FieldTypeHint::Number,
                FieldStorage::Plain,
            )
            .sort(10)
            .build(),
            FieldSpec::new(
                "account_type",
                TemplateFieldTarget::Custom,
                "Account type",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(11)
            .build(),
            FieldSpec::new(
                "iban",
                TemplateFieldTarget::Custom,
                "IBAN",
                FieldTypeHint::Secret,
                FieldStorage::Sealed,
            )
            .sort(12)
            .build(),
            FieldSpec::new(
                "swift",
                TemplateFieldTarget::Custom,
                "SWIFT/BIC",
                FieldTypeHint::Text,
                FieldStorage::Plain,
            )
            .sort(13)
            .build(),
        ],
        aliases: vec![alias("number", "account")],
    }
}

fn ssn_template() -> SecretTemplateManifest {
    SecretTemplateManifest {
        secret_type: "ssn".to_owned(),
        revision: 1,
        owner_scope_id: None,
        display_name: "Social Security Number".to_owned(),
        leaf_label: "Name".to_owned(),
        value_label: "SSN".to_owned(),
        state: TemplateState::Published,
        fields: vec![
            FieldSpec::new(
                "value",
                TemplateFieldTarget::Value,
                "SSN",
                FieldTypeHint::Secret,
                FieldStorage::Sealed,
            )
            .required()
            .featured()
            .sort(0)
            .build(),
            FieldSpec::new(
                "dob",
                TemplateFieldTarget::Custom,
                "Date of birth",
                FieldTypeHint::Date,
                FieldStorage::Sealed,
            )
            .sort(10)
            .build(),
        ],
        aliases: vec![alias("number", "value")],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin(secret_type: &str) -> SecretTemplateManifest {
        builtin_templates()
            .into_iter()
            .find(|manifest| manifest.secret_type == secret_type)
            .expect("built-in template")
    }

    fn field<'a>(manifest: &'a SecretTemplateManifest, key: &str) -> &'a TemplateFieldDef {
        manifest.field(key).expect("field")
    }

    fn custom_manifest() -> SecretTemplateManifest {
        SecretTemplateManifest {
            secret_type: format!("custom_{}", "a".repeat(32)),
            revision: 3,
            owner_scope_id: Some(Id::nil()),
            display_name: "Custom Server".to_owned(),
            leaf_label: "Name".to_owned(),
            value_label: "Admin Password".to_owned(),
            state: TemplateState::Published,
            fields: vec![
                FieldSpec::new(
                    "password",
                    TemplateFieldTarget::Value,
                    "Admin Password",
                    FieldTypeHint::Password,
                    FieldStorage::Sealed,
                )
                .required()
                .featured()
                .build(),
                FieldSpec::new(
                    "region",
                    TemplateFieldTarget::Custom,
                    "Region",
                    FieldTypeHint::Text,
                    FieldStorage::Plain,
                )
                .build(),
            ],
            aliases: vec![alias("pass", "password")],
        }
    }

    fn selector(raw: &str) -> VgSelector {
        VgSelector::parse(raw).expect("selector")
    }

    #[test]
    fn builtins_are_nine_published_validated_templates() {
        let templates = builtin_templates();
        assert_eq!(templates.len(), BUILTIN_TEMPLATE_COUNT);
        for manifest in &templates {
            validate_template_manifest(manifest).expect("built-in validates");
            assert!(manifest.is_builtin());
            assert_eq!(manifest.owner_scope_id, None);
            assert_eq!(manifest.revision, 1);
            assert_eq!(manifest.state, TemplateState::Published);
        }
        assert_eq!(
            templates[0].secret_type, "login",
            "login is the default template"
        );
        for expected in BUILTIN_SECRET_TYPES {
            assert!(templates.iter().any(|m| m.secret_type == expected));
        }
    }

    #[test]
    fn builtin_login_matches_table() {
        let login = builtin("login");
        assert_eq!(login.leaf_label, "Title");
        assert_eq!(login.value_label, "Password");
        assert_eq!(
            field(&login, "password").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&login, "password").storage, FieldStorage::Sealed);
        assert_eq!(field(&login, "password").type_hint, FieldTypeHint::Password);
        assert_eq!(
            field(&login, "username").canonical_selector(),
            CanonicalSelector::Username
        );
        assert_eq!(
            field(&login, "url").canonical_selector(),
            CanonicalSelector::Url
        );
        assert_eq!(
            field(&login, "notes").canonical_selector(),
            CanonicalSelector::Notes
        );
        for (key, hint) in [
            ("totp", FieldTypeHint::Totp),
            ("hotp", FieldTypeHint::Hotp),
            ("passkey", FieldTypeHint::Passkey),
            ("recovery_codes", FieldTypeHint::RecoveryCodes),
        ] {
            let def = field(&login, key);
            assert_eq!(def.type_hint, hint);
            assert_eq!(def.storage, FieldStorage::Sealed);
            assert_eq!(def.target, TemplateFieldTarget::Custom);
        }
        assert_eq!(login.aliases, Vec::new());
    }

    #[test]
    fn builtin_api_key_matches_table() {
        let api_key = builtin("api_key");
        assert_eq!(api_key.value_label, "Key");
        assert_eq!(api_key.fields.len(), 1);
        assert_eq!(api_key.aliases.len(), 0);
        assert_eq!(
            field(&api_key, "key").canonical_selector(),
            CanonicalSelector::Value
        );
    }

    #[test]
    fn builtin_ssh_matches_table() {
        let ssh = builtin("ssh");
        assert_eq!(ssh.leaf_label, "Title");
        assert_eq!(ssh.value_label, "Private Key");
        assert_eq!(
            field(&ssh, "private_key").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&ssh, "passphrase").type_hint, FieldTypeHint::Password);
        assert_eq!(field(&ssh, "passphrase").storage, FieldStorage::Sealed);
        let public_key = field(&ssh, "public_key");
        assert_eq!(public_key.type_hint, FieldTypeHint::SshPublicKey);
        assert_eq!(public_key.storage, FieldStorage::Plain);
        assert!(public_key.required);
        assert_eq!(field(&ssh, "host").type_hint, FieldTypeHint::Text);
        assert!(field(&ssh, "username").featured);
        assert_eq!(
            ssh.aliases,
            vec![alias("password", "passphrase")],
            "password aliases the ssh passphrase"
        );
    }

    #[test]
    fn builtin_device_matches_table() {
        let device = builtin("device");
        assert_eq!(device.leaf_label, "Host");
        assert_eq!(device.value_label, "Password");
        assert_eq!(
            field(&device, "pass").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&device, "pass").type_hint, FieldTypeHint::Password);
        assert_eq!(
            device.aliases,
            vec![alias("password", "pass"), alias("user", "username")]
        );
        for key in ["host", "ip", "operating_system"] {
            assert_eq!(field(&device, key).target, TemplateFieldTarget::Custom);
            assert_eq!(field(&device, key).storage, FieldStorage::Plain);
        }
    }

    #[test]
    fn builtin_wifi_database_and_credit_card_match_table() {
        let wifi = builtin("wifi");
        assert_eq!(wifi.leaf_label, "SSID");
        assert_eq!(
            field(&wifi, "password").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&wifi, "type").type_hint, FieldTypeHint::Text);

        let database = builtin("database");
        assert_eq!(database.leaf_label, "Title");
        assert_eq!(field(&database, "port").type_hint, FieldTypeHint::Number);
        assert!(field(&database, "username").featured);

        let card = builtin("credit_card");
        assert_eq!(card.leaf_label, "Name");
        assert_eq!(card.value_label, "Card Number");
        assert_eq!(
            field(&card, "number").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&card, "cvv").type_hint, FieldTypeHint::Secret);
        assert_eq!(field(&card, "cvv").storage, FieldStorage::Sealed);
        assert_eq!(field(&card, "exp").type_hint, FieldTypeHint::Date);
        assert_eq!(field(&card, "exp").storage, FieldStorage::Sealed);
        assert_eq!(card.aliases, vec![alias("csv", "cvv")]);
    }

    #[test]
    fn builtin_bank_account_and_ssn_match_table() {
        let bank = builtin("bank_account");
        assert_eq!(bank.leaf_label, "Name");
        assert_eq!(bank.value_label, "Account Number");
        assert_eq!(
            field(&bank, "account").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&bank, "routing").type_hint, FieldTypeHint::Number);
        assert_eq!(field(&bank, "routing").storage, FieldStorage::Plain);
        assert_eq!(field(&bank, "iban").type_hint, FieldTypeHint::Secret);
        assert_eq!(field(&bank, "iban").storage, FieldStorage::Sealed);
        assert_eq!(field(&bank, "swift").storage, FieldStorage::Plain);
        assert_eq!(field(&bank, "account_type").storage, FieldStorage::Plain);
        assert_eq!(bank.aliases, vec![alias("number", "account")]);

        let ssn = builtin("ssn");
        assert_eq!(ssn.leaf_label, "Name");
        assert_eq!(ssn.value_label, "SSN");
        assert_eq!(
            field(&ssn, "value").canonical_selector(),
            CanonicalSelector::Value
        );
        assert_eq!(field(&ssn, "dob").type_hint, FieldTypeHint::Date);
        assert_eq!(field(&ssn, "dob").storage, FieldStorage::Sealed);
        assert_eq!(ssn.aliases, vec![alias("number", "value")]);
    }

    #[test]
    fn resolve_selector_precedence_covers_every_alias() {
        let templates = builtin_templates();
        let resolve = |secret_type: &str, raw: Option<&str>| {
            let template = templates
                .iter()
                .find(|m| m.secret_type == secret_type)
                .expect("template");
            let selector = raw.map(selector);
            resolve_selector(template, selector.as_ref(), &[]).expect("resolves")
        };

        assert_eq!(resolve("login", None), CanonicalSelector::Value);
        assert_eq!(resolve("login", Some("value")), CanonicalSelector::Value);
        assert_eq!(
            resolve("login", Some("username")),
            CanonicalSelector::Username
        );
        assert_eq!(resolve("login", Some("url")), CanonicalSelector::Url);
        assert_eq!(resolve("login", Some("notes")), CanonicalSelector::Notes);
        assert_eq!(resolve("login", Some("password")), CanonicalSelector::Value);
        assert_eq!(
            resolve("ssh", Some("private_key")),
            CanonicalSelector::Value
        );
        assert_eq!(
            resolve("ssh", Some("password")),
            resolve("ssh", Some("passphrase"))
        );
        assert_eq!(
            resolve("ssh", Some("passphrase")),
            resolve("ssh", Some("passphrase"))
        );
        assert_eq!(
            resolve("device", Some("password")),
            resolve("device", Some("pass"))
        );
        assert_eq!(resolve("device", Some("user")), CanonicalSelector::Username);
        assert_eq!(resolve("wifi", Some("password")), CanonicalSelector::Value);
        assert_eq!(
            resolve("database", Some("password")),
            CanonicalSelector::Value
        );
        assert_eq!(
            resolve("credit_card", Some("number")),
            CanonicalSelector::Value
        );
        assert_eq!(
            resolve("credit_card", Some("csv")),
            CanonicalSelector::CustomField(FieldKey::parse("cvv").expect("key"))
        );
        assert_eq!(
            resolve("bank_account", Some("number")),
            CanonicalSelector::Value
        );
        assert_eq!(
            resolve("bank_account", Some("account")),
            CanonicalSelector::Value
        );
        assert_eq!(resolve("ssn", Some("number")), CanonicalSelector::Value);
        assert_eq!(
            resolve("ssh", Some("public_key")),
            CanonicalSelector::CustomField(FieldKey::parse("public_key").expect("key"))
        );
    }

    #[test]
    fn resolve_selector_handles_attachments_and_custom_fields() {
        let login = builtin("login");
        let attachment = selector("attachment:crt.pem");
        assert_eq!(
            resolve_selector(&login, Some(&attachment), &[]),
            Ok(CanonicalSelector::Attachment(
                AttachmentKey::parse("crt.pem").expect("key")
            ))
        );

        let custom = [FieldKey::parse("deploy_token").expect("key")];
        assert_eq!(
            resolve_selector(&login, Some(&selector("deploy_token")), &custom),
            Ok(CanonicalSelector::CustomField(
                FieldKey::parse("deploy_token").expect("key")
            ))
        );

        // Reserved targets beat custom field keys of the same name.
        let shadowing = [FieldKey::parse("url").expect("key")];
        assert_eq!(
            resolve_selector(&login, Some(&selector("url")), &shadowing),
            Ok(CanonicalSelector::Url)
        );
        // Template fields and aliases beat user custom fields.
        let template_shadowing = [FieldKey::parse("passphrase").expect("key")];
        let ssh = builtin("ssh");
        assert_eq!(
            resolve_selector(&ssh, Some(&selector("passphrase")), &template_shadowing),
            Ok(CanonicalSelector::CustomField(
                FieldKey::parse("passphrase").expect("key")
            ))
        );
    }

    #[test]
    fn resolve_selector_fails_closed() {
        let login = builtin("login");
        assert_eq!(
            resolve_selector(&login, Some(&selector("missing_field")), &[]),
            Err(TemplateError::UnknownSelector)
        );
        assert_eq!(
            resolve_selector(&login, Some(&selector("does_not_exist")), &[]),
            Err(TemplateError::UnknownSelector)
        );
        let broken = SecretTemplateManifest {
            aliases: vec![TemplateAlias {
                alias: FieldKey::parse("dangling").expect("key"),
                field_key: FieldKey::parse("absent").expect("key"),
            }],
            ..custom_manifest()
        };
        assert_eq!(
            validate_template_manifest(&broken),
            Err(TemplateError::AliasFieldMissing)
        );
    }

    #[test]
    fn custom_templates_use_custom_uuid_hex_identifiers() {
        let manifest = custom_manifest();
        validate_template_manifest(&manifest).expect("custom validates");
        assert!(!manifest.is_builtin());

        for secret_type in [
            format!("custom_{}", "A".repeat(32)),
            format!("custom_{}", "a".repeat(31)),
            format!("custom_{}", "a".repeat(33)),
            format!("custom-{}", "a".repeat(32)),
            "custom_".to_owned(),
            "custom_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz".to_owned(),
        ] {
            let mut broken = manifest.clone();
            broken.secret_type = secret_type.clone();
            assert_eq!(
                validate_template_manifest(&broken),
                Err(TemplateError::InvalidSecretType),
                "{secret_type:?}"
            );
        }

        let mut owned_builtin = manifest.clone();
        owned_builtin.secret_type = "login".to_owned();
        assert_eq!(
            validate_template_manifest(&owned_builtin),
            Err(TemplateError::InvalidSecretType)
        );

        let mut unowned_custom = manifest.clone();
        unowned_custom.owner_scope_id = None;
        assert_eq!(
            validate_template_manifest(&unowned_custom),
            Err(TemplateError::InvalidSecretType)
        );
    }

    #[test]
    fn manifest_rejects_mandatory_sealed_downgrade() {
        let mut manifest = custom_manifest();
        for field in &mut manifest.fields {
            if field.type_hint.must_be_sealed() {
                field.storage = FieldStorage::Plain;
            }
        }
        assert_eq!(
            validate_template_manifest(&manifest),
            Err(TemplateError::MandatorySealed)
        );

        for hint in [
            FieldTypeHint::Secret,
            FieldTypeHint::Password,
            FieldTypeHint::Totp,
            FieldTypeHint::Hotp,
            FieldTypeHint::Passkey,
            FieldTypeHint::RecoveryCodes,
        ] {
            assert!(hint.must_be_sealed(), "{hint:?}");
        }
        for hint in [
            FieldTypeHint::Text,
            FieldTypeHint::Date,
            FieldTypeHint::Number,
            FieldTypeHint::Url,
            FieldTypeHint::Email,
            FieldTypeHint::Multiline,
            FieldTypeHint::SshPublicKey,
        ] {
            assert!(!hint.must_be_sealed(), "{hint:?}");
        }
    }

    #[test]
    fn manifest_rejects_alias_and_field_collisions() {
        let mut reserved = custom_manifest();
        reserved.aliases = vec![alias("url", "password")];
        assert_eq!(
            validate_template_manifest(&reserved),
            Err(TemplateError::AliasShadowsReservedTarget)
        );

        let mut collides = custom_manifest();
        collides.aliases = vec![alias("region", "password")];
        assert_eq!(
            validate_template_manifest(&collides),
            Err(TemplateError::AliasShadowsField)
        );

        let mut duplicate_alias = custom_manifest();
        duplicate_alias.aliases = vec![alias("pass", "password"), alias("pass", "password")];
        assert_eq!(
            validate_template_manifest(&duplicate_alias),
            Err(TemplateError::DuplicateAlias)
        );

        let mut duplicate_field = custom_manifest();
        let clone = deep_clone_field(&duplicate_field.fields[0]);
        duplicate_field.fields.push(clone);
        assert_eq!(
            validate_template_manifest(&duplicate_field),
            Err(TemplateError::DuplicateFieldKey)
        );

        let mut duplicate_target = custom_manifest();
        let second_value = TemplateFieldDef {
            field_key: FieldKey::parse("second_value").expect("key"),
            ..deep_clone_field(&duplicate_target.fields[0])
        };
        duplicate_target.fields.push(second_value);
        assert_eq!(
            validate_template_manifest(&duplicate_target),
            Err(TemplateError::DuplicateFieldTarget)
        );

        let mut reserved_field = custom_manifest();
        let reserved_notes = TemplateFieldDef {
            field_key: FieldKey::parse("notes").expect("key"),
            target: TemplateFieldTarget::Custom,
            ..deep_clone_field(&reserved_field.fields[1])
        };
        reserved_field.fields.push(reserved_notes);
        assert_eq!(
            validate_template_manifest(&reserved_field),
            Err(TemplateError::ReservedFieldKey)
        );
    }

    fn deep_clone_field(field: &TemplateFieldDef) -> TemplateFieldDef {
        TemplateFieldDef {
            field_key: FieldKey::parse(field.field_key.as_str()).expect("key"),
            ..field.clone()
        }
    }

    #[test]
    fn manifest_rejects_revision_label_and_count_violations() {
        let mut revision = custom_manifest();
        revision.revision = 0;
        assert_eq!(
            validate_template_manifest(&revision),
            Err(TemplateError::InvalidRevision)
        );

        let mut label = custom_manifest();
        label.display_name = String::new();
        assert_eq!(
            validate_template_manifest(&label),
            Err(TemplateError::InvalidLabel)
        );

        let mut long_label = custom_manifest();
        long_label.leaf_label = "a".repeat(MAX_TEMPLATE_LABEL_BYTES + 1);
        assert_eq!(
            validate_template_manifest(&long_label),
            Err(TemplateError::InvalidLabel)
        );

        let mut control_label = custom_manifest();
        control_label.value_label = "bad\u{7}".to_owned();
        assert_eq!(
            validate_template_manifest(&control_label),
            Err(TemplateError::InvalidLabel)
        );

        let mut no_fields = custom_manifest();
        no_fields.fields.clear();
        assert_eq!(
            validate_template_manifest(&no_fields),
            Err(TemplateError::NoFields)
        );

        let mut too_many_aliases = custom_manifest();
        too_many_aliases.aliases = (0..=MAX_TEMPLATE_ALIASES)
            .map(|index| alias(&format!("a{index}"), "password"))
            .collect();
        assert_eq!(
            validate_template_manifest(&too_many_aliases),
            Err(TemplateError::TooManyAliases)
        );
    }

    #[test]
    fn type_hint_storage_and_target_codes_round_trip() {
        for hint in [
            FieldTypeHint::Text,
            FieldTypeHint::Secret,
            FieldTypeHint::Password,
            FieldTypeHint::Date,
            FieldTypeHint::Number,
            FieldTypeHint::Totp,
            FieldTypeHint::Hotp,
            FieldTypeHint::Url,
            FieldTypeHint::Email,
            FieldTypeHint::Multiline,
            FieldTypeHint::Passkey,
            FieldTypeHint::RecoveryCodes,
            FieldTypeHint::SshPublicKey,
        ] {
            assert_eq!(FieldTypeHint::parse(hint.as_str()), Ok(hint));
        }
        assert_eq!(
            FieldTypeHint::parse("unknown"),
            Err(TemplateError::InvalidValue)
        );
        assert_eq!(
            FieldTypeHint::Passkey.max_value_bytes(),
            MAX_FIELD_VALUE_BYTES_EXTENDED
        );
        assert_eq!(
            FieldTypeHint::RecoveryCodes.max_value_bytes(),
            MAX_FIELD_VALUE_BYTES_EXTENDED
        );
        assert_eq!(FieldTypeHint::Text.max_value_bytes(), MAX_FIELD_VALUE_BYTES);

        for storage in [FieldStorage::Plain, FieldStorage::Sealed] {
            assert_eq!(FieldStorage::parse(storage.as_str()), Ok(storage));
        }
        assert_eq!(
            FieldStorage::parse("encrypted"),
            Err(TemplateError::InvalidValue)
        );

        for target in [
            TemplateFieldTarget::Value,
            TemplateFieldTarget::Username,
            TemplateFieldTarget::Url,
            TemplateFieldTarget::Notes,
            TemplateFieldTarget::Custom,
        ] {
            assert_eq!(TemplateFieldTarget::parse(target.as_str()), Ok(target));
        }
        assert_eq!(
            TemplateFieldTarget::parse("field"),
            Err(TemplateError::InvalidValue)
        );

        for state in [TemplateState::Published, TemplateState::Retired] {
            assert_eq!(TemplateState::parse(state.as_str()), Ok(state));
        }
        assert_eq!(
            TemplateState::parse("draft"),
            Err(TemplateError::InvalidValue)
        );
    }

    #[test]
    fn date_values_require_strict_iso_calendar_dates() {
        for raw in ["2024-02-29", "1999-12-31", "2000-01-01", "9999-12-31"] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Date, raw, false),
                Ok(())
            );
        }
        for raw in [
            "2023-02-29",
            "2024-13-01",
            "2024-00-10",
            "2024-04-31",
            "2024-2-9",
            "2024-02-9",
            "0000-01-01",
            "24-02-09",
            "2024-02-09T00:00:00Z",
            " 2024-02-09",
            "",
        ] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Date, raw, false),
                Err(TemplateError::InvalidDate),
                "{raw:?}"
            );
        }
        for raw in ["2024-12", "2024-01", "1999-07"] {
            assert_eq!(validate_field_value(FieldTypeHint::Date, raw, true), Ok(()));
        }
        for raw in ["2024-13", "2024-00", "2024-1", "2024-12-01", "2024-12-1"] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Date, raw, true),
                Err(TemplateError::InvalidDate),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn number_values_are_canonical_ascii_and_keep_leading_zeros() {
        for raw in [
            "0",
            "007",
            "1234567890123456789012",
            "-42",
            "3.25",
            "-0.5",
            "00.10",
        ] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Number, raw, false),
                Ok(()),
                "{raw:?}"
            );
        }
        for raw in [
            "", "-", "+1", "1.", ".5", "1e3", "1,000", " 1", "1 ", "0x1f", "1.2.3", "--1", "١٢٣",
        ] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Number, raw, false),
                Err(TemplateError::InvalidNumber),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn email_url_otp_and_ssh_value_rules() {
        for raw in [
            "user@example.com",
            "first.last+tag@sub.example.co.uk",
            "a_b@example",
        ] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Email, raw, false),
                Ok(()),
                "{raw:?}"
            );
        }
        for raw in [
            "",
            "@example.com",
            "user@",
            "user@@example.com",
            "user@exa mple.com",
            ".user@example.com",
            "user@.example.com",
            "user@example..com",
        ] {
            assert_eq!(
                validate_field_value(FieldTypeHint::Email, raw, false),
                Err(TemplateError::InvalidValue),
                "{raw:?}"
            );
        }

        assert_eq!(
            validate_field_value(FieldTypeHint::Url, "https://example.com/login", false),
            Ok(())
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::Url, "postgres://db:5432/app", false),
            Ok(())
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::Url, "https://user@example.com/", false),
            Err(TemplateError::InvalidValue)
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::Url, "", false),
            Err(TemplateError::InvalidValue)
        );

        assert_eq!(
            validate_field_value(
                FieldTypeHint::Totp,
                "otpauth://totp/ACME?secret=JBSWY3DP",
                false
            ),
            Ok(())
        );
        assert_eq!(
            validate_field_value(
                FieldTypeHint::Totp,
                "otpauth://totp/ACME?secret=JBSWY3DP E",
                false
            ),
            Err(TemplateError::InvalidValue)
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::Hotp, "", false),
            Err(TemplateError::InvalidValue)
        );

        assert_eq!(
            validate_field_value(
                FieldTypeHint::SshPublicKey,
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host",
                false
            ),
            Ok(())
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::SshPublicKey, "", false),
            Err(TemplateError::InvalidValue)
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::SshPublicKey, "ssh-ed25519\tAAA", false),
            Err(TemplateError::InvalidValue)
        );
    }

    #[test]
    fn text_values_are_not_trimmed_but_are_byte_capped() {
        assert_eq!(
            validate_field_value(FieldTypeHint::Text, "  padded  ", false),
            Ok(())
        );
        assert_eq!(
            validate_field_value(FieldTypeHint::Multiline, "line1\nline2", false),
            Ok(())
        );
        assert_eq!(validate_field_value(FieldTypeHint::Text, "", false), Ok(()));
        assert_eq!(
            validate_field_value(
                FieldTypeHint::Text,
                &"a".repeat(MAX_FIELD_VALUE_BYTES),
                false
            ),
            Ok(())
        );
        assert_eq!(
            validate_field_value(
                FieldTypeHint::Text,
                &"a".repeat(MAX_FIELD_VALUE_BYTES + 1),
                false
            ),
            Err(TemplateError::ValueTooLarge)
        );
        assert_eq!(
            validate_field_value(
                FieldTypeHint::RecoveryCodes,
                &"a".repeat(MAX_FIELD_VALUE_BYTES_EXTENDED + 1),
                false
            ),
            Err(TemplateError::ValueTooLarge)
        );
        assert_eq!(
            validate_field_value(
                FieldTypeHint::RecoveryCodes,
                &"a".repeat(MAX_FIELD_VALUE_BYTES_EXTENDED),
                false
            ),
            Ok(())
        );
    }

    #[test]
    fn login_notes_is_sealed_and_storage_parity_is_enforced() {
        let login = builtin("login");
        assert_eq!(field(&login, "notes").storage, FieldStorage::Sealed);
        assert_eq!(field(&login, "notes").target, TemplateFieldTarget::Notes);

        // value/notes stored plain must be rejected.
        let mut plain_notes = custom_manifest();
        plain_notes.fields.push(TemplateFieldDef {
            field_key: FieldKey::parse("notes").expect("key"),
            target: TemplateFieldTarget::Notes,
            label: "Notes".to_owned(),
            type_hint: FieldTypeHint::Multiline,
            storage: FieldStorage::Plain,
            required: false,
            featured: false,
            sort_order: 20,
            value_rule: None,
        });
        assert_eq!(
            validate_template_manifest(&plain_notes),
            Err(TemplateError::MandatorySealed)
        );

        // username/url stored sealed must be rejected.
        let mut sealed_username = custom_manifest();
        sealed_username.fields.push(TemplateFieldDef {
            field_key: FieldKey::parse("username").expect("key"),
            target: TemplateFieldTarget::Username,
            label: "Username".to_owned(),
            type_hint: FieldTypeHint::Text,
            storage: FieldStorage::Sealed,
            required: false,
            featured: false,
            sort_order: 21,
            value_rule: None,
        });
        assert_eq!(
            validate_template_manifest(&sealed_username),
            Err(TemplateError::InvalidValue)
        );

        let mut sealed_url = custom_manifest();
        sealed_url.fields.push(TemplateFieldDef {
            field_key: FieldKey::parse("url").expect("key"),
            target: TemplateFieldTarget::Url,
            label: "URL".to_owned(),
            type_hint: FieldTypeHint::Url,
            storage: FieldStorage::Sealed,
            required: false,
            featured: false,
            sort_order: 22,
            value_rule: None,
        });
        assert_eq!(
            validate_template_manifest(&sealed_url),
            Err(TemplateError::InvalidValue)
        );
    }

    #[test]
    fn reserved_field_key_on_wrong_target_is_rejected() {
        // "notes" as a custom field (wrong target) is rejected.
        let mut custom_reserved = custom_manifest();
        let reserved_notes = TemplateFieldDef {
            field_key: FieldKey::parse("notes").expect("key"),
            target: TemplateFieldTarget::Custom,
            ..deep_clone_field(&custom_reserved.fields[1])
        };
        custom_reserved.fields.push(reserved_notes);
        assert_eq!(
            validate_template_manifest(&custom_reserved),
            Err(TemplateError::ReservedFieldKey)
        );

        // "username" naming a value-target field is also the wrong target.
        let mut wrong_target = custom_manifest();
        wrong_target.fields.push(TemplateFieldDef {
            field_key: FieldKey::parse("username").expect("key"),
            target: TemplateFieldTarget::Value,
            label: "Username".to_owned(),
            type_hint: FieldTypeHint::Secret,
            storage: FieldStorage::Sealed,
            required: false,
            featured: false,
            sort_order: 23,
            value_rule: None,
        });
        assert_eq!(
            validate_template_manifest(&wrong_target),
            Err(TemplateError::ReservedFieldKey)
        );

        // Exact reserved name on its own target is allowed (e.g. ssn "value").
        let ssn = builtin("ssn");
        validate_template_manifest(&ssn).expect("ssn value field validates");
        let login = builtin("login");
        validate_template_manifest(&login).expect("login reserved fields validate");
    }

    #[test]
    fn resolve_selector_rejects_unvalidated_manifest() {
        let mut broken = custom_manifest();
        broken.fields[0].storage = FieldStorage::Plain;
        assert_eq!(
            resolve_selector(&broken, Some(&selector("password")), &[]),
            Err(TemplateError::MandatorySealed)
        );
        // Validation runs at entry, before the None -> Value shortcut.
        assert_eq!(
            resolve_selector(&broken, None, &[]),
            Err(TemplateError::MandatorySealed)
        );
        // A dangling alias is likewise rejected before resolution.
        let mut dangling = custom_manifest();
        dangling.aliases = vec![TemplateAlias {
            alias: FieldKey::parse("dangling").expect("key"),
            field_key: FieldKey::parse("absent").expect("key"),
        }];
        assert_eq!(
            resolve_selector(&dangling, Some(&selector("dangling")), &[]),
            Err(TemplateError::AliasFieldMissing)
        );
        // Valid manifest keeps the Section 5 None shortcut.
        let valid = custom_manifest();
        assert_eq!(
            resolve_selector(&valid, None, &[]),
            Ok(CanonicalSelector::Value)
        );
    }

    #[test]
    fn field_value_rules_validate_exp_and_port() {
        let card = builtin("credit_card");
        let exp = field(&card, "exp");
        assert_eq!(exp.value_rule, Some(FieldValueRule::DateMonthOnly));
        assert_eq!(exp.validate_value("2028-12"), Ok(()));
        assert_eq!(exp.validate_value("2028-01"), Ok(()));
        assert_eq!(
            exp.validate_value("2028-12-01"),
            Err(TemplateError::InvalidDate)
        );
        assert_eq!(
            exp.validate_value("2028-13"),
            Err(TemplateError::InvalidDate)
        );
        assert_eq!(
            exp.validate_value("12-2028"),
            Err(TemplateError::InvalidDate)
        );
        assert_eq!(exp.validate_value(""), Err(TemplateError::InvalidDate));

        let database = builtin("database");
        let port = field(&database, "port");
        assert_eq!(
            port.value_rule,
            Some(FieldValueRule::IntegerRange {
                min: 1,
                max: 65_535
            })
        );
        assert_eq!(port.validate_value("1"), Ok(()));
        assert_eq!(port.validate_value("5432"), Ok(()));
        assert_eq!(port.validate_value("65535"), Ok(()));
        assert_eq!(port.validate_value("0"), Err(TemplateError::InvalidNumber));
        assert_eq!(
            port.validate_value("65536"),
            Err(TemplateError::InvalidNumber)
        );
        assert_eq!(port.validate_value("-1"), Err(TemplateError::InvalidNumber));
        assert_eq!(
            port.validate_value("abc"),
            Err(TemplateError::InvalidNumber)
        );
        assert_eq!(
            port.validate_value("5432.5"),
            Err(TemplateError::InvalidNumber)
        );
        assert_eq!(port.validate_value(""), Err(TemplateError::InvalidNumber));
    }

    #[test]
    fn errors_display_static_categories_only() {
        for error in [
            TemplateError::InvalidSecretType,
            TemplateError::InvalidRevision,
            TemplateError::MandatorySealed,
            TemplateError::AliasShadowsReservedTarget,
            TemplateError::UnknownSelector,
            TemplateError::InvalidDate,
            TemplateError::ValueTooLarge,
        ] {
            let rendered = error.to_string();
            assert_ne!(rendered, "");
            assert!(!rendered.contains('"'));
        }
    }
}
