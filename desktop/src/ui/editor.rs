//! Typed Create & Edit/NewVersion entry editor (`RightPaneView::NewEntry` / `NewVersion`).
//!
//! Enforces `INV-UI-01`:
//! - ZERO dummy strings pre-populated into edit buffers (uses `.placeholder(...)` only).
//! - NO manual raw path field: Group Picker + Title + read-only live derived canonical path preview.
//! - Structured KV Tag rows `[Key] [Value] [×]` + `[+ Add Tag]` (max 32).
//! - Inline `[Generate]` button next to Secret Value & Login Password opens `PasswordGenerator` modal
//!   without wiping the draft.
//! - Custom Fields (`Hidden` / `Text`), repeatable Website URLs, and `TextArea` Notes on BOTH
//!   Secrets (`CODEC_VERSION_V3`) and Logins.
//! - Login mandatory username validation + TOTP/HOTP setup + inline Passkey links.
//! - Unified Keys (`KeyUsage`, `KeyKind` filtered by FIPS, `[Generate Key…]`, `[Import Key File…]`,
//!   Passphrase Secret picker) and Certificates (`[Upload / Import Certificate…]`, auto-parsed
//!   Subject/Issuer/Serial/Dates/Fingerprint/SANs preview, Passphrase Secret picker).
//! - Validation or save errors preserve EVERY input and display an inline error banner.

use std::sync::Arc;

use super::controls::{Button, TextArea, TextInput};
use rune::{El, ScrollSpec, col, el, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, Checkbox, ControlSize, Divider, Field, Kit,
    SegmentedControl, Select, SelectAppearance, glyphs,
};
use vaelguard_client::ClientError;
use vaelguard_core::api::{
    Base64Bytes, CertMetaInputDto, CreateSecretRequestDto, KeyMetaInputDto, UpdateSecretRequestDto,
    VaultPayloadDto,
};
use vaelguard_core::{
    CertEncoding, CertificateBody, CustomField, CustomFieldKind, HotpConfig, Id, KeyBody,
    KeyBodyFormat, KeyKind as CoreKeyKind, KeyUsage, KeyVisibility, LoginBody,
    MAX_COLLECTION_ITEMS, NoteBody, PasskeyAlg, Payload, SecretBody, SecretBytes, SecretField,
    SecretText, SshKeyAlg, TotpAlg, TotpConfig, UnifiedKeyMaterial, VaultSecretKind,
    parse_rfc3339_micros, validate_tag_key, validate_tag_value,
};
use vaelguard_seal::{OtpAuthUri, OtpKind, validate_totp_alg_fips};

use crate::backend::{BackendMode, RevealedKeyFormatKind, generate_passkey_body};
use crate::state::{
    ActiveModal, CustomFieldDraft, DesktopApp, EntryEditorMode, ImportModalKind, KvFieldDraft,
    OpenDropdown, PasskeyLinkModalState, PwGenTarget, RightPaneView, TagRowDraft,
    clone_ssh_private, compatible_key_kinds, decode_base32_secret, default_key_kind_for_usage,
    key_kind_label, parse_key_kind_label,
};
use crate::ui::{heading_style, key_usage_label, kind_label, meta_row, parse_key_usage_label};

const ALL_KINDS: [(&str, VaultSecretKind); 6] = [
    ("Secret", VaultSecretKind::Secret),
    ("Login", VaultSecretKind::Login),
    ("Key", VaultSecretKind::Key),
    ("Certificate", VaultSecretKind::Certificate),
    ("Note", VaultSecretKind::Note),
    ("Passkey", VaultSecretKind::Passkey),
];

const ALL_USAGES: [(&str, KeyUsage); 6] = [
    ("SSH", KeyUsage::Ssh),
    ("age", KeyUsage::Age),
    ("TLS", KeyUsage::Tls),
    ("Signing", KeyUsage::Signing),
    ("Symmetric", KeyUsage::Symmetric),
    ("PGP", KeyUsage::Pgp),
];

pub(crate) fn build_entry_editor_panel(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let is_new_version = matches!(s.editor.mode, EntryEditorMode::NewVersion { .. });
    let fips = s.backend.has_active_fips_session();

    let heading_txt = if is_new_version {
        "Edit / New Encrypted Version"
    } else {
        "Create New Vault Entry"
    };

    let mut form = col()
        .key("entry-editor-panel")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .padding(18.0)
        .gap(12.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            row()
                .w_full()
                .center_y()
                .gap(8.0)
                .child(
                    text(heading_txt)
                        .font(heading_style())
                        .color(c.text_base)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0),
                )
                .child(
                    Badge::new(kind_label(s.editor.kind))
                        .variant(BadgeVariant::Subtle)
                        .build(k),
                ),
        );

    if s.pending_editor_nav.is_some() {
        form = form.child(
            row()
                .key("editor-dirty-confirm-banner")
                .role("alert")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.warning.border)
                .child(
                    text("You have unsaved draft changes. Discard changes and leave editor?")
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0)
                        .shrink()
                        .min_w(160.0),
                )
                .child(
                    Button::new("Keep Editing")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut DesktopApp| s.cancel_discard_editor_nav())
                        .build(k)
                        .key("editor-keep-editing-btn"),
                )
                .child(
                    Button::new("Discard & Continue")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut DesktopApp| s.confirm_discard_editor_and_navigate())
                        .build(k)
                        .key("editor-discard-continue-btn"),
                ),
        );
    }

    if let Some(ref err_msg) = s.editor.validation_error {
        form = form.child(
            row()
                .key("editor-validation-error")
                .role("alert")
                .w_full()
                .padding(10.0)
                .radius(k.radius.sm)
                .fill(c.danger.bg)
                .border(1.0, c.danger.border)
                .child(
                    text(err_msg.as_str())
                        .font(k.ty.small_medium)
                        .color(c.danger.fg)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    // 1. Entry kind selector on Create
    if !is_new_version {
        let kind_labels: Vec<&str> = ALL_KINDS.iter().map(|(lbl, _)| *lbl).collect();
        let current_kind_lbl = kind_label(s.editor.kind);
        form = form.child(
            Field::new()
                .label("Entry Kind")
                .control(
                    Select::new("editor-kind-select", &kind_labels)
                        .label("Entry Kind")
                        .current(Some(current_kind_lbl))
                        .appearance(SelectAppearance::Field)
                        .width(220.0)
                        .open(s.open_dropdown == OpenDropdown::EditorKind)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::EditorKind {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::EditorKind
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::EditorKind {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some((_, k_val)) = ALL_KINDS.iter().find(|(lbl, _)| *lbl == val)
                            {
                                s.editor.kind = *k_val;
                                s.editor.validation_error = None;
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .build(k),
        );
    }

    // 2. Hierarchical Group Picker + Title + Read-only Derived Canonical Path Preview (NO manual path!)
    let mut folder_labels: Vec<String> = vec!["(Root — No Group)".to_owned()];
    let mut folder_ids: Vec<Option<Id>> = vec![None];
    for f in s.backend.folders() {
        folder_labels.push(s.backend.folder_display_path(f.id));
        folder_ids.push(Some(f.id));
    }
    let folder_label_refs: Vec<&str> = folder_labels.iter().map(String::as_str).collect();
    let current_folder_idx = folder_ids
        .iter()
        .position(|id| *id == s.editor.folder_id)
        .unwrap_or(0);
    let current_folder_lbl = folder_labels[current_folder_idx].clone();
    let folder_labels_for_choose = folder_labels.clone();
    let folder_ids_for_choose = folder_ids.clone();

    let derived_preview = s
        .backend
        .preview_canonical_path(s.editor.folder_id, &s.editor.title_edit.text);

    form = form
        .child(
            row()
                .w_full()
                .gap(10.0)
                .flex_wrap()
                .child(
                    Field::new()
                        .label("Group")
                        .control(
                            Select::new("editor-group-select", &folder_label_refs)
                                .label("Group")
                                .current(Some(current_folder_lbl.as_str()))
                                .appearance(SelectAppearance::Field)
                                .width(240.0)
                                .open(s.open_dropdown == OpenDropdown::EditorGroup)
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.open_dropdown =
                                        if s.open_dropdown == OpenDropdown::EditorGroup {
                                            OpenDropdown::None
                                        } else {
                                            OpenDropdown::EditorGroup
                                        };
                                })
                                .on_close(|s: &mut DesktopApp| {
                                    if s.open_dropdown == OpenDropdown::EditorGroup {
                                        s.open_dropdown = OpenDropdown::None;
                                    }
                                })
                                .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                                    if let Some(pos) =
                                        folder_labels_for_choose.iter().position(|l| l == val)
                                    {
                                        s.editor.folder_id = folder_ids_for_choose[pos];
                                    }
                                    s.open_dropdown = OpenDropdown::None;
                                })
                                .build(k, overlays),
                        )
                        .build(k)
                        .w(240.0),
                )
                .child(
                    Field::new()
                        .label("Title *")
                        .control(
                            TextInput::new(&s.editor.title_edit)
                                .label("Title")
                                .placeholder("e.g. Production API Key")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.title_edit)
                                .build(k)
                                .key("entry-title-input"),
                        )
                        .build(k)
                        .w_fit()
                        .grow(1.0)
                        .shrink()
                        .min_w(160.0),
                ),
        )
        .child(
            row()
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Derived Path:")
                        .font(k.ty.small_medium)
                        .color(c.text_muted),
                )
                .child(
                    text(derived_preview)
                        .key("editor-derived-path-preview")
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .grow(1.0),
                ),
        )
        .child(
            Field::new()
                .label("Expires At (optional RFC3339)")
                .control(
                    TextInput::new(&s.editor.expires_edit)
                        .placeholder("YYYY-MM-DDTHH:MM:SSZ")
                        .width(Some(280.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.expires_edit)
                        .build(k)
                        .key("entry-expires-input"),
                )
                .build(k),
        );

    // 3. Kind-specific section
    form = match s.editor.kind {
        VaultSecretKind::Secret => build_secret_section(s, k, form),
        VaultSecretKind::Login => build_login_section(s, k, form, is_new_version, fips),
        VaultSecretKind::Key => build_key_section(s, k, form, overlays, fips),
        VaultSecretKind::Certificate => build_cert_section(s, k, form, overlays),
        VaultSecretKind::Note => form.child(
            Field::new()
                .label("Secure Note Body")
                .control(
                    TextArea::new(&s.editor.note_body_edit)
                        .label("Secure Note Body")
                        .placeholder("Write encrypted note content…")
                        .secure()
                        .rows(6)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.note_body_edit)
                        .build(k)
                        .key("editor-note-body-input"),
                )
                .build(k),
        ),
        VaultSecretKind::Passkey => build_passkey_section(s, k, form, fips),
    };

    // 4. Structured KV Tags rows
    form = form.child(build_editor_tags_section(s, k));

    // 5. Encrypted Custom Fields rows (available on Secrets, Logins, Notes, Keys, Certs)
    if s.editor.kind != VaultSecretKind::Passkey {
        form = form.child(build_editor_custom_fields_section(s, k));
    }

    // 6. Submit / Cancel buttons
    let disable_submit = s.bg_busy_label.is_some()
        || (s.backend.is_remote_mode() && s.editor.kind == VaultSecretKind::Passkey);
    let mut action_row = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .child(
            Button::new(if is_new_version {
                "Save New Version"
            } else {
                "Create Entry"
            })
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Regular)
            .disabled(disable_submit)
            .on_press(move |s: &mut DesktopApp| s.submit_entry_editor(is_new_version))
            .build(k)
            .key("submit-entry-btn"),
        )
        .child(
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut DesktopApp| {
                    let fips_now = s.backend.has_active_fips_session();
                    s.editor.reset_clean(fips_now);
                    s.pending_editor_nav = None;
                    s.switch_pane(RightPaneView::Detail);
                })
                .build(k)
                .key("cancel-entry-btn"),
        );

    if is_new_version {
        action_row = action_row.child(el().grow(1.0).a11y_hidden());
    }

    form.child(Divider::horizontal().build(k)).child(action_row)
}

fn build_secret_section(s: &DesktopApp, k: &Kit, mut form: El) -> El {
    let c = &k.c;
    let mode_idx = usize::from(s.editor.secret_is_kv);
    form = form.child(
        SegmentedControl::new(&["Opaque Secret", "KV Fields"], Some(mode_idx))
            .label("Secret Mode")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                s.editor.secret_is_kv = idx == 1;
            })
            .build(k)
            .key("secret-mode-switch"),
    );

    if !s.editor.secret_is_kv {
        form = form.child(
            Field::new()
                .label("Secret Value *")
                .control(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .child(
                            TextInput::new(&s.editor.secret_value_edit)
                                .label("Secret Value")
                                .placeholder("Enter secret value…")
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.secret_value_edit)
                                .build(k)
                                .key("entry-secret-input")
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            Button::new("Generate")
                                .icon(&glyphs::SPARKLE)
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| {
                                    s.open_pwgen_modal(PwGenTarget::EditorSecretValue);
                                })
                                .build(k)
                                .key("editor-generate-secret-btn"),
                        ),
                )
                .build(k),
        );
    } else {
        let mut kv_col = col()
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.sm)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                row()
                    .w_full()
                    .center_y()
                    .child(
                        text("KV Secret Fields")
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("+ Add KV Field")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .disabled(s.editor.secret_kv_fields.len() >= MAX_COLLECTION_ITEMS)
                            .on_press(|s: &mut DesktopApp| {
                                if s.editor.secret_kv_fields.len() < MAX_COLLECTION_ITEMS {
                                    s.editor.secret_kv_fields.push(KvFieldDraft::default());
                                }
                            })
                            .build(k)
                            .key("editor-add-kv-field-btn"),
                    ),
            );
        for idx in 0..s.editor.secret_kv_fields.len() {
            kv_col = kv_col.child(
                row()
                    .key(format!("editor-kv-row-{idx}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.editor.secret_kv_fields[idx].name)
                            .placeholder("Field name")
                            .width(Some(160.0))
                            .on_edit(move |s: &mut DesktopApp| {
                                &mut s.editor.secret_kv_fields[idx].name
                            })
                            .build(k)
                            .key(format!("editor-kv-name-{idx}")),
                    )
                    .child(
                        TextInput::new(&s.editor.secret_kv_fields[idx].value)
                            .placeholder("Field secret value")
                            .secure()
                            .width(None)
                            .on_edit(move |s: &mut DesktopApp| {
                                &mut s.editor.secret_kv_fields[idx].value
                            })
                            .build(k)
                            .key(format!("editor-kv-val-{idx}"))
                            .grow(1.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .disabled(s.editor.secret_kv_fields.len() <= 1)
                            .on_press(move |s: &mut DesktopApp| {
                                if s.editor.secret_kv_fields.len() > 1
                                    && idx < s.editor.secret_kv_fields.len()
                                {
                                    s.editor.secret_kv_fields[idx].value.replace_text("");
                                    s.editor.secret_kv_fields.remove(idx);
                                }
                            })
                            .build(k)
                            .key(format!("editor-kv-rm-{idx}")),
                    ),
            );
        }
        form = form.child(kv_col);
    }

    // Repeatable Website URLs + Notes on Secrets (CODEC_VERSION_V3)
    form = form.child(build_urls_editor(s, k, false));
    form.child(
        Field::new()
            .label("Notes (optional, stored encrypted)")
            .control(
                TextArea::new(&s.editor.secret_notes_edit)
                    .placeholder("Additional context or rotation instructions…")
                    .rows(3)
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.editor.secret_notes_edit)
                    .build(k)
                    .key("editor-secret-notes-input"),
            )
            .build(k),
    )
}

fn build_login_section(
    s: &DesktopApp,
    k: &Kit,
    mut form: El,
    is_new_version: bool,
    fips: bool,
) -> El {
    let c = &k.c;
    form = form
        .child(
            Field::new()
                .label("Username / Email *")
                .control(
                    TextInput::new(&s.editor.login_username_edit)
                        .label("Username / Email")
                        .placeholder("alice@example.com")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.login_username_edit)
                        .build(k)
                        .key("editor-login-username-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Password")
                .control(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .child(
                            TextInput::new(&s.editor.login_password_edit)
                                .label("Password")
                                .placeholder("Enter or generate password…")
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.login_password_edit)
                                .build(k)
                                .key("editor-login-password-input")
                                .grow(1.0)
                                .shrink()
                                .min_w(0.0),
                        )
                        .child(
                            Button::new("Generate")
                                .icon(&glyphs::SPARKLE)
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| {
                                    s.open_pwgen_modal(PwGenTarget::EditorLoginPassword);
                                })
                                .build(k)
                                .key("editor-generate-login-pw-btn"),
                        ),
                )
                .build(k),
        )
        .child(build_urls_editor(s, k, true))
        .child(
            Field::new()
                .label("Notes")
                .control(
                    TextArea::new(&s.editor.login_notes_edit)
                        .placeholder("Login notes…")
                        .rows(3)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.login_notes_edit)
                        .build(k)
                        .key("editor-login-notes-input"),
                )
                .build(k),
        );

    // TOTP / HOTP setup card
    let otp_type_idx = usize::from(s.editor.login_otp_is_hotp);
    let otp_input_idx = usize::from(!s.editor.login_otp_use_uri);
    let alg_idx = match s.editor.login_otp_alg {
        TotpAlg::Sha1 => 0,
        TotpAlg::Sha256 => 1,
        TotpAlg::Sha512 => 2,
    };
    let digits_idx = usize::from(s.editor.login_otp_digits == 8);

    let mut otp_card = col()
        .key("editor-otp-card")
        .w_full()
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text("One-Time Password (TOTP / HOTP)")
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    SegmentedControl::new(&["TOTP", "HOTP"], Some(otp_type_idx))
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.editor.login_otp_is_hotp = idx == 1;
                        })
                        .build(k)
                        .key("editor-otp-kind-switch"),
                )
                .child(
                    SegmentedControl::new(
                        &["otpauth:// URI", "Manual Base32"],
                        Some(otp_input_idx),
                    )
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| {
                        s.editor.login_otp_use_uri = idx == 0;
                    })
                    .build(k)
                    .key("editor-otp-mode-switch"),
                ),
        );

    if fips {
        otp_card = otp_card.child(
            text("FIPS mode: SHA-1 OTP is disallowed (SHA-256 / SHA-512 only).")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("otp-fips-disabled-notice"),
        );
    }

    if s.editor.login_otp_use_uri {
        otp_card = otp_card.child(
            TextInput::new(&s.editor.login_otp_uri_edit)
                .placeholder("otpauth://totp/...?secret=...")
                .secure()
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.editor.login_otp_uri_edit)
                .build(k)
                .key("editor-otp-uri-input"),
        );
    } else {
        otp_card = otp_card
            .child(
                TextInput::new(&s.editor.login_otp_secret_edit)
                    .placeholder("Base32 secret (e.g. JBSWY3DPEHPK3PXP)")
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.editor.login_otp_secret_edit)
                    .build(k)
                    .key("editor-otp-secret-input"),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        SegmentedControl::new(&["SHA-1", "SHA-256", "SHA-512"], Some(alg_idx))
                            .fit()
                            .on_pick(move |s: &mut DesktopApp, idx, _| {
                                let chosen = match idx {
                                    1 => TotpAlg::Sha256,
                                    2 => TotpAlg::Sha512,
                                    _ => {
                                        if fips {
                                            TotpAlg::Sha256
                                        } else {
                                            TotpAlg::Sha1
                                        }
                                    }
                                };
                                s.editor.login_otp_alg = chosen;
                            })
                            .build(k)
                            .key("editor-otp-alg-switch"),
                    )
                    .child(
                        SegmentedControl::new(&["6 digits", "8 digits"], Some(digits_idx))
                            .fit()
                            .on_pick(|s: &mut DesktopApp, idx, _| {
                                s.editor.login_otp_digits = if idx == 1 { 8 } else { 6 };
                            })
                            .build(k)
                            .key("editor-otp-digits-switch"),
                    )
                    .child(if s.editor.login_otp_is_hotp {
                        TextInput::new(&s.editor.login_otp_counter_edit)
                            .placeholder("Counter (0)")
                            .width(Some(110.0))
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.login_otp_counter_edit)
                            .build(k)
                            .key("editor-hotp-counter-input")
                    } else {
                        TextInput::new(&s.editor.login_otp_period_edit)
                            .placeholder("Period (30s)")
                            .width(Some(110.0))
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.login_otp_period_edit)
                            .build(k)
                            .key("editor-totp-period-input")
                    }),
            );
    }

    form = form.child(otp_card);

    // Inline Passkeys inside Login Editor
    if is_new_version && let Some(detail) = s.backend.selected_detail() {
        let login_id = detail.secret.id;
        let linked = s.backend.linked_login_passkey_ids(detail);
        form = form.child(
            row()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text(format!("Linked Passkeys: {}", linked.len()))
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("+ Create & Link Passkey")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.passkey_modal = PasskeyLinkModalState::default();
                            s.active_modal = ActiveModal::CreateAndLinkPasskey { login_id };
                        })
                        .build(k)
                        .key("editor-create-link-passkey-btn"),
                )
                .child(
                    Button::new("Link Existing Passkey")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.passkey_modal = PasskeyLinkModalState::default();
                            s.active_modal = ActiveModal::LinkExistingPasskey { login_id };
                        })
                        .build(k)
                        .key("editor-link-existing-passkey-btn"),
                ),
        );
    }

    form
}

fn build_urls_editor(s: &DesktopApp, k: &Kit, is_login: bool) -> El {
    let c = &k.c;
    let urls = if is_login {
        &s.editor.login_urls
    } else {
        &s.editor.secret_urls
    };

    let mut card = col()
        .key(if is_login {
            "editor-login-urls-card"
        } else {
            "editor-secret-urls-card"
        })
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text("Website URLs")
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("+ Add URL")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(urls.len() >= MAX_COLLECTION_ITEMS)
                        .on_press(move |s: &mut DesktopApp| {
                            let vec = if is_login {
                                &mut s.editor.login_urls
                            } else {
                                &mut s.editor.secret_urls
                            };
                            if vec.len() < MAX_COLLECTION_ITEMS {
                                vec.push(rune::TextEdit::new(""));
                            }
                        })
                        .build(k)
                        .key(if is_login {
                            "editor-add-login-url-btn"
                        } else {
                            "editor-add-secret-url-btn"
                        }),
                ),
        );

    if urls.is_empty() {
        card = card.child(text("No URLs added.").font(k.ty.small).color(c.text_faint));
    } else {
        for idx in 0..urls.len() {
            let edit_ref = &urls[idx];
            card = card.child(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(edit_ref)
                            .placeholder("https://app.example.com")
                            .width(None)
                            .on_edit(move |s: &mut DesktopApp| {
                                if is_login {
                                    &mut s.editor.login_urls[idx]
                                } else {
                                    &mut s.editor.secret_urls[idx]
                                }
                            })
                            .build(k)
                            .key(format!(
                                "{}-url-{idx}",
                                if is_login { "login" } else { "secret" }
                            ))
                            .grow(1.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                let vec = if is_login {
                                    &mut s.editor.login_urls
                                } else {
                                    &mut s.editor.secret_urls
                                };
                                if idx < vec.len() {
                                    vec.remove(idx);
                                }
                            })
                            .build(k)
                            .key(format!(
                                "{}-url-rm-{idx}",
                                if is_login { "login" } else { "secret" }
                            )),
                    ),
            );
        }
    }
    card
}

fn build_key_section(
    s: &DesktopApp,
    k: &Kit,
    mut form: El,
    overlays: &mut Vec<El>,
    fips: bool,
) -> El {
    let usage_labels: Vec<&str> = ALL_USAGES
        .iter()
        .filter(|(_, u)| !fips || *u != KeyUsage::Age)
        .map(|(lbl, _)| *lbl)
        .collect();
    let current_usage_lbl = key_usage_label(s.editor.key_usage);

    let compat_kinds = compatible_key_kinds(s.editor.key_usage, fips);
    let kind_labels: Vec<&str> = compat_kinds.iter().map(|kk| key_kind_label(*kk)).collect();
    let current_kind_lbl = key_kind_label(s.editor.key_kind);

    let has_local = s.backend.has_direct_local_client();
    form = form
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(
                    Field::new()
                        .label("Key Usage")
                        .control(
                            Select::new("editor-key-usage-select", &usage_labels)
                                .label("Key Usage")
                                .current(Some(current_usage_lbl))
                                .appearance(SelectAppearance::Field)
                                .width(170.0)
                                .open(s.open_dropdown == OpenDropdown::EditorKeyUsage)
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.open_dropdown =
                                        if s.open_dropdown == OpenDropdown::EditorKeyUsage {
                                            OpenDropdown::None
                                        } else {
                                            OpenDropdown::EditorKeyUsage
                                        };
                                })
                                .on_close(|s: &mut DesktopApp| {
                                    if s.open_dropdown == OpenDropdown::EditorKeyUsage {
                                        s.open_dropdown = OpenDropdown::None;
                                    }
                                })
                                .on_choose(|s: &mut DesktopApp, val: &str, _| {
                                    if let Some(u) = parse_key_usage_label(val) {
                                        let fips_now = s.backend.has_active_fips_session();
                                        s.editor.key_usage = u;
                                        s.editor.key_kind =
                                            default_key_kind_for_usage(u, fips_now);
                                    }
                                    s.open_dropdown = OpenDropdown::None;
                                })
                                .build(k, overlays),
                        )
                        .build(k)
                        .w(170.0),
                )
                .child(
                    Field::new()
                        .label("Key Type / Algorithm")
                        .control(
                            Select::new("editor-key-kind-select", &kind_labels)
                                .label("Key Type")
                                .current(Some(current_kind_lbl))
                                .appearance(SelectAppearance::Field)
                                .width(200.0)
                                .open(s.open_dropdown == OpenDropdown::EditorKeyKind)
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.open_dropdown =
                                        if s.open_dropdown == OpenDropdown::EditorKeyKind {
                                            OpenDropdown::None
                                        } else {
                                            OpenDropdown::EditorKeyKind
                                        };
                                })
                                .on_close(|s: &mut DesktopApp| {
                                    if s.open_dropdown == OpenDropdown::EditorKeyKind {
                                        s.open_dropdown = OpenDropdown::None;
                                    }
                                })
                                .on_choose(|s: &mut DesktopApp, val: &str, _| {
                                    if let Some(kk) = parse_key_kind_label(val) {
                                        s.editor.key_kind = kk;
                                    }
                                    s.open_dropdown = OpenDropdown::None;
                                })
                                .build(k, overlays),
                        )
                        .build(k)
                        .w(200.0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(
                    Button::new("Generate Key…")
                        .icon(&glyphs::SPARKLE)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.open_keygen_modal(true))
                        .build(k)
                        .key("editor-keygen-btn"),
                )
                .child(
                    Button::new("Import Key File…")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(!has_local)
                        .on_press(|s: &mut DesktopApp| {
                            s.open_import_modal(ImportModalKind::Key);
                        })
                        .build(k)
                        .key("editor-import-key-btn"),
                ),
        )
        .child(
            Field::new()
                .label("Comment (optional)")
                .control(
                    TextInput::new(&s.editor.key_comment_edit)
                        .placeholder("alice@workstation")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.key_comment_edit)
                        .build(k)
                        .key("editor-key-comment-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Key Material (leave empty to auto-generate asymmetric keypair)")
                .control(
                    TextArea::new(&s.editor.key_material_edit)
                        .placeholder("Paste PEM / OpenSSH / age / symmetric secret, or leave empty to generate…")
                        .secure()
                        .rows(4)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.key_material_edit)
                        .build(k)
                        .key("editor-key-material-input"),
                )
                .build(k),
        );

    if fips {
        form = form.child(
            text("FIPS mode active: age, Ed25519, and X25519 keys are disallowed.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .key("key-fips-disabled-notice"),
        );
    }

    form.child(build_editor_passphrase_picker(s, k, overlays, false))
}

fn build_cert_section(s: &DesktopApp, k: &Kit, mut form: El, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let has_local = s.backend.has_direct_local_client();
    form = form
        .child(
            row().w_full().gap(8.0).flex_wrap().child(
                Button::new("Upload / Import Certificate (.pem / .der / .pfx)…")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Small)
                    .disabled(!has_local)
                    .on_press(|s: &mut DesktopApp| {
                        s.open_import_modal(ImportModalKind::CertificateOrPfx);
                    })
                    .build(k)
                    .key("editor-import-cert-btn"),
            ),
        )
        .child(
            Field::new()
                .label("Certificate PEM / OpenSSH Cert")
                .control(
                    TextArea::new(&s.editor.cert_material_edit)
                        .placeholder("-----BEGIN CERTIFICATE----- … or upload above")
                        .rows(4)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.cert_material_edit)
                        .build(k)
                        .key("editor-cert-material-input"),
                )
                .build(k),
        );

    if let Some(ref fp) = s.editor.cert_fingerprint_preview {
        form = form.child(
            col()
                .key("editor-cert-parsed-preview")
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Auto-Parsed Certificate Metadata")
                        .font(k.ty.small_medium)
                        .color(c.text_base),
                )
                .child(meta_row(k, "Subject", &s.editor.cert_subject_edit.text))
                .child(meta_row(k, "Issuer", &s.editor.cert_issuer_edit.text))
                .child(meta_row(k, "Serial", &s.editor.cert_serial_edit.text))
                .child(meta_row(
                    k,
                    "Valid From",
                    &s.editor.cert_not_before_edit.text,
                ))
                .child(meta_row(
                    k,
                    "Valid Until",
                    &s.editor.cert_not_after_edit.text,
                ))
                .child(meta_row(k, "SHA-256", fp))
                .child(meta_row(
                    k,
                    "SANs",
                    &if s.editor.cert_sans_preview.is_empty() {
                        "(none)".to_owned()
                    } else {
                        s.editor.cert_sans_preview.join(", ")
                    },
                )),
        );
    }

    form.child(build_editor_passphrase_picker(s, k, overlays, true))
}

fn build_editor_passphrase_picker(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    is_cert: bool,
) -> El {
    let candidates = s.backend.passphrase_secret_candidates();
    let mut labels = vec!["(No linked passphrase secret)".to_owned()];
    let mut ids: Vec<Option<Id>> = vec![None];
    for cand in candidates {
        let title = cand.title.as_deref().unwrap_or(&cand.path);
        labels.push(format!("{title} ({})", cand.path));
        ids.push(Some(cand.id));
    }
    let current_id = if is_cert {
        s.editor.cert_passphrase_secret_id
    } else {
        s.editor.key_passphrase_secret_id
    };
    let current_idx = ids.iter().position(|id| *id == current_id).unwrap_or(0);
    let current_lbl = labels[current_idx].clone();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let dd_variant = if is_cert {
        OpenDropdown::EditorCertPassphraseSecret
    } else {
        OpenDropdown::EditorKeyPassphraseSecret
    };
    let labels_for_choose = labels.clone();
    let ids_for_choose = ids.clone();

    Field::new()
        .label("Link Passphrase Secret (optional)")
        .control(
            Select::new(
                if is_cert {
                    "editor-cert-passphrase-select"
                } else {
                    "editor-key-passphrase-select"
                },
                &label_refs,
            )
            .label("Link Passphrase Secret")
            .current(Some(current_lbl.as_str()))
            .appearance(SelectAppearance::Field)
            .width(300.0)
            .open(s.open_dropdown == dd_variant)
            .on_toggle(move |s: &mut DesktopApp| {
                s.open_dropdown = if s.open_dropdown == dd_variant {
                    OpenDropdown::None
                } else {
                    dd_variant
                };
            })
            .on_close(move |s: &mut DesktopApp| {
                if s.open_dropdown == dd_variant {
                    s.open_dropdown = OpenDropdown::None;
                }
            })
            .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                let chosen = labels_for_choose
                    .iter()
                    .position(|l| l == val)
                    .and_then(|pos| ids_for_choose[pos]);
                if is_cert {
                    s.editor.cert_passphrase_secret_id = chosen;
                } else {
                    s.editor.key_passphrase_secret_id = chosen;
                }
                s.open_dropdown = OpenDropdown::None;
            })
            .build(k, overlays),
        )
        .build(k)
}

fn build_passkey_section(s: &DesktopApp, k: &Kit, form: El, fips: bool) -> El {
    let alg_idx = if fips {
        0
    } else {
        usize::from(s.editor.passkey_alg_is_ed25519)
    };
    let alg_opts: &[&str] = if fips {
        &["ES256 (P-256)"]
    } else {
        &["ES256 (P-256)", "Ed25519"]
    };
    let mut out = form;
    if s.backend.is_remote_mode() {
        out = out.child(
            text("Passkeys require local mode and cannot be saved in remote mode.")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .key("passkey-remote-disabled-notice"),
        );
    }
    out = out
        .child(
            Field::new()
                .label("Relying Party ID (rp_id) *")
                .control(
                    TextInput::new(&s.editor.passkey_rp_id_edit)
                        .placeholder("github.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_rp_id_edit)
                        .build(k)
                        .key("editor-passkey-rp-id-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Relying Party Name")
                .control(
                    TextInput::new(&s.editor.passkey_rp_name_edit)
                        .placeholder("GitHub")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_rp_name_edit)
                        .build(k)
                        .key("editor-passkey-rp-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Account User Name *")
                .control(
                    TextInput::new(&s.editor.passkey_user_name_edit)
                        .placeholder("alice@example.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_user_name_edit)
                        .build(k)
                        .key("editor-passkey-user-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Signing Algorithm")
                .control(
                    SegmentedControl::new(alg_opts, Some(alg_idx))
                        .fit()
                        .on_pick(move |s: &mut DesktopApp, idx, _| {
                            s.editor.passkey_alg_is_ed25519 = idx == 1 && !fips;
                        })
                        .build(k)
                        .key("passkey-alg-select"),
                )
                .build(k),
        );
    if fips {
        out = out.child(
            text("FIPS mode: Ed25519 passkeys are disallowed (ES256 P-256 only).")
                .font(k.ty.small)
                .color(k.c.text_muted)
                .key("passkey-fips-disabled-notice"),
        );
    }
    out
}

fn build_editor_tags_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut card = col()
        .key("editor-tags-card")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text(format!(
                        "Structured KV Tags ({}/{})",
                        s.editor.tags.len(),
                        MAX_COLLECTION_ITEMS
                    ))
                    .font(k.ty.small_medium)
                    .color(c.text_base)
                    .grow(1.0),
                )
                .child(
                    Button::new("+ Add Tag")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(s.editor.tags.len() >= MAX_COLLECTION_ITEMS)
                        .on_press(|s: &mut DesktopApp| {
                            if s.editor.tags.len() < MAX_COLLECTION_ITEMS {
                                s.editor.tags.push(TagRowDraft::default());
                            }
                        })
                        .build(k)
                        .key("editor-add-tag-btn"),
                ),
        );

    if s.editor.tags.is_empty() {
        card = card.child(text("No tags added.").font(k.ty.small).color(c.text_faint));
    } else {
        for idx in 0..s.editor.tags.len() {
            let k_invalid = {
                let raw = s.editor.tags[idx].key.text.trim();
                !raw.is_empty() && validate_tag_key(raw).is_err()
            };
            card = card.child(
                row()
                    .key(format!("editor-tag-row-{idx}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.editor.tags[idx].key)
                            .placeholder("Key (e.g. env)")
                            .invalid(k_invalid)
                            .width(Some(150.0))
                            .on_edit(move |s: &mut DesktopApp| &mut s.editor.tags[idx].key)
                            .build(k)
                            .key(format!("editor-tag-key-{idx}")),
                    )
                    .child(
                        TextInput::new(&s.editor.tags[idx].value)
                            .placeholder("Value (e.g. prod)")
                            .width(None)
                            .on_edit(move |s: &mut DesktopApp| &mut s.editor.tags[idx].value)
                            .build(k)
                            .key(format!("editor-tag-value-{idx}"))
                            .grow(1.0),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                if idx < s.editor.tags.len() {
                                    s.editor.tags.remove(idx);
                                }
                            })
                            .build(k)
                            .key(format!("editor-tag-rm-{idx}")),
                    ),
            );
        }
    }

    card
}

fn build_editor_custom_fields_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut card = col()
        .key("editor-custom-fields-card")
        .w_full()
        .padding(10.0)
        .gap(6.0)
        .radius(k.radius.sm)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text(format!(
                        "Encrypted Custom Fields ({}/{})",
                        s.editor.custom_fields.len(),
                        MAX_COLLECTION_ITEMS
                    ))
                    .font(k.ty.small_medium)
                    .color(c.text_base)
                    .grow(1.0),
                )
                .child(
                    Button::new("+ Add Custom Field")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(s.editor.custom_fields.len() >= MAX_COLLECTION_ITEMS)
                        .on_press(|s: &mut DesktopApp| {
                            if s.editor.custom_fields.len() < MAX_COLLECTION_ITEMS {
                                s.editor.custom_fields.push(CustomFieldDraft::default());
                            }
                        })
                        .build(k)
                        .key("editor-add-custom-field-btn"),
                ),
        );

    if s.editor.custom_fields.is_empty() {
        card = card.child(
            text("No custom fields added.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    } else {
        for idx in 0..s.editor.custom_fields.len() {
            let is_hidden = s.editor.custom_fields[idx].hidden;
            let mut val_input = TextInput::new(&s.editor.custom_fields[idx].value)
                .placeholder("Value")
                .width(None)
                .on_edit(move |s: &mut DesktopApp| &mut s.editor.custom_fields[idx].value);
            if is_hidden {
                val_input = val_input.secure();
            }
            card = card.child(
                row()
                    .key(format!("editor-cf-row-{idx}"))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.editor.custom_fields[idx].name)
                            .placeholder("Field name")
                            .width(Some(140.0))
                            .on_edit(move |s: &mut DesktopApp| {
                                &mut s.editor.custom_fields[idx].name
                            })
                            .build(k)
                            .key(format!("editor-cf-name-{idx}")),
                    )
                    .child(
                        val_input
                            .build(k)
                            .key(format!("editor-cf-value-{idx}"))
                            .grow(1.0),
                    )
                    .child(
                        Checkbox::new(is_hidden)
                            .label("Hidden")
                            .on_toggle(move |s: &mut DesktopApp| {
                                if let Some(cf) = s.editor.custom_fields.get_mut(idx) {
                                    cf.hidden = !cf.hidden;
                                }
                            })
                            .build(k)
                            .key(format!("editor-cf-hidden-{idx}")),
                    )
                    .child(
                        Button::new("×")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                if idx < s.editor.custom_fields.len() {
                                    s.editor.custom_fields[idx].value.replace_text("");
                                    s.editor.custom_fields.remove(idx);
                                }
                            })
                            .build(k)
                            .key(format!("editor-cf-rm-{idx}")),
                    ),
            );
        }
    }

    card
}

impl DesktopApp {
    /// Validate & submit the typed Entry Editor (Create or NewVersion), preserving all inputs on error.
    pub fn submit_entry_editor(&mut self, is_new_version: bool) {
        self.editor.validation_error = None;

        let Some(vault_id) = self.backend.selected_vault_id() else {
            let msg = "Select or create a vault first.".to_owned();
            self.editor.validation_error = Some(msg.clone());
            self.set_error(msg);
            return;
        };

        let title = self.editor.title_edit.text.trim().to_owned();
        if title.is_empty() {
            let msg = "Entry title is required.".to_owned();
            self.editor.validation_error = Some(msg.clone());
            self.set_error(msg);
            return;
        }

        // Validate structured KV tags without modifying editor drafts
        let mut kv_tags: Vec<(String, Option<String>)> = Vec::new();
        for row_draft in &self.editor.tags {
            let tk = row_draft.key.text.trim();
            let tv = row_draft.value.text.trim();
            if tk.is_empty() && tv.is_empty() {
                continue;
            }
            if let Err(e) = validate_tag_key(tk) {
                let msg = format!("Invalid tag key '{tk}': {e}");
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
                return;
            }
            if !tv.is_empty()
                && let Err(e) = validate_tag_value(tv)
            {
                let msg = format!("Invalid tag value for '{tk}': {e}");
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
                return;
            }
            if kv_tags.iter().any(|(existing, _)| existing == tk) {
                let msg = format!("Duplicate tag key '{tk}'.");
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
                return;
            }
            kv_tags.push((tk.to_owned(), (!tv.is_empty()).then(|| tv.to_owned())));
        }
        let flat_tags: Vec<String> = kv_tags
            .iter()
            .map(|(k, v)| match v {
                Some(val) => format!("{k}={val}"),
                None => k.clone(),
            })
            .collect();

        // Validate expiry
        let exp_raw = self.editor.expires_edit.text.trim().to_owned();
        let expires_at = if exp_raw.is_empty() {
            None
        } else {
            match parse_rfc3339_micros(&exp_raw) {
                Ok(t) => Some(t),
                Err(e) => {
                    let msg = e.to_string();
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                    return;
                }
            }
        };

        // Validate Custom Fields
        let mut custom_fields: Vec<CustomField> = Vec::new();
        for cf in &self.editor.custom_fields {
            let name = cf.name.text.trim().to_owned();
            if name.is_empty() && cf.value.text.is_empty() {
                continue;
            }
            if name.is_empty() {
                let msg = "Custom field name cannot be empty when a value is entered.".to_owned();
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
                return;
            }
            if custom_fields.iter().any(|existing| existing.name == name) {
                let msg = format!("Duplicate custom field '{name}'.");
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
                return;
            }
            custom_fields.push(CustomField {
                name,
                kind: if cf.hidden {
                    CustomFieldKind::Hidden
                } else {
                    CustomFieldKind::Text
                },
                value: SecretBytes::from_slice(cf.value.text.as_bytes()),
            });
        }

        let folder_id = self.editor.folder_id;
        let kind = self.editor.kind;
        let rt = Arc::clone(&self.tokio_rt);

        // Special Create shortcut: asymmetric Key generation directly from Key Editor when key_material is blank!
        if !is_new_version
            && kind == VaultSecretKind::Key
            && self.editor.key_material_edit.text.trim().is_empty()
            && !self.editor.key_kind.is_symmetric()
        {
            let usage = self.editor.key_usage;
            let key_kind = self.editor.key_kind;
            let comment = self.editor.key_comment_edit.text.trim().to_owned();
            let pp_link = self.editor.key_passphrase_secret_id;
            match rt.block_on(self.backend.generate_and_store_key(
                vault_id,
                folder_id,
                &title,
                key_kind,
                usage,
                &comment,
                None,
                flat_tags.clone(),
                None,
            )) {
                Ok((created, _)) => {
                    if !kv_tags.is_empty() {
                        let pairs: Vec<(&str, Option<&str>)> = kv_tags
                            .iter()
                            .map(|(k, v)| (k.as_str(), v.as_deref()))
                            .collect();
                        let _ =
                            rt.block_on(self.backend.set_secret_tags(vault_id, created.id, &pairs));
                    }
                    if let Some(pp_id) = pp_link {
                        let _ = rt.block_on(self.backend.link_passphrase_secret(
                            vault_id,
                            created.id,
                            Some(pp_id),
                        ));
                    }
                    self.editor.wipe_secrets();
                    self.switch_pane(RightPaneView::Detail);
                    self.set_info(format!(
                        "Generated {} key '{}'.",
                        key_kind_label(key_kind),
                        created.path
                    ));
                }
                Err(e) => {
                    let msg = e.to_string();
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                }
            }
            return;
        }

        if self.backend.mode() == BackendMode::Local {
            let (payload, key_meta, cert_meta) =
                match self.build_local_payload_from_editor(&custom_fields) {
                    Ok(res) => res,
                    Err(msg) => {
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                        return;
                    }
                };
            let kv_pairs: Vec<(&str, Option<&str>)> = kv_tags
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_deref()))
                .collect();

            if is_new_version {
                let EntryEditorMode::NewVersion {
                    secret_id,
                    expected_row_version,
                } = self.editor.mode
                else {
                    let msg = "No active edit target.".to_owned();
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                    return;
                };
                let existing_meta = self.backend.selected_detail().map(|d| {
                    let old_exp = d
                        .secret
                        .expires_at
                        .as_deref()
                        .and_then(|ts| parse_rfc3339_micros(ts).ok());
                    (
                        d.secret.folder_id,
                        d.secret.path.clone(),
                        d.secret.title.clone().unwrap_or_default(),
                        d.secret.disabled,
                        old_exp,
                    )
                });
                let current_path = existing_meta
                    .as_ref()
                    .map(|(_, p, _, _, _)| p.clone())
                    .unwrap_or_else(|| self.backend.preview_canonical_path(folder_id, &title));
                let passphrase_link = match kind {
                    VaultSecretKind::Key => Some(self.editor.key_passphrase_secret_id),
                    VaultSecretKind::Certificate => Some(self.editor.cert_passphrase_secret_id),
                    _ => None,
                };
                match rt.block_on(self.backend.update_secret_payload(
                    vault_id,
                    secret_id,
                    folder_id,
                    &current_path,
                    Some(&title),
                    flat_tags.clone(),
                    payload,
                    key_meta.as_ref(),
                    cert_meta.as_ref(),
                    expected_row_version,
                )) {
                    Ok(updated) => {
                        let mut current_rv = updated.row_version;
                        let _ = rt
                            .block_on(self.backend.set_secret_tags(vault_id, secret_id, &kv_pairs));
                        if let Some(pp_opt) = passphrase_link {
                            let _ = rt.block_on(
                                self.backend
                                    .link_passphrase_secret(vault_id, secret_id, pp_opt),
                            );
                        }
                        if let Some((_, _, _, old_disabled, old_exp)) = existing_meta
                            && old_exp != expires_at
                            && self.backend.has_direct_local_client()
                            && let Ok(exp_updated) = rt.block_on(self.backend.set_secret_expiry(
                                vault_id,
                                secret_id,
                                old_disabled,
                                expires_at,
                                current_rv,
                            ))
                        {
                            current_rv = exp_updated;
                        }
                        if let Some((old_fid, _, old_title, _, _)) = existing_meta
                            && (old_fid != folder_id || old_title != title)
                        {
                            let _ = rt.block_on(self.backend.move_or_rename_secret(
                                vault_id, secret_id, folder_id, &title, current_rv,
                            ));
                        }
                        let fips_now = self.backend.has_active_fips_session();
                        self.editor.reset_clean(fips_now);
                        self.pending_editor_nav = None;
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Saved new version of '{}'.", updated.path));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                    }
                }
            } else {
                let derived_path = match rt.block_on(
                    self.backend
                        .derive_unique_path(vault_id, folder_id, kind, &title),
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                        return;
                    }
                };
                let passphrase_link = match kind {
                    VaultSecretKind::Key => self.editor.key_passphrase_secret_id,
                    VaultSecretKind::Certificate => self.editor.cert_passphrase_secret_id,
                    _ => None,
                };
                match rt.block_on(self.backend.create_secret_payload(
                    vault_id,
                    folder_id,
                    derived_path.as_str(),
                    Some(&title),
                    flat_tags,
                    None,
                    expires_at,
                    payload,
                    key_meta.as_ref(),
                    cert_meta.as_ref(),
                )) {
                    Ok(created) => {
                        if !kv_pairs.is_empty() {
                            let _ = rt.block_on(
                                self.backend
                                    .set_secret_tags(vault_id, created.id, &kv_pairs),
                            );
                        }
                        if let Some(pp_id) = passphrase_link {
                            let _ = rt.block_on(self.backend.link_passphrase_secret(
                                vault_id,
                                created.id,
                                Some(pp_id),
                            ));
                        }
                        let fips_now = self.backend.has_active_fips_session();
                        self.editor.reset_clean(fips_now);
                        self.pending_editor_nav = None;
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Created entry '{}'.", created.path));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                    }
                }
            }
        } else {
            let (local_payload, key_meta, cert_meta) =
                match self.build_local_payload_from_editor(&custom_fields) {
                    Ok(res) => res,
                    Err(msg) => {
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                        return;
                    }
                };
            let payload_dto = match VaultPayloadDto::from_payload(local_payload) {
                Ok(dto) => dto,
                Err(e) => {
                    let msg = e.to_string();
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                    return;
                }
            };
            let passphrase_link = match kind {
                VaultSecretKind::Key => Some(self.editor.key_passphrase_secret_id),
                VaultSecretKind::Certificate => Some(self.editor.cert_passphrase_secret_id),
                _ => None,
            };
            if is_new_version {
                let Some(detail) = self.backend.selected_detail() else {
                    return;
                };
                let (secret_id, rv, current_path) = (
                    detail.secret.id,
                    detail.secret.row_version,
                    detail.secret.path.clone(),
                );
                let req = UpdateSecretRequestDto {
                    expected_row_version: rv,
                    version_id: None,
                    path: current_path,
                    folder_id,
                    title: Some(title),
                    tags: flat_tags,
                    summary: None,
                    payload: Some(payload_dto),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta,
                    cert_meta,
                    login_index: Vec::new(),
                };
                match rt.block_on(self.backend.update_secret(vault_id, secret_id, req)) {
                    Ok(s) => {
                        if let Some(pp_opt) = passphrase_link {
                            let _ = rt.block_on(
                                self.backend
                                    .link_passphrase_secret(vault_id, secret_id, pp_opt),
                            );
                        }
                        let fips_now = self.backend.has_active_fips_session();
                        self.editor.reset_clean(fips_now);
                        self.pending_editor_nav = None;
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Saved new version of '{}'.", s.path));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                    }
                }
            } else {
                let derived_path = match rt.block_on(
                    self.backend
                        .derive_unique_path(vault_id, folder_id, kind, &title),
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                        return;
                    }
                };
                let req = CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: kind,
                    path: derived_path.as_str().to_owned(),
                    folder_id,
                    title: Some(title),
                    tags: flat_tags,
                    summary: None,
                    disabled: false,
                    expires_at: expires_at
                        .map(|ts| vaelguard_core::format_rfc3339_micros(ts).unwrap_or_default()),
                    payload: Some(payload_dto),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta,
                    cert_meta,
                    login_index: Vec::new(),
                };
                match rt.block_on(self.backend.create_secret(vault_id, req)) {
                    Ok(s) => {
                        if let Some(Some(pp_id)) = passphrase_link {
                            let _ = rt.block_on(self.backend.link_passphrase_secret(
                                vault_id,
                                s.id,
                                Some(pp_id),
                            ));
                        }
                        let fips_now = self.backend.has_active_fips_session();
                        self.editor.reset_clean(fips_now);
                        self.pending_editor_nav = None;
                        self.switch_pane(RightPaneView::Detail);
                        self.set_info(format!("Created entry '{}'.", s.path));
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        self.editor.validation_error = Some(msg.clone());
                        self.set_error(msg);
                    }
                }
            }
        }
    }

    fn parse_editor_otp(
        &self,
        fips: bool,
    ) -> Result<(Option<TotpConfig>, Option<HotpConfig>), String> {
        if self.editor.login_otp_use_uri {
            let uri_raw = self.editor.login_otp_uri_edit.text.trim();
            if uri_raw.is_empty() {
                return Ok((None, None));
            }
            let parsed = OtpAuthUri::parse_with_fips(uri_raw, fips).map_err(|e| e.to_string())?;
            return match parsed.kind {
                OtpKind::Totp => Ok((
                    Some(TotpConfig {
                        secret: parsed.secret,
                        alg: parsed.alg.into(),
                        digits: parsed.digits,
                        period_secs: parsed.period_secs.unwrap_or(30),
                    }),
                    None,
                )),
                OtpKind::Hotp => Ok((
                    None,
                    Some(HotpConfig {
                        secret: parsed.secret,
                        alg: parsed.alg.into(),
                        digits: parsed.digits,
                        counter: parsed.counter.unwrap_or(0),
                    }),
                )),
            };
        }

        let sec_raw = self.editor.login_otp_secret_edit.text.trim();
        if sec_raw.is_empty() {
            return Ok((None, None));
        }
        validate_totp_alg_fips(self.editor.login_otp_alg, fips).map_err(|e| e.to_string())?;
        let raw_bytes = decode_base32_secret(sec_raw)?;
        let secret = SecretBytes::from_slice(&raw_bytes);
        if self.editor.login_otp_is_hotp {
            let counter = self
                .editor
                .login_otp_counter_edit
                .text
                .trim()
                .parse::<u64>()
                .map_err(|_| "HOTP counter must be an integer >= 0.".to_owned())?;
            Ok((
                None,
                Some(HotpConfig {
                    secret,
                    alg: self.editor.login_otp_alg,
                    digits: self.editor.login_otp_digits,
                    counter,
                }),
            ))
        } else {
            let period_secs = self
                .editor
                .login_otp_period_edit
                .text
                .trim()
                .parse::<u16>()
                .map_err(|_| "TOTP period must be an integer between 1 and 65535.".to_owned())?;
            Ok((
                Some(TotpConfig {
                    secret,
                    alg: self.editor.login_otp_alg,
                    digits: self.editor.login_otp_digits,
                    period_secs,
                }),
                None,
            ))
        }
    }

    fn build_local_payload_from_editor(
        &self,
        custom_fields: &[CustomField],
    ) -> Result<(Payload, Option<KeyMetaInputDto>, Option<CertMetaInputDto>), String> {
        let fips = self.backend.has_active_fips_session();
        let cloned_cf: Vec<CustomField> = custom_fields
            .iter()
            .map(|cf| CustomField {
                name: cf.name.clone(),
                kind: cf.kind,
                value: SecretBytes::from_slice(cf.value.expose()),
            })
            .collect();

        match self.editor.kind {
            VaultSecretKind::Secret => {
                let urls: Vec<SecretText> = self
                    .editor
                    .secret_urls
                    .iter()
                    .map(|u| u.text.trim())
                    .filter(|u| !u.is_empty())
                    .map(SecretText::new)
                    .collect();
                let notes_txt = self.editor.secret_notes_edit.text.as_str();
                let inner = if self.editor.secret_is_kv {
                    let mut fields = Vec::new();
                    for row_draft in &self.editor.secret_kv_fields {
                        let name = row_draft.name.text.trim().to_owned();
                        if name.is_empty() {
                            return Err("KV field name cannot be empty.".to_owned());
                        }
                        fields.push(SecretField {
                            name,
                            value: SecretBytes::from_slice(row_draft.value.text.as_bytes()),
                        });
                    }
                    Payload::Secret(SecretBody::KvFields(fields))
                } else {
                    if self.editor.secret_value_edit.text.is_empty() {
                        return Err("Secret value cannot be empty.".to_owned());
                    }
                    Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                        self.editor.secret_value_edit.text.as_bytes(),
                    )))
                };

                if !cloned_cf.is_empty() || !urls.is_empty() || !notes_txt.is_empty() {
                    Ok((
                        Payload::Extended {
                            inner: Box::new(inner),
                            custom_fields: cloned_cf,
                            hotp: None,
                            urls,
                            notes: SecretBytes::from_slice(notes_txt.as_bytes()),
                        },
                        None,
                        None,
                    ))
                } else {
                    Ok((inner, None, None))
                }
            }
            VaultSecretKind::Login => {
                let username = SecretText::new(self.editor.login_username_edit.text.trim());
                if username.is_empty() {
                    return Err("Login username / email is required.".to_owned());
                }
                let password =
                    SecretBytes::from_slice(self.editor.login_password_edit.text.as_bytes());
                let urls: Vec<SecretText> = self
                    .editor
                    .login_urls
                    .iter()
                    .map(|u| u.text.trim())
                    .filter(|u| !u.is_empty())
                    .map(SecretText::new)
                    .collect();
                let notes = SecretBytes::from_slice(self.editor.login_notes_edit.text.as_bytes());
                let (totp, hotp) = self.parse_editor_otp(fips)?;
                let login = Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(username.as_bytes()),
                    password,
                    totp,
                    urls,
                    recovery_codes: self
                        .editor
                        .login_recovery_codes
                        .iter()
                        .map(|rc| SecretBytes::from_slice(rc.expose()))
                        .collect(),
                    custom_fields: cloned_cf,
                    notes,
                });
                if let Some(h) = hotp {
                    Ok((
                        Payload::Extended {
                            inner: Box::new(login),
                            custom_fields: Vec::new(),
                            hotp: Some(h),
                            urls: Vec::new(),
                            notes: SecretBytes::new(Vec::new()),
                        },
                        None,
                        None,
                    ))
                } else {
                    Ok((login, None, None))
                }
            }
            VaultSecretKind::Key => {
                self.editor
                    .key_kind
                    .validate_for_usage(self.editor.key_usage, fips)
                    .map_err(|e| e.to_string())?;
                let material_unchanged = self.editor.key_origin.is_some()
                    && self.editor.key_material_edit.text.as_str()
                        == self.editor.key_initial_material_text.as_str();
                let comment = self.editor.key_comment_edit.text.trim();
                let (visibility, format, fingerprint, public_blob) = if material_unchanged {
                    match self.editor.key_origin {
                        Some(RevealedKeyFormatKind::Unified)
                            if self.editor.key_binary_private.is_some()
                                || (self.editor.key_visibility == KeyVisibility::Public
                                    && self.editor.key_public_blob.is_some()) =>
                        {
                            (
                                self.editor.key_visibility,
                                KeyBodyFormat::Unified(UnifiedKeyMaterial {
                                    key_kind: self.editor.key_kind,
                                    public_key: self.editor.key_public_blob.clone(),
                                    private_key: self
                                        .editor
                                        .key_binary_private
                                        .as_ref()
                                        .map(|b| SecretBytes::from_slice(b.expose())),
                                    comment: comment.to_owned(),
                                }),
                                self.editor.key_fingerprint.clone(),
                                self.editor.key_public_blob.clone(),
                            )
                        }
                        Some(RevealedKeyFormatKind::SshParsed(alg))
                            if (self.editor.key_ssh_private.is_some()
                                || self.editor.key_visibility == KeyVisibility::Public)
                                && self.editor.key_public_blob.is_some() =>
                        {
                            (
                                self.editor.key_visibility,
                                KeyBodyFormat::SshParsed {
                                    alg,
                                    pub_blob: self
                                        .editor
                                        .key_public_blob
                                        .clone()
                                        .unwrap_or_default(),
                                    comment: comment.to_owned(),
                                    private: self
                                        .editor
                                        .key_ssh_private
                                        .as_ref()
                                        .map(clone_ssh_private),
                                },
                                self.editor.key_fingerprint.clone(),
                                self.editor.key_public_blob.clone(),
                            )
                        }
                        _ => {
                            if self.editor.key_material_edit.text.is_empty() {
                                return Err(
                                    "Key material is required for symmetric/imported keys (or choose an asymmetric key type with empty material to generate)."
                                        .to_owned(),
                                );
                            }
                            if self.editor.key_usage == KeyUsage::Ssh {
                                return Err(
                                    "For SSH keys, use [Generate Key…] or [Import Key File…] so SSH key components are structured cleanly."
                                        .to_owned(),
                                );
                            }
                            (
                                KeyVisibility::Private,
                                KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                                    self.editor.key_material_edit.text.as_bytes(),
                                )),
                                String::new(),
                                None,
                            )
                        }
                    }
                } else {
                    if self.editor.key_material_edit.text.is_empty() {
                        return Err(
                            "Key material is required for symmetric/imported keys (or choose an asymmetric key type with empty material to generate)."
                                .to_owned(),
                        );
                    }
                    if self.editor.key_usage == KeyUsage::Ssh {
                        return Err(
                            "For SSH keys, use [Generate Key…] or [Import Key File…] so SSH key components are structured cleanly."
                                .to_owned(),
                        );
                    }
                    (
                        KeyVisibility::Private,
                        KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                            self.editor.key_material_edit.text.as_bytes(),
                        )),
                        String::new(),
                        None,
                    )
                };
                let algorithm = match &format {
                    KeyBodyFormat::Unified(u) => u.key_kind.as_str().to_owned(),
                    _ => key_kind_label(self.editor.key_kind).to_owned(),
                };
                let km_key_kind = match &format {
                    KeyBodyFormat::Unified(u) => Some(u.key_kind),
                    KeyBodyFormat::SshParsed { alg, .. } => match alg {
                        SshKeyAlg::Ed25519 => Some(CoreKeyKind::Ed25519),
                        SshKeyAlg::EcdsaNistP256 => Some(CoreKeyKind::EcP256),
                        SshKeyAlg::Rsa => None,
                    },
                    KeyBodyFormat::GenericRaw(_) => Some(self.editor.key_kind),
                };
                let fp_or_zero = if fingerprint.is_empty() {
                    "0".repeat(64)
                } else {
                    fingerprint
                };
                let body = KeyBody {
                    key_usage: self.editor.key_usage,
                    visibility,
                    algorithm: algorithm.clone(),
                    format,
                };
                let inner = Payload::Key(body);
                let km = KeyMetaInputDto {
                    key_usage: self.editor.key_usage,
                    key_kind: km_key_kind,
                    visibility,
                    algorithm,
                    fingerprint: fp_or_zero,
                    public_blob: public_blob.map(Base64Bytes),
                    comment: (!comment.is_empty()).then(|| comment.to_owned()),
                };
                if !cloned_cf.is_empty() {
                    Ok((
                        Payload::Extended {
                            inner: Box::new(inner),
                            custom_fields: cloned_cf,
                            hotp: None,
                            urls: Vec::new(),
                            notes: SecretBytes::new(Vec::new()),
                        },
                        Some(km),
                        None,
                    ))
                } else {
                    Ok((inner, Some(km), None))
                }
            }
            VaultSecretKind::Certificate => {
                if self.editor.cert_material_edit.text.trim().is_empty() {
                    return Err("Certificate PEM, DER, or OpenSSH material is required.".to_owned());
                }
                let raw_str = self.editor.cert_material_edit.text.as_str();
                let encoding = self.editor.cert_encoding.unwrap_or_else(|| {
                    if raw_str.contains("-----BEGIN CERTIFICATE-----") {
                        CertEncoding::Pem
                    } else if raw_str.contains("cert-v01@openssh.com") {
                        CertEncoding::OpensshCert
                    } else {
                        CertEncoding::Der
                    }
                });
                let der_unchanged = encoding == CertEncoding::Der
                    && self.editor.cert_der_bytes.is_some()
                    && raw_str == self.editor.cert_initial_material_text;
                let leaf = if der_unchanged {
                    self.editor.cert_der_bytes.clone().unwrap_or_default()
                } else {
                    raw_str.as_bytes().to_vec()
                };
                let cert_meta = CertMetaInputDto {
                    encoding: Some(encoding),
                    fingerprint: None,
                    subject: self.editor.cert_subject_edit.text.trim().to_owned(),
                    issuer: self.editor.cert_issuer_edit.text.trim().to_owned(),
                    serial: self.editor.cert_serial_edit.text.trim().to_owned(),
                    not_before: self.editor.cert_not_before_edit.text.trim().to_owned(),
                    not_after: self.editor.cert_not_after_edit.text.trim().to_owned(),
                };
                let inner = Payload::Certificate(CertificateBody {
                    encoding,
                    leaf,
                    chain: self.editor.cert_chain_pems.clone(),
                });
                if !cloned_cf.is_empty() {
                    Ok((
                        Payload::Extended {
                            inner: Box::new(inner),
                            custom_fields: cloned_cf,
                            hotp: None,
                            urls: Vec::new(),
                            notes: SecretBytes::new(Vec::new()),
                        },
                        None,
                        Some(cert_meta),
                    ))
                } else {
                    Ok((inner, None, Some(cert_meta)))
                }
            }
            VaultSecretKind::Note => {
                let body_txt = self.editor.note_body_edit.text.as_str();
                if body_txt.is_empty() {
                    return Err("Note body cannot be empty.".to_owned());
                }
                Ok((
                    Payload::Note(NoteBody {
                        body: SecretBytes::from_slice(body_txt.as_bytes()),
                        tags: Vec::new(),
                        custom_fields: cloned_cf,
                    }),
                    None,
                    None,
                ))
            }
            VaultSecretKind::Passkey => {
                let rp_id = self.editor.passkey_rp_id_edit.text.trim();
                let user_name = self.editor.passkey_user_name_edit.text.trim();
                if rp_id.is_empty() || user_name.is_empty() {
                    return Err("Passkey rp_id and user_name are required.".to_owned());
                }
                let alg = if self.editor.passkey_alg_is_ed25519 {
                    PasskeyAlg::Ed25519
                } else {
                    PasskeyAlg::Es256
                };
                if fips && alg == PasskeyAlg::Ed25519 {
                    return Err(ClientError::FipsDisallowed(
                        "Ed25519 passkeys are disallowed in FIPS mode",
                    )
                    .to_string());
                }
                let rp_name = if self.editor.passkey_rp_name_edit.text.trim().is_empty() {
                    rp_id
                } else {
                    self.editor.passkey_rp_name_edit.text.trim()
                };
                let body = generate_passkey_body(rp_id, rp_name, user_name, alg)
                    .map_err(|e| e.to_string())?;
                Ok((Payload::Passkey(body), None, None))
            }
        }
    }
}
