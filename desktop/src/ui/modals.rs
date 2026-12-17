//! Non-destructive `rune_kit::Dialog` modal overlays. Opening a modal never
//! clears the entry editor draft; cancelling wipes modal secret buffers.

use std::path::PathBuf;
use std::sync::Arc;

use super::controls::{Button, TextInput, inset_well};
use super::{
    export_format_label, key_usage_label, meta_row, parse_export_format_label,
    parse_key_usage_label, secure_revealed_text,
};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    ButtonVariant, Checkbox, ControlSize, Dialog, Field, Kit, SegmentedControl, Select,
    SelectAppearance,
};
use vaelguard_client::KeyOrCertExportFormat;
use vaelguard_core::api::{MemberShareCreateDto, ParentIdPatch, UpdateGroupDto};
use vaelguard_core::{FieldTypeHint, Id, SecretText, ShareDomain};
use vaelguard_seal::{MAX_CRYPTO_FILE_BYTES, PassphraseGenConfig, PasswordGenConfig};

use crate::backend::{PasskeyAlg, read_bounded_zeroizing};
use crate::state::{
    ActiveModal, BgTaskCompletion, BgTaskOutcome, DesktopApp, DestructiveAction, ImportModalKind,
    OpenDropdown, PwGenTarget, RightPaneView, compatible_key_kinds, default_key_kind_for_usage,
    key_kind_label, parse_key_kind_label,
};

fn wrap_modal_shell(s: &DesktopApp, k: &Kit, body: El, footer: El) -> El {
    let mut shell = col().w_full().px(16.0).pb(16.0).gap(10.0).child(
        col()
            .w_full()
            .shrink()
            .min_h(0.0)
            .max_h(380.0)
            .scroll(ScrollSpec {
                stick_bottom: false,
            })
            .child(body),
    );
    if let Some(ref busy) = s.bg_busy_label {
        shell = shell.child(
            row()
                .key("modal-busy-banner")
                .role("status")
                .w_full()
                .padding(8.0)
                .radius(k.radius.sm)
                .fill(k.c.layer_02)
                .border(1.0, k.c.border_base)
                .child(
                    text(busy.as_str())
                        .font(k.ty.small_medium)
                        .color(k.c.text_base),
                ),
        );
    }
    shell.child(footer)
}

fn modal_error_banner(key: &str, msg: &str, k: &Kit) -> El {
    row()
        .key(key.to_owned())
        .role("alert")
        .w_full()
        .padding(8.0)
        .radius(k.radius.sm)
        .fill(k.c.danger.bg)
        .border(1.0, k.c.danger.border)
        .child(
            text(msg.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.danger.fg)
                .wrap()
                .w_full(),
        )
}

fn footer_row(k: &Kit, buttons: Vec<El>) -> El {
    let mut r = row().w_full().gap(8.0).flex_wrap();
    for b in buttons {
        r = r.child(b);
    }
    let _ = k;
    r
}

pub(crate) fn build_active_modal(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) {
    match &s.active_modal {
        ActiveModal::None => {}
        ActiveModal::PasswordGenerator { target } => {
            build_pwgen_dialog(s, k, overlays, *target);
        }
        ActiveModal::KeyGen { from_editor } => {
            build_keygen_dialog(s, k, overlays, *from_editor);
        }
        ActiveModal::CertKeyImport { kind } => {
            build_import_dialog(s, k, overlays, *kind);
        }
        ActiveModal::ExportKeyOrCert { secret_id, is_cert } => {
            build_export_dialog(s, k, overlays, *secret_id, *is_cert);
        }
        ActiveModal::GroupCreate { parent_id } => {
            build_group_create_dialog(s, k, overlays, *parent_id);
        }
        ActiveModal::GroupRenameMove { group_id } => {
            build_group_rename_move_dialog(s, k, overlays, *group_id);
        }
        ActiveModal::CreatePasskey => {
            build_create_passkey_dialog(s, k, overlays);
        }
        ActiveModal::MemberShareCreate => {
            build_member_share_create_dialog(s, k, overlays);
        }
        ActiveModal::MemberShareRedeem => {
            build_member_share_redeem_dialog(s, k, overlays);
        }
        ActiveModal::VersionInspect {
            secret_id,
            version_num,
        } => {
            build_version_inspect_dialog(s, k, overlays, *secret_id, *version_num);
        }
        ActiveModal::ConfirmDestructive(action) => {
            build_confirm_destructive_dialog(s, k, overlays, action.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// Password generator
// ---------------------------------------------------------------------------

fn build_pwgen_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, target: PwGenTarget) {
    let c = &k.c;
    let mode_idx = usize::from(s.gen_is_passphrase);
    let mut body = col().key("modal-pwgen-body").w_full().gap(10.0).child(
        SegmentedControl::new(&["Password", "Passphrase"], Some(mode_idx))
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                s.gen_is_passphrase = idx == 1;
                s.generate_secret_preview();
            })
            .build(k)
            .key("modal-pwgen-mode-switch"),
    );

    if !s.gen_is_passphrase {
        body = body
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Length: {} chars", s.gen_pw_length))
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = s.gen_pw_length.saturating_sub(2).max(8);
                                s.generate_secret_preview();
                            })
                            .build(k)
                            .key("modal-pwgen-len-dec"),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = (s.gen_pw_length + 2).min(128);
                                s.generate_secret_preview();
                            })
                            .build(k)
                            .key("modal-pwgen-len-inc"),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(10.0)
                    .flex_wrap()
                    .child(
                        Checkbox::new(s.gen_pw_upper)
                            .label("A-Z")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_upper = !s.gen_pw_upper;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_lower)
                            .label("a-z")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_lower = !s.gen_pw_lower;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_digits)
                            .label("0-9")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_digits = !s.gen_pw_digits;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_symbols)
                            .label("Symbols")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_symbols = !s.gen_pw_symbols;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_exclude_ambiguous)
                            .label("No Ambiguous")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_exclude_ambiguous = !s.gen_pw_exclude_ambiguous;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    ),
            );
    } else {
        body = body
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Words: {}", s.gen_phrase_words))
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = s.gen_phrase_words.saturating_sub(1).max(4);
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = (s.gen_phrase_words + 1).min(14);
                                s.generate_secret_preview();
                            })
                            .build(k),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        SegmentedControl::new(
                            &["-", "_", ".", "Space"],
                            Some(s.gen_phrase_sep_idx.min(3)),
                        )
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.gen_phrase_sep_idx = idx;
                            s.generate_secret_preview();
                        })
                        .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_phrase_capitalize)
                            .label("Capitalize")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_capitalize = !s.gen_phrase_capitalize;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_phrase_include_number)
                            .label("Include #")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_include_number = !s.gen_phrase_include_number;
                                s.generate_secret_preview();
                            })
                            .build(k),
                    ),
            );
    }

    if let Some(gen_sec) = s.backend.generated_secret() {
        body = body.child(
            col()
                .key("modal-pwgen-preview-box")
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(secure_revealed_text(
                    gen_sec.value.as_str(),
                    "Generated password",
                    k.ty.body.mono(),
                    c.text_base,
                ))
                .child(
                    text(s.backend.generated_entropy_label())
                        .font(k.ty.small)
                        .color(c.text_muted),
                ),
        );
    }

    let mut actions = row()
        .w_full()
        .gap(8.0)
        .flex_wrap()
        .child(
            Button::new("Regenerate")
                .variant(ButtonVariant::Outline)
                .on_press(|s: &mut DesktopApp| s.generate_secret_preview())
                .build(k)
                .key("modal-pwgen-regen-btn"),
        )
        .child(
            Button::new("Copy (30s)")
                .variant(ButtonVariant::Outline)
                .disabled(s.backend.generated_secret().is_none())
                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                    if let Some(val) = s.backend.generated_secret().map(|g| g.value.clone()) {
                        s.copy_secret_with_ttl(
                            tx,
                            &val,
                            "Generated secret copied to clipboard (30s).",
                        );
                    }
                })
                .build(k)
                .key("modal-pwgen-copy-btn"),
        );
    if target != PwGenTarget::Standalone {
        actions = actions.child(
            Button::new("Use Password")
                .variant(ButtonVariant::Contrast)
                .disabled(s.backend.generated_secret().is_none())
                .on_press(move |s: &mut DesktopApp| s.apply_generated_password_to_target(target))
                .build(k)
                .key("modal-pwgen-use-btn"),
        );
    }

    Dialog::new("pwgen-dialog", "Password and Passphrase Generator")
        .open(true)
        .fit()
        .description("Generate a password or passphrase.")
        .width(520.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, actions))
        .build(k, overlays);
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

fn build_keygen_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, from_editor: bool) {
    let fips = s.backend.has_active_fips_session();
    let usages: Vec<&str> = ["SSH", "age", "TLS", "Signing", "Symmetric", "PGP"]
        .into_iter()
        .filter(|u| !fips || *u != "age")
        .collect();
    let compat = compatible_key_kinds(s.keygen_modal.usage, fips);
    let kinds: Vec<&str> = compat.iter().map(|kk| key_kind_label(*kk)).collect();

    let mut modal_overlays = Vec::new();
    let mut body = col().key("modal-keygen-body").w_full().gap(10.0);
    if let Some(ref err) = s.keygen_modal.error {
        body = body.child(modal_error_banner("modal-keygen-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Key Name")
                .control(
                    TextInput::new(&s.keygen_modal.title_edit)
                        .label("Key Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.keygen_modal.title_edit)
                        .build(k)
                        .key("modal-keygen-title-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Key Usage")
                .control(
                    Select::new("modal-keygen-usage-select", &usages)
                        .label("Key Usage")
                        .current(Some(key_usage_label(s.keygen_modal.usage)))
                        .appearance(SelectAppearance::Field)
                        .width(260.0)
                        .open(s.open_dropdown == OpenDropdown::KeyGenUsage)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::KeyGenUsage {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::KeyGenUsage
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::KeyGenUsage {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(usage) = parse_key_usage_label(val) {
                                s.keygen_modal.usage = usage;
                                let fips_now = s.backend.has_active_fips_session();
                                s.keygen_modal.key_kind =
                                    default_key_kind_for_usage(usage, fips_now);
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), &mut modal_overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Key Kind")
                .control(
                    Select::new("modal-keygen-kind-select", &kinds)
                        .label("Key Kind")
                        .current(Some(key_kind_label(s.keygen_modal.key_kind)))
                        .appearance(SelectAppearance::Field)
                        .width(260.0)
                        .open(s.open_dropdown == OpenDropdown::KeyGenKind)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::KeyGenKind {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::KeyGenKind
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::KeyGenKind {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(kk) = parse_key_kind_label(val) {
                                s.keygen_modal.key_kind = kk;
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), &mut modal_overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Comment (optional)")
                .control(
                    TextInput::new(&s.keygen_modal.comment_edit)
                        .label("Comment")
                        .placeholder("alice@workstation")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.keygen_modal.comment_edit)
                        .build(k)
                        .key("modal-keygen-comment-input"),
                )
                .build(k),
        )
        .child(
            text("The generated key is stored as a top-level vault key.")
                .font(k.ty.small)
                .color(k.c.text_muted),
        );

    let footer = footer_row(
        k,
        vec![
            Button::new("Generate Key")
                .variant(ButtonVariant::Contrast)
                .disabled(s.bg_busy_label.is_some())
                .on_press(move |s: &mut DesktopApp| s.submit_keygen_modal(from_editor))
                .build(k)
                .key("modal-keygen-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .disabled(s.bg_busy_label.is_some())
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-keygen-cancel-btn"),
        ],
    );

    Dialog::new("keygen-dialog", "Generate Cryptographic Key")
        .open(true)
        .fit()
        .width(500.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
    overlays.extend(modal_overlays);
}

// ---------------------------------------------------------------------------
// Import / export
// ---------------------------------------------------------------------------

fn build_import_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, kind: ImportModalKind) {
    let is_key = kind == ImportModalKind::Key;
    let title_str = if is_key {
        "Import Key File"
    } else {
        "Import Certificate or PFX File"
    };
    let usages = ["SSH", "age", "TLS", "Signing", "Symmetric", "PGP"];

    let mut modal_overlays = Vec::new();
    let mut body = col().key("modal-import-body").w_full().gap(10.0);
    if let Some(ref err) = s.import_modal.error {
        body = body.child(modal_error_banner("modal-import-error", err, k));
    }
    body = body.child(
        Field::new()
            .label("File Path")
            .control(
                TextInput::new(&s.import_modal.file_path_edit)
                    .label("File Path")
                    .placeholder("/path/to/key.pem")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.import_modal.file_path_edit)
                    .build(k)
                    .key("modal-import-path-input"),
            )
            .build(k),
    );
    body = body.child(
        Field::new()
            .label("Entry Name")
            .control(
                TextInput::new(&s.import_modal.title_edit)
                    .label("Entry Name")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.import_modal.title_edit)
                    .build(k)
                    .key("modal-import-title-input"),
            )
            .build(k),
    );
    if is_key {
        body = body.child(
            Field::new()
                .label("Key Usage Hint")
                .control(
                    Select::new("modal-import-usage-select", &usages)
                        .label("Key Usage Hint")
                        .current(Some(key_usage_label(s.import_modal.key_usage_hint)))
                        .appearance(SelectAppearance::Field)
                        .width(260.0)
                        .open(s.open_dropdown == OpenDropdown::ImportKeyUsage)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::ImportKeyUsage {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::ImportKeyUsage
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::ImportKeyUsage {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(usage) = parse_key_usage_label(val) {
                                s.import_modal.key_usage_hint = usage;
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), &mut modal_overlays),
                )
                .build(k),
        );
    }
    body = body.child(
        Field::new()
            .label("Passphrase (if the file is encrypted)")
            .control(
                TextInput::new(&s.import_modal.passphrase_edit)
                    .label("Passphrase")
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.import_modal.passphrase_edit)
                    .build(k)
                    .key("modal-import-passphrase-input"),
            )
            .build(k),
    );
    if let Some(preview) = &s.import_modal.preview {
        let mut preview_col = col()
            .w_full()
            .gap(4.0)
            .padding(10.0)
            .radius(k.radius.sm)
            .fill(k.c.layer_02)
            .border(1.0, k.c.border_base)
            .child(
                text(format!("Detected: {}", preview.detected_format))
                    .font(k.ty.small_medium)
                    .color(k.c.text_base),
            );
        if preview.requires_passphrase {
            preview_col = preview_col.child(
                text("This file requires a passphrase.")
                    .font(k.ty.small)
                    .color(k.c.warning.fg),
            );
        }
        if let Some(meta) = &preview.cert_meta {
            preview_col = preview_col
                .child(meta_row(k, "Subject", &meta.subject))
                .child(meta_row(k, "Issuer", &meta.issuer))
                .child(meta_row(k, "Fingerprint", &meta.fingerprint));
        }
        body = body.child(preview_col.key("modal-import-preview"));
    }

    let footer = footer_row(
        k,
        vec![
            Button::new("Inspect File")
                .variant(ButtonVariant::Outline)
                .disabled(s.bg_busy_label.is_some())
                .on_press(|s: &mut DesktopApp| s.inspect_import_modal_file())
                .build(k)
                .key("modal-import-inspect-btn"),
            Button::new("Import")
                .variant(ButtonVariant::Contrast)
                .disabled(s.bg_busy_label.is_some())
                .on_press(move |s: &mut DesktopApp| s.submit_import_modal(kind))
                .build(k)
                .key("modal-import-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .disabled(s.bg_busy_label.is_some())
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-import-cancel-btn"),
        ],
    );

    Dialog::new("import-dialog", title_str)
        .open(true)
        .fit()
        .width(560.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
    overlays.extend(modal_overlays);
}

fn build_export_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    secret_id: Id,
    is_cert: bool,
) {
    let fips = s.backend.has_active_fips_session();
    let formats: Vec<KeyOrCertExportFormat> = if is_cert {
        vec![
            KeyOrCertExportFormat::CertPem,
            KeyOrCertExportFormat::CertDer,
            KeyOrCertExportFormat::Pkcs12Pfx,
            KeyOrCertExportFormat::OpenSshCertLine,
        ]
    } else {
        let mut v = vec![
            KeyOrCertExportFormat::Pkcs8EncryptedPem,
            KeyOrCertExportFormat::Pkcs8PlainPem,
            KeyOrCertExportFormat::OpenSshEncryptedPem,
            KeyOrCertExportFormat::OpenSshPlainPem,
            KeyOrCertExportFormat::OpenSshPublicLine,
            KeyOrCertExportFormat::SpkiPublicPem,
        ];
        if !fips {
            v.push(KeyOrCertExportFormat::AgeIdentity);
            v.push(KeyOrCertExportFormat::AgeRecipient);
        }
        v
    };
    let fmt_labels: Vec<&str> = formats.iter().map(|f| export_format_label(*f)).collect();

    let mut modal_overlays = Vec::new();
    let mut body = col().key("modal-export-body").w_full().gap(10.0);
    if let Some(ref err) = s.export_modal.error {
        body = body.child(modal_error_banner("modal-export-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Export Format")
                .control(
                    Select::new("modal-export-format-select", &fmt_labels)
                        .label("Export Format")
                        .current(Some(export_format_label(s.export_modal.format)))
                        .appearance(SelectAppearance::Field)
                        .width(320.0)
                        .open(s.open_dropdown == OpenDropdown::ExportFormat)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::ExportFormat {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::ExportFormat
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::ExportFormat {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(fmt) = parse_export_format_label(val) {
                                s.export_modal.format = fmt;
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), &mut modal_overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Destination File Path")
                .control(
                    TextInput::new(&s.export_modal.dest_path_edit)
                        .placeholder("/path/to/export.pem")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.export_modal.dest_path_edit)
                        .build(k)
                        .key("modal-export-dest-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Passphrase (optional)")
                .control(
                    TextInput::new(&s.export_modal.passphrase_override_edit)
                        .placeholder("Leave blank for default")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.export_modal.passphrase_override_edit)
                        .build(k)
                        .key("modal-export-passphrase-input"),
                )
                .build(k),
        );

    let footer = footer_row(
        k,
        vec![
            Button::new("Export File")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut DesktopApp| s.submit_export_modal(secret_id))
                .build(k)
                .key("modal-export-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-export-cancel-btn"),
        ],
    );

    Dialog::new(
        "export-dialog",
        if is_cert {
            "Export Certificate"
        } else {
            "Export Cryptographic Key"
        },
    )
    .open(true)
    .fit()
    .width(500.0)
    .close_disabled(s.bg_busy_label.is_some())
    .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
    .child(wrap_modal_shell(s, k, body, footer))
    .build(k, overlays);
    overlays.extend(modal_overlays);
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

fn icon_picker_row(s: &DesktopApp, k: &Kit) -> El {
    let mut row_el = row().w_full().gap(6.0).flex_wrap();
    for slug in [
        "folder", "tag", "key", "lock", "shield", "db", "server", "terminal",
    ] {
        let active = s.group_modal.icon_id == slug;
        let slug_owned = slug.to_owned();
        row_el = row_el.child(
            Button::new(slug)
                .icon(super::builtin_svg_icon(slug))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::GhostMuted
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut DesktopApp| {
                    s.group_modal.icon_id = slug_owned.clone();
                })
                .build(k)
                .key(format!("modal-group-icon-{slug}")),
        );
    }
    row_el
}

fn build_group_create_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    parent_id: Option<Id>,
) {
    let parent_label = parent_id.map_or_else(
        || "Root".to_owned(),
        |pid| {
            let path = s.backend.group_display_path(pid);
            if path.is_empty() {
                "Root".to_owned()
            } else {
                path
            }
        },
    );
    let mut body = col().w_full().gap(10.0);
    if let Some(ref err) = s.group_modal.error {
        body = body.child(modal_error_banner("modal-group-error", err, k));
    }
    body = body
        .child(meta_row(k, "Parent Group", &parent_label))
        .child(
            Field::new()
                .label("Group Name")
                .control(
                    TextInput::new(&s.group_modal.name_edit)
                        .placeholder("Production")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.name_edit)
                        .build(k)
                        .key("modal-group-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Slug (optional)")
                .control(
                    TextInput::new(&s.group_modal.slug_edit)
                        .placeholder("Defaults to the name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.slug_edit)
                        .build(k)
                        .key("modal-group-slug-input"),
                )
                .build(k),
        )
        .child(text("Icon").font(k.ty.small_medium).color(k.c.text_base))
        .child(icon_picker_row(s, k));

    let footer = footer_row(
        k,
        vec![
            Button::new("Create Group")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut DesktopApp| s.submit_group_create_modal(parent_id))
                .build(k)
                .key("modal-group-create-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-group-create-cancel-btn"),
        ],
    );

    Dialog::new("group-create-dialog", "Create Group")
        .open(true)
        .fit()
        .width(460.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
}

fn build_group_rename_move_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, group_id: Id) {
    let mut groups: Vec<_> = s
        .backend
        .groups()
        .iter()
        .filter(|g| g.id != group_id)
        .cloned()
        .collect();
    groups.sort_by_key(|g| (g.sort_order, g.id));
    let mut labels: Vec<String> = vec!["Root".to_owned()];
    labels.extend(groups.iter().map(|g| {
        if g.full_prefix.is_empty() {
            g.name.clone()
        } else {
            g.full_prefix.clone()
        }
    }));
    let current_idx = match s.group_modal.parent_id {
        Some(pid) => groups.iter().position(|g| g.id == pid).map_or(0, |i| i + 1),
        None => 0,
    };
    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let groups_for_choose = groups.clone();

    let mut modal_overlays = Vec::new();
    let mut body = col().key("modal-group-rename-body").w_full().gap(10.0);
    if let Some(ref err) = s.group_modal.error {
        body = body.child(modal_error_banner("modal-group-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Group Name")
                .control(
                    TextInput::new(&s.group_modal.name_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.name_edit)
                        .build(k)
                        .key("modal-group-rename-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Slug")
                .control(
                    TextInput::new(&s.group_modal.slug_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.slug_edit)
                        .build(k)
                        .key("modal-group-rename-slug-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Parent Group")
                .control(
                    Select::new("modal-group-parent-select", &refs)
                        .label("Parent Group")
                        .current(Some(&labels[current_idx]))
                        .appearance(SelectAppearance::Field)
                        .width(300.0)
                        .open(s.open_dropdown == OpenDropdown::GroupMoveParent)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::GroupMoveParent {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::GroupMoveParent
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::GroupMoveParent {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(move |s: &mut DesktopApp, value, _| {
                            let pos = labels.iter().position(|l| l == value).unwrap_or(0);
                            s.group_modal.parent_id =
                                pos.checked_sub(1).map(|i| groups_for_choose[i].id);
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), &mut modal_overlays),
                )
                .build(k),
        )
        .child(text("Icon").font(k.ty.small_medium).color(k.c.text_base))
        .child(icon_picker_row(s, k));

    let footer = footer_row(
        k,
        vec![
            Button::new("Save Group")
                .variant(ButtonVariant::Contrast)
                .on_press(move |s: &mut DesktopApp| s.submit_group_rename_move_modal(group_id))
                .build(k)
                .key("modal-group-rename-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-group-rename-cancel-btn"),
        ],
    );

    Dialog::new("group-rename-dialog", "Rename / Move Group")
        .open(true)
        .fit()
        .width(480.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
    overlays.extend(modal_overlays);
}

// ---------------------------------------------------------------------------
// Passkey creation
// ---------------------------------------------------------------------------

fn build_create_passkey_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) {
    let fips = s.backend.has_active_fips_session();
    let mut body = col().key("modal-passkey-body").w_full().gap(10.0);
    if let Some(ref err) = s.passkey_modal.error {
        body = body.child(modal_error_banner("modal-passkey-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Target Key (full key for the new login)")
                .control(
                    TextInput::new(&s.passkey_modal.target_key_edit)
                        .placeholder("team/service/login")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.target_key_edit)
                        .build(k)
                        .key("modal-passkey-target-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Relying Party ID (rp_id)")
                .control(
                    TextInput::new(&s.passkey_modal.rp_id_edit)
                        .placeholder("example.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.rp_id_edit)
                        .build(k)
                        .key("modal-passkey-rp-id-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Relying Party Name (rp_name)")
                .control(
                    TextInput::new(&s.passkey_modal.rp_name_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.rp_name_edit)
                        .build(k)
                        .key("modal-passkey-rp-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("User Name")
                .control(
                    TextInput::new(&s.passkey_modal.user_name_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.user_name_edit)
                        .build(k)
                        .key("modal-passkey-user-input"),
                )
                .build(k),
        )
        .child(
            Checkbox::new(s.passkey_modal.alg_is_ed25519)
                .label("Ed25519 algorithm")
                .disabled(fips)
                .on_toggle(|s: &mut DesktopApp| {
                    if !s.backend.has_active_fips_session() {
                        s.passkey_modal.alg_is_ed25519 = !s.passkey_modal.alg_is_ed25519;
                    }
                })
                .build(k)
                .key("modal-passkey-ed25519-checkbox"),
        );

    let footer = footer_row(
        k,
        vec![
            Button::new("Create Passkey Login")
                .variant(ButtonVariant::Contrast)
                .on_press(|s: &mut DesktopApp| s.submit_create_passkey())
                .build(k)
                .key("modal-passkey-submit-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-passkey-cancel-btn"),
        ],
    );

    Dialog::new("create-passkey-dialog", "Create Passkey Login")
        .open(true)
        .fit()
        .width(500.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
}

// ---------------------------------------------------------------------------
// Member share links (Remote ServerSealed only)
// ---------------------------------------------------------------------------

fn build_member_share_create_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) {
    let c = &k.c;
    let domain_idx = match s.member_share_modal.domain {
        ShareDomain::Secret => 0,
        ShareDomain::Cert => 1,
        ShareDomain::Key => 2,
    };
    // Recipient picker: a member select when members are known, falling
    // back to free-form principal ID entry only when no member list loaded.
    let recipient_field: El = if s.backend.members().is_empty() {
        Field::new()
            .label("Recipient Principal ID")
            .control(
                TextInput::new(&s.member_share_modal.recipient_principal_id_edit)
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| {
                        &mut s.member_share_modal.recipient_principal_id_edit
                    })
                    .build(k)
                    .key("modal-share-recipient-input"),
            )
            .build(k)
    } else {
        let member_ids: Vec<String> = s
            .backend
            .members()
            .iter()
            .map(|m| m.principal_id.to_string())
            .collect();
        let member_labels: Vec<String> = s
            .backend
            .members()
            .iter()
            .map(|m| {
                format!(
                    "{} [{} · {}]",
                    m.principal_id,
                    m.role.as_str(),
                    m.state.as_str()
                )
            })
            .collect();
        let refs: Vec<&str> = member_labels.iter().map(String::as_str).collect();
        let current = member_ids
            .iter()
            .position(|id| id == s.member_share_modal.recipient_principal_id_edit.text.trim())
            .map(|i| member_labels[i].as_str());
        let labels_for_choose = member_labels.clone();
        let ids_for_choose = member_ids.clone();
        Field::new()
            .label("Recipient")
            .control(
                Select::new("modal-share-recipient-select", &refs)
                    .label("Recipient")
                    .current(current)
                    .placeholder("Select a member")
                    .appearance(SelectAppearance::Field)
                    .width(320.0)
                    .open(s.open_dropdown == OpenDropdown::MemberShareDomain)
                    .on_toggle(|s: &mut DesktopApp| {
                        s.open_dropdown = if s.open_dropdown == OpenDropdown::MemberShareDomain {
                            OpenDropdown::None
                        } else {
                            OpenDropdown::MemberShareDomain
                        };
                    })
                    .on_close(|s: &mut DesktopApp| {
                        if s.open_dropdown == OpenDropdown::MemberShareDomain {
                            s.open_dropdown = OpenDropdown::None;
                        }
                    })
                    .on_choose(move |s: &mut DesktopApp, value, _| {
                        if let Some(pos) = labels_for_choose.iter().position(|l| l == value) {
                            s.member_share_modal
                                .recipient_principal_id_edit
                                .replace_text(&ids_for_choose[pos]);
                        }
                        s.open_dropdown = OpenDropdown::None;
                    })
                    .build(&inset_well(k), overlays)
                    .key("modal-share-recipient-select"),
            )
            .build(k)
    };
    let mut body = col().key("modal-member-share-body").w_full().gap(10.0);
    if let Some(ref err) = s.member_share_modal.error {
        body = body.child(modal_error_banner("modal-member-share-error", err, k));
    }
    body = body
        .child(
            text("Expiring share links are available for remote Server-encrypted vaults. The token is shown once.")
                .font(k.ty.small)
                .color(c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(recipient_field)
        .child(
            SegmentedControl::new(&["Secret", "Certificate", "Key"], Some(domain_idx))
                .label("Share domain")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.member_share_modal.domain = match idx {
                        1 => ShareDomain::Cert,
                        2 => ShareDomain::Key,
                        _ => ShareDomain::Secret,
                    };
                })
                .build(k)
                .key("modal-share-domain-switch"),
        )
        .child(
            Field::new()
                .label("Item ID")
                .control(
                    TextInput::new(&s.member_share_modal.item_id_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.item_id_edit)
                        .build(k)
                        .key("modal-share-item-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Vault ID (blank = selected vault)")
                .control(
                    TextInput::new(&s.member_share_modal.vault_id_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.vault_id_edit)
                        .build(k)
                        .key("modal-share-vault-input"),
                )
                .build(k),
        )
        ;
    // Cert/key shares have a single fixed projection (`leaf`/`public_blob`,
    // resolved on submit), so the free-form projection input is secret-only.
    if s.member_share_modal.domain == ShareDomain::Secret {
        body = body.child(
            Field::new()
                .label("Projection (comma-separated, default value)")
                .control(
                    TextInput::new(&s.member_share_modal.projection_edit)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.projection_edit)
                        .build(k)
                        .key("modal-share-projection-input"),
                )
                .build(k),
        );
    }
    body = body.child(
        row()
            .w_full()
            .gap(8.0)
            .child(
                TextInput::new(&s.member_share_modal.ttl_secs_edit)
                    .label("TTL seconds (optional)")
                    .placeholder("TTL secs")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.ttl_secs_edit)
                    .build(k)
                    .key("modal-share-ttl-input")
                    .grow(1.0)
                    .shrink(),
            )
            .child(
                TextInput::new(&s.member_share_modal.max_views_edit)
                    .label("Max views (optional)")
                    .placeholder("Max views")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.max_views_edit)
                    .build(k)
                    .key("modal-share-maxviews-input")
                    .grow(1.0)
                    .shrink(),
            ),
    );

    if let Some(token) = s.backend.last_member_share_token() {
        body = body.child(
            col()
                .key("modal-share-token-box")
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    text("Share token (shown once — copy it now)")
                        .font(k.ty.small_medium)
                        .color(c.text_base),
                )
                .child(secure_revealed_text(
                    token.token.as_str(),
                    "Member share token",
                    k.ty.small.mono(),
                    c.text_base,
                ))
                .child(meta_row(k, "Expires", &token.expires_at))
                .child(
                    row()
                        .gap(8.0)
                        .flex_wrap()
                        .child(
                            Button::new("Copy Token (30s)")
                                .variant(ButtonVariant::Outline)
                                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                    if let Some(t) =
                                        s.backend.last_member_share_token().map(|t| t.token.clone())
                                    {
                                        s.copy_secret_with_ttl(
                                            tx,
                                            &t,
                                            "Share token copied to clipboard (30s).",
                                        );
                                    }
                                })
                                .build(k)
                                .key("modal-share-copy-token-btn"),
                        )
                        .child(
                            Button::new("Wipe and Close")
                                .variant(ButtonVariant::Danger)
                                .on_press(|s: &mut DesktopApp| {
                                    s.backend.clear_member_share_token();
                                    s.dismiss_active_modal();
                                })
                                .build(k)
                                .key("modal-share-wipe-token-btn"),
                        ),
                ),
        );
    }

    let footer = footer_row(
        k,
        vec![
            Button::new("Create Share Link")
                .variant(ButtonVariant::Contrast)
                .on_press(|s: &mut DesktopApp| s.submit_member_share_create())
                .build(k)
                .key("modal-share-create-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-share-cancel-btn"),
        ],
    );

    Dialog::new("member-share-create-dialog", "Create Expiring Share Link")
        .open(true)
        .fit()
        .width(540.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
}

fn build_member_share_redeem_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) {
    let c = &k.c;
    let mut body = col()
        .key("modal-member-share-redeem-body")
        .w_full()
        .gap(10.0);
    if let Some(ref err) = s.member_share_modal.error {
        body = body.child(modal_error_banner("modal-member-share-error", err, k));
    }
    body = body.child(
        Field::new()
            .label("Share Token")
            .control(
                TextInput::new(&s.member_share_modal.token_edit)
                    .label("Share Token")
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.member_share_modal.token_edit)
                    .build(k)
                    .key("modal-share-redeem-token-input"),
            )
            .build(k),
    );
    if let Some(redeemed) = s.backend.redeemed_member_share() {
        let mut result = col()
            .w_full()
            .gap(6.0)
            .padding(10.0)
            .radius(k.radius.sm)
            .fill(c.layer_02)
            .border(1.0, c.border_base)
            .child(
                text("Redeemed Share")
                    .font(k.ty.small_medium)
                    .color(c.text_base),
            )
            .child(meta_row(k, "Item ID", &redeemed.item_id.to_string()))
            .child(meta_row(k, "Domain", redeemed.domain.as_str()))
            .child(meta_row(k, "Vault ID", &redeemed.vault_id.to_string()));
        if let Some(value) = &redeemed.value {
            match std::str::from_utf8(value.as_secret().expose()) {
                Ok(value_text) => {
                    result = result.child(secure_revealed_text(
                        value_text,
                        "Shared value",
                        k.ty.body.mono(),
                        c.text_base,
                    ));
                }
                Err(_) => {
                    result = result.child(
                        text(format!("Binary value ({} bytes)", value.as_secret().len()))
                            .font(k.ty.small.mono())
                            .color(c.text_muted),
                    );
                }
            }
        }
        if let Some(leaf) = &redeemed.leaf {
            match std::str::from_utf8(&leaf.0) {
                Ok(leaf_str) => {
                    result = result.child(
                        text(leaf_str.to_owned())
                            .font(k.ty.small.mono())
                            .color(c.text_base)
                            .wrap()
                            .w_full(),
                    );
                }
                Err(_) => {
                    result = result.child(
                        text(format!("Certificate ({} bytes)", leaf.0.len()))
                            .font(k.ty.small.mono())
                            .color(c.text_muted),
                    );
                }
            }
        }
        for field in &redeemed.fields {
            let Some(value) = &field.value else {
                continue;
            };
            let field_label = field.label.clone().unwrap_or_else(|| field.name.clone());
            result = result.child(
                text(field_label)
                    .font(k.ty.small_medium)
                    .color(c.text_muted),
            );
            if field.type_hint == FieldTypeHint::Passkey || field.name == "passkey" {
                result = result.child(
                    text("[passkey credential \u{2014} redacted]")
                        .font(k.ty.small.mono())
                        .color(c.text_muted),
                );
            } else {
                result = result.child(secure_revealed_text(
                    value.as_secret().as_str(),
                    &field.name,
                    k.ty.small.mono(),
                    c.text_base,
                ));
            }
        }
        if let Some(public_blob) = &redeemed.public_blob {
            result = result.child(
                text("Public Key")
                    .font(k.ty.small_medium)
                    .color(c.text_muted),
            );
            match std::str::from_utf8(&public_blob.0) {
                Ok(blob_str) => {
                    result = result.child(
                        text(blob_str.to_owned())
                            .font(k.ty.small.mono())
                            .color(c.text_base)
                            .wrap()
                            .w_full(),
                    );
                }
                Err(_) => {
                    result = result.child(
                        text(format!("Public key ({} bytes)", public_blob.0.len()))
                            .font(k.ty.small.mono())
                            .color(c.text_muted),
                    );
                }
            }
        }
        result = result.child(
            row().gap(8.0).flex_wrap().child(
                Button::new("Copy (30s)")
                    .variant(ButtonVariant::Outline)
                    .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                        let copyable = s.backend.redeemed_member_share().and_then(|r| {
                            if let Some(value) = &r.value {
                                SecretText::from_utf8(value.as_secret().expose()).ok()
                            } else if let Some(field) = r.fields.iter().find(|f| {
                                f.value.is_some() && f.type_hint != FieldTypeHint::Passkey
                            }) {
                                field.value.as_ref().map(|v| v.as_secret().clone())
                            } else if let Some(leaf) = &r.leaf {
                                SecretText::from_utf8(&leaf.0).ok()
                            } else if let Some(public_blob) = &r.public_blob {
                                SecretText::from_utf8(&public_blob.0).ok()
                            } else {
                                None
                            }
                        });
                        match copyable {
                            Some(sec) => s.copy_secret_with_ttl(
                                tx,
                                &sec,
                                "Redeemed share copied to clipboard (30s).",
                            ),
                            None => s.set_info("Nothing copyable in the redeemed share."),
                        }
                    })
                    .build(k)
                    .key("modal-share-redeemed-copy-btn"),
            ),
        );
        body = body.child(result.key("modal-share-redeemed-box"));
    }

    let footer = footer_row(
        k,
        vec![
            Button::new("Redeem Token")
                .variant(ButtonVariant::Contrast)
                .on_press(|s: &mut DesktopApp| s.submit_member_share_redeem())
                .build(k)
                .key("modal-share-redeem-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-share-redeem-cancel-btn"),
        ],
    );

    Dialog::new("member-share-redeem-dialog", "Redeem Share Link")
        .open(true)
        .fit()
        .width(540.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
}

// ---------------------------------------------------------------------------
// Version inspect & destructive confirm
// ---------------------------------------------------------------------------

fn build_version_inspect_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    secret_id: Id,
    version_num: u64,
) {
    let c = &k.c;
    let inspected = s
        .backend
        .inspected_version()
        .filter(|r| r.secret_id == secret_id && r.version_num == version_num);

    let mut body = col().key("modal-version-inspect-body").w_full().gap(10.0);
    let mut footer = row().w_full().gap(8.0).flex_wrap();
    if let Some(rev) = inspected {
        body = body.child(
            col()
                .w_full()
                .padding(10.0)
                .gap(6.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.warning.border)
                .child(secure_revealed_text(
                    rev.as_display_text(),
                    &format!("Historical v{version_num} payload"),
                    k.ty.small.mono(),
                    c.text_base,
                )),
        );
        footer = footer
            .child(
                Button::new("Copy (30s)")
                    .variant(ButtonVariant::Outline)
                    .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                        if let Some(sec) = s
                            .backend
                            .inspected_version()
                            .and_then(|r| r.primary_secret_text())
                        {
                            s.copy_secret_with_ttl(
                                tx,
                                &sec,
                                &format!("Copied v{version_num} to clipboard (30s)."),
                            );
                        }
                    })
                    .build(k)
                    .key("modal-version-copy-btn"),
            )
            .child(
                Button::new("Restore as New Version")
                    .variant(ButtonVariant::Contrast)
                    .on_press(move |s: &mut DesktopApp| {
                        s.active_modal =
                            ActiveModal::ConfirmDestructive(DestructiveAction::RestoreVersion {
                                secret_id,
                                version_num,
                                label: format!("v{version_num}"),
                            });
                    })
                    .build(k)
                    .key("modal-version-restore-btn"),
            );
    } else {
        body = body.child(
            text("Historical version buffer is empty.")
                .font(k.ty.small)
                .color(c.text_muted),
        );
    }

    Dialog::new(
        "version-inspect-dialog",
        format!("Inspect Historical Version v{version_num} (Read-Only)"),
    )
    .open(true)
    .fit()
    .width(540.0)
    .close_disabled(s.bg_busy_label.is_some())
    .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
    .child(wrap_modal_shell(s, k, body, footer))
    .build(k, overlays);
}

fn build_confirm_destructive_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    action: DestructiveAction,
) {
    let c = &k.c;
    let (title, prompt, confirm_label) = match &action {
        DestructiveAction::RevokeKey { label, .. } => (
            "Confirm Key Revocation",
            format!(
                "Permanently revoke key '{label}'? Revoked keys cannot be un-revoked, and private reveals and exports will be blocked."
            ),
            "Confirm Revoke",
        ),
        DestructiveAction::TrashSecret { label, .. } => (
            "Confirm Move Entry to Trash",
            format!("Move entry '{label}' to trash?"),
            "Confirm Trash",
        ),
        DestructiveAction::TrashGroup { label, .. } => (
            "Confirm Delete Group",
            format!("Delete empty group '{label}'?"),
            "Confirm Delete Group",
        ),
        DestructiveAction::DeleteCert { label, .. } => (
            "Confirm Move Certificate to Trash",
            format!("Move certificate '{label}' to trash?"),
            "Confirm Trash Certificate",
        ),
        DestructiveAction::DeleteKey { label, .. } => (
            "Confirm Move Key to Trash",
            format!("Move key '{label}' to trash?"),
            "Confirm Trash Key",
        ),
        DestructiveAction::DeleteAttachment { label, .. } => (
            "Confirm Delete Attachment",
            format!("Permanently delete attachment '{label}'? This cannot be undone."),
            "Confirm Delete Attachment",
        ),
        DestructiveAction::RestoreVersion {
            label, version_num, ..
        } => (
            "Confirm Restore Version",
            format!(
                "Restore '{label}' (v{version_num}) as a new current version? The current version is kept in history."
            ),
            "Confirm Restore",
        ),
        DestructiveAction::RevokeMemberShare { label, .. } => (
            "Confirm Revoke Share Link",
            format!(
                "Revoke share link '{label}'? Anyone holding the link will no longer be able to redeem it."
            ),
            "Confirm Revoke Share Link",
        ),
        DestructiveAction::RevokeAgentPolicy { label, .. } => (
            "Confirm Revoke Agent Policy",
            format!(
                "Revoke agent policy '{label}'? Tokens issued under it will stop matching this policy."
            ),
            "Confirm Revoke Policy",
        ),
        DestructiveAction::RevokeAgentToken { label, .. } => (
            "Confirm Revoke Agent Token",
            format!("Revoke agent token '{label}'? It can no longer be used."),
            "Confirm Revoke Token",
        ),
        DestructiveAction::RevokeApiKey { label, .. } => (
            "Confirm Revoke API Key",
            format!("Revoke API key '{label}'? Clients using it will be refused."),
            "Confirm Revoke API Key",
        ),
        DestructiveAction::RevokeUnlockSlot { label, .. } => (
            "Confirm Revoke Unlock Slot",
            format!("Revoke unlock slot '{label}'? It will no longer unlock this database."),
            "Confirm Revoke Slot",
        ),
        DestructiveAction::DeleteVault { label, .. } => (
            "Confirm Delete Vault",
            format!("Delete vault '{label}'? Its entries move to trash."),
            "Confirm Delete Vault",
        ),
    };

    let body = col().w_full().gap(8.0).child(
        text(prompt)
            .font(k.ty.ui)
            .color(c.text_base)
            .wrap()
            .w_full(),
    );
    let confirm_action = action.clone();
    let footer = footer_row(
        k,
        vec![
            Button::new(confirm_label)
                .variant(ButtonVariant::Danger)
                .on_press(move |s: &mut DesktopApp| {
                    s.execute_destructive_action(confirm_action.clone())
                })
                .build(k)
                .key("modal-confirm-destructive-btn"),
            Button::new("Cancel")
                .variant(ButtonVariant::Outline)
                .on_press(|s: &mut DesktopApp| s.dismiss_active_modal())
                .build(k)
                .key("modal-cancel-destructive-btn"),
        ],
    );

    Dialog::new("confirm-destructive", title)
        .open(true)
        .fit()
        .width(440.0)
        .close_disabled(s.bg_busy_label.is_some())
        .on_close(|s: &mut DesktopApp| s.dismiss_active_modal())
        .child(wrap_modal_shell(s, k, body, footer))
        .build(k, overlays);
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

impl DesktopApp {
    pub(crate) fn generate_secret_preview(&mut self) {
        let res = if self.gen_is_passphrase {
            let sep = match self.gen_phrase_sep_idx {
                1 => '_',
                2 => '.',
                3 => ' ',
                _ => '-',
            };
            self.backend.generate_passphrase(&PassphraseGenConfig {
                words: self.gen_phrase_words,
                separator: sep,
                capitalize: self.gen_phrase_capitalize,
                include_number: self.gen_phrase_include_number,
            })
        } else {
            self.backend.generate_password(&PasswordGenConfig {
                length: self.gen_pw_length,
                upper: self.gen_pw_upper,
                lower: self.gen_pw_lower,
                digits: self.gen_pw_digits,
                symbols: self.gen_pw_symbols,
                exclude_ambiguous: self.gen_pw_exclude_ambiguous,
            })
        };
        if let Err(e) = res {
            self.set_error(e);
        }
    }

    pub(crate) fn apply_generated_password_to_target(&mut self, target: PwGenTarget) {
        let Some(gen_sec) = self.backend.generated_secret().map(|g| g.value.clone()) else {
            return;
        };
        match target {
            PwGenTarget::EditorValue => {
                self.editor.value_edit.replace_text(gen_sec.as_str());
            }
            PwGenTarget::EditorNotes => {
                self.editor.notes_edit.replace_text(gen_sec.as_str());
            }
            PwGenTarget::Standalone => {}
        }
        self.backend.clear_generated_secret();
        self.active_modal = ActiveModal::None;
        self.set_info("Inserted generated password without modifying other draft fields.");
    }

    pub(crate) fn execute_destructive_action(&mut self, action: DestructiveAction) {
        self.active_modal = ActiveModal::None;
        let rt = Arc::clone(&self.tokio_rt);
        match action {
            DestructiveAction::RevokeKey { key_id, .. } => {
                match rt.block_on(self.backend.revoke_key(key_id)) {
                    Ok(()) => {
                        if self.selected_key_id == Some(key_id) {
                            self.selected_key_id = None;
                        }
                        self.sync_domain_state();
                        self.set_info("Key revoked.");
                    }
                    Err(e) => self.set_error(e),
                }
            }
            DestructiveAction::TrashSecret { secret_id, .. } => {
                match rt.block_on(self.backend.trash_secret(secret_id)) {
                    Ok(()) => self.set_info("Entry moved to trash."),
                    Err(e) => self.set_error(e),
                }
            }
            DestructiveAction::TrashGroup {
                group_id,
                expected_row_version,
                ..
            } => match rt.block_on(self.backend.delete_group(group_id, expected_row_version)) {
                Ok(()) => self.set_info("Group deleted."),
                Err(e) => self.set_error(e),
            },
            DestructiveAction::DeleteCert { cert_id, .. } => {
                match rt.block_on(self.backend.delete_cert(cert_id, false)) {
                    Ok(()) => {
                        if self.selected_cert_id == Some(cert_id) {
                            self.selected_cert_id = None;
                        }
                        self.sync_domain_state();
                        self.set_info("Certificate moved to trash.");
                    }
                    Err(e) => self.set_error(e),
                }
            }
            DestructiveAction::DeleteKey { key_id, .. } => {
                match rt.block_on(self.backend.delete_key(key_id, false)) {
                    Ok(()) => {
                        if self.selected_key_id == Some(key_id) {
                            self.selected_key_id = None;
                        }
                        self.sync_domain_state();
                        self.set_info("Key moved to trash.");
                    }
                    Err(e) => self.set_error(e),
                }
            }
            // The destructive work itself lives in the per-panel action
            // helpers; confirmation only gates reaching them.
            DestructiveAction::DeleteAttachment { attachment_id, .. } => {
                self.delete_attachment_action(attachment_id);
            }
            DestructiveAction::RestoreVersion {
                secret_id,
                version_num,
                ..
            } => self.restore_version_action(secret_id, version_num),
            DestructiveAction::RevokeMemberShare { share_id, .. } => {
                self.revoke_share_action(share_id);
            }
            DestructiveAction::RevokeAgentPolicy {
                policy_id,
                expected_row_version,
                ..
            } => self.revoke_agent_policy(policy_id, expected_row_version),
            DestructiveAction::RevokeAgentToken {
                token_id,
                expected_row_version,
                ..
            } => self.revoke_agent_token(token_id, expected_row_version),
            DestructiveAction::RevokeApiKey { key_id, .. } => {
                self.revoke_api_key(key_id);
            }
            DestructiveAction::RevokeUnlockSlot {
                slot_id,
                expected_row_version,
                ..
            } => self.revoke_unlock_slot(slot_id, expected_row_version),
            DestructiveAction::DeleteVault { vault_id, .. } => {
                let active = self.backend.selected_vault_id() == Some(vault_id);
                if active {
                    self.reset_interaction_context(None);
                    self.certs.clear();
                    self.keys.clear();
                    self.templates.clear();
                    self.selected_cert_id = None;
                    self.selected_key_id = None;
                    self.ssh_agent_status = None;
                }
                match rt.block_on(self.backend.delete_vault(vault_id)) {
                    Ok(()) => {
                        if self.editing_vault_id == Some(vault_id) {
                            self.cancel_vault_edit();
                        }
                        self.sync_domain_state();
                        self.set_info("Vault deleted.");
                    }
                    Err(e) => self.set_error(e),
                }
            }
        }
    }

    pub(crate) fn submit_keygen_modal(&mut self, _from_editor: bool) {
        if self.bg_busy_label.is_some() {
            return;
        }
        self.keygen_modal.error = None;
        if self.backend.selected_vault_id().is_none() {
            self.keygen_modal.error = Some("Select a vault first.".to_owned());
            return;
        }
        let title = self.keygen_modal.title_edit.text.trim().to_owned();
        if title.is_empty() {
            self.keygen_modal.error = Some("Key name is required.".to_owned());
            return;
        }
        let comment = self.keygen_modal.comment_edit.text.trim().to_owned();
        let usage = self.keygen_modal.usage;
        let kk = self.keygen_modal.key_kind;
        let fips = self.backend.has_active_fips_session();
        self.keygen_modal.wipe_secrets();

        if let Some(waker) = self.waker.clone() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.bg_task_rx = Some(rx);
            self.bg_busy_label = Some(format!("Generating {} key…", key_kind_label(kk)));
            let comment_owned = comment;
            let context_gen = self.context_generation();
            let target_vault_id = self.backend.selected_vault_id();
            self.tokio_rt.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    vaelguard_seal::generate_key(kk, usage, &comment_owned, fips)
                })
                .await
                .map_err(|_| vaelguard_client::ClientError::Io("key generation task failed"))
                .and_then(|inner| inner.map_err(vaelguard_client::ClientError::from));
                let _ = tx.send(BgTaskCompletion {
                    context_gen,
                    target_vault_id,
                    outcome: BgTaskOutcome::KeyGen {
                        name: title,
                        result: res,
                    },
                });
                waker();
            });
            return;
        }

        let res = vaelguard_seal::generate_key(kk, usage, &comment, fips)
            .map_err(vaelguard_client::ClientError::from);
        let rt = Arc::clone(&self.tokio_rt);
        match res {
            Ok(key_body) => {
                match rt.block_on(self.backend.store_generated_key_body(&title, key_body)) {
                    Ok(_) => {
                        self.sync_domain_state();
                        self.keygen_modal.wipe_secrets();
                        self.keygen_modal.title_edit.replace_text("");
                        self.keygen_modal.comment_edit.replace_text("");
                        self.active_modal = ActiveModal::None;
                        self.set_info("Key generated and stored.");
                    }
                    Err(e) => {
                        self.keygen_modal.error = Some(e.to_string());
                        self.set_error(e);
                    }
                }
            }
            Err(e) => {
                self.keygen_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn inspect_import_modal_file(&mut self) {
        self.import_modal.error = None;
        let path_str = self.import_modal.file_path_edit.text.trim().to_owned();
        if path_str.is_empty() {
            self.import_modal.error = Some("File path is required.".to_owned());
            return;
        }
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.inspect_import_file(&PathBuf::from(&path_str))) {
            Ok(prev) => {
                self.import_modal.apply_preview(&prev);
                if self.import_modal.title_edit.text.trim().is_empty()
                    && let Some(stem) = PathBuf::from(&path_str)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .filter(|s| !s.is_empty())
                {
                    let stem_owned = stem.to_owned();
                    self.import_modal.title_edit.replace_text(&stem_owned);
                }
                self.import_modal.preview = Some(prev);
            }
            Err(e) => {
                self.import_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_import_modal(&mut self, kind: ImportModalKind) {
        if self.bg_busy_label.is_some() {
            return;
        }
        self.import_modal.error = None;
        let path_str = self.import_modal.file_path_edit.text.trim().to_owned();
        if path_str.is_empty() {
            self.import_modal.error = Some("File path is required.".to_owned());
            return;
        }
        let title = self.import_modal.title_edit.text.trim().to_owned();
        let title_fallback = if title.is_empty() {
            PathBuf::from(&path_str)
                .file_stem()
                .and_then(|s| s.to_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("imported-item")
                .to_owned()
        } else {
            title
        };
        let usage_hint = (kind == ImportModalKind::Key).then_some(self.import_modal.key_usage_hint);
        let passphrase = (!self.import_modal.passphrase_edit.text.is_empty())
            .then(|| SecretText::new(self.import_modal.passphrase_edit.text.as_str()));
        let path_buf = PathBuf::from(&path_str);

        if let Some(waker) = self.waker.clone() {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.bg_task_rx = Some(rx);
            self.bg_busy_label = Some("Importing key/certificate…".to_owned());
            let import_gen = self.context_generation();
            let import_vault = self.backend.selected_vault_id();
            self.tokio_rt.spawn(async move {
                let res = tokio::task::spawn_blocking(move || {
                    read_bounded_zeroizing(&path_buf, MAX_CRYPTO_FILE_BYTES)
                })
                .await
                .map_err(|_| vaelguard_client::ClientError::Io("import file read task failed"))
                .and_then(|inner| inner);
                let _ = tx.send(BgTaskCompletion {
                    context_gen: import_gen,
                    target_vault_id: import_vault,
                    outcome: BgTaskOutcome::ImportBytes {
                        entry_name: title_fallback,
                        usage_hint,
                        passphrase,
                        result: res,
                    },
                });
                waker();
            });
            return;
        }

        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.import_key_or_cert_file(
            &title_fallback,
            &path_buf,
            usage_hint,
            passphrase,
        )) {
            Ok(_) => {
                self.sync_domain_state();
                self.import_modal.wipe_secrets();
                self.import_modal.file_path_edit.replace_text("");
                self.import_modal.title_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                self.set_info("Key/certificate imported.");
            }
            Err(e) => {
                self.import_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_export_modal(&mut self, secret_id: Id) {
        self.export_modal.error = None;
        let dest_str = self.export_modal.dest_path_edit.text.trim().to_owned();
        if dest_str.is_empty() {
            self.export_modal.error = Some("Destination path is required.".to_owned());
            return;
        }
        let pp_override = (!self.export_modal.passphrase_override_edit.text.is_empty())
            .then(|| SecretText::new(self.export_modal.passphrase_override_edit.text.as_str()));
        let fmt = self.export_modal.format;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.export_key_or_cert(
            secret_id,
            fmt,
            pp_override.as_ref(),
            &PathBuf::from(&dest_str),
        )) {
            Ok(()) => {
                self.export_modal.wipe_secrets();
                self.export_modal.dest_path_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                self.set_info(format!(
                    "Exported {} to {dest_str}.",
                    export_format_label(fmt)
                ));
            }
            Err(e) => {
                self.export_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_group_create_modal(&mut self, parent_id: Option<Id>) {
        self.group_modal.error = None;
        let name = self.group_modal.name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.group_modal.error = Some("Group name is required.".to_owned());
            return;
        }
        let slug_raw = self.group_modal.slug_edit.text.trim().to_owned();
        let slug = (!slug_raw.is_empty()).then_some(slug_raw);
        let icon = self.group_modal.icon_id.clone();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_group(
            parent_id,
            &name,
            slug.as_deref(),
            Some(icon.as_str()),
            0,
        )) {
            Ok(g) => {
                self.group_modal.name_edit.replace_text("");
                self.group_modal.slug_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                self.set_info(format!("Created group '{}'.", g.name));
            }
            Err(e) => {
                self.group_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_group_rename_move_modal(&mut self, group_id: Id) {
        self.group_modal.error = None;
        let Some(group) = self
            .backend
            .groups()
            .iter()
            .find(|g| g.id == group_id)
            .cloned()
        else {
            self.group_modal.error = Some("Group not found.".to_owned());
            return;
        };
        let new_name = self.group_modal.name_edit.text.trim().to_owned();
        if new_name.is_empty() {
            self.group_modal.error = Some("Group name is required.".to_owned());
            return;
        }
        let slug_raw = self.group_modal.slug_edit.text.trim().to_owned();
        let new_parent = self.group_modal.parent_id;
        let dto = UpdateGroupDto {
            expected_row_version: group.row_version,
            parent_id: if new_parent == group.parent_id {
                ParentIdPatch::Keep
            } else {
                ParentIdPatch::Set(new_parent)
            },
            name: Some(new_name),
            slug: (!slug_raw.is_empty() && slug_raw != group.slug).then_some(slug_raw),
            icon_id: Some(self.group_modal.icon_id.clone()),
            sort_order: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.update_group(group_id, dto)) {
            Ok(g) => {
                self.active_modal = ActiveModal::None;
                self.set_info(format!("Updated group '{}' (paths cascaded).", g.name));
            }
            Err(e) => {
                self.group_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_create_passkey(&mut self) {
        self.passkey_modal.error = None;
        let target_key = self.passkey_modal.target_key_edit.text.trim().to_owned();
        let rp_id = self.passkey_modal.rp_id_edit.text.trim().to_owned();
        let user_name = self.passkey_modal.user_name_edit.text.trim().to_owned();
        if target_key.is_empty() || rp_id.is_empty() || user_name.is_empty() {
            self.passkey_modal.error =
                Some("Target key, rp_id, and user name are required.".to_owned());
            return;
        }
        let rp_name_raw = self.passkey_modal.rp_name_edit.text.trim().to_owned();
        let rp_name = if rp_name_raw.is_empty() {
            rp_id.clone()
        } else {
            rp_name_raw
        };
        let alg = if self.passkey_modal.alg_is_ed25519 && !self.backend.has_active_fips_session() {
            PasskeyAlg::Ed25519
        } else {
            PasskeyAlg::Es256
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_passkey_secret(
            &target_key,
            &rp_id,
            &rp_name,
            &user_name,
            alg,
        )) {
            Ok((summary, _body)) => {
                self.passkey_modal.target_key_edit.replace_text("");
                self.passkey_modal.rp_id_edit.replace_text("");
                self.passkey_modal.rp_name_edit.replace_text("");
                self.passkey_modal.user_name_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                let _ = rt.block_on(self.backend.select_secret(summary.id));
                self.pane = RightPaneView::Detail;
                self.set_info(format!("Passkey login created at '{}'.", summary.key));
            }
            Err(e) => {
                self.passkey_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_member_share_create(&mut self) {
        self.member_share_modal.error = None;
        let parse_id = |raw: &str, label: &str| -> Result<Id, String> {
            raw.trim()
                .parse::<Id>()
                .map_err(|_| format!("{label} must be a UUID."))
        };
        let recipient = match parse_id(
            &self.member_share_modal.recipient_principal_id_edit.text,
            "Recipient principal ID",
        ) {
            Ok(v) => v,
            Err(msg) => {
                self.member_share_modal.error = Some(msg);
                return;
            }
        };
        let item_id = match parse_id(&self.member_share_modal.item_id_edit.text, "Item ID") {
            Ok(v) => v,
            Err(msg) => {
                self.member_share_modal.error = Some(msg);
                return;
            }
        };
        let vault_raw = self.member_share_modal.vault_id_edit.text.trim().to_owned();
        let vault_id = if vault_raw.is_empty() {
            match self.backend.selected_vault_id() {
                Some(vid) => vid,
                None => {
                    self.member_share_modal.error =
                        Some("Select a vault or enter a vault ID.".to_owned());
                    return;
                }
            }
        } else {
            match parse_id(&vault_raw, "Vault ID") {
                Ok(v) => v,
                Err(msg) => {
                    self.member_share_modal.error = Some(msg);
                    return;
                }
            }
        };
        let pinned = match self.member_share_modal.domain {
            ShareDomain::Secret => self
                .backend
                .selected_detail()
                .filter(|d| d.secret.id == item_id)
                .map(|d| d.secret.row_version)
                .or_else(|| {
                    self.backend
                        .all_vault_secrets()
                        .iter()
                        .find(|s| s.id == item_id)
                        .map(|s| s.row_version)
                }),
            ShareDomain::Cert => self
                .certs
                .iter()
                .find(|c| c.id == item_id)
                .map(|c| c.row_version),
            ShareDomain::Key => self
                .keys
                .iter()
                .find(|k| k.id == item_id)
                .map(|k| k.row_version),
        };
        let Some(pinned_row_version) = pinned else {
            self.member_share_modal.error =
                Some("Item not found in the current vault lists.".to_owned());
            return;
        };
        // Cert/key domains have exactly one shareable projection; the
        // free-form input is only consulted for secret shares.
        let mut projection: Vec<String> = match self.member_share_modal.domain {
            ShareDomain::Cert => vec!["leaf".to_owned()],
            ShareDomain::Key => vec!["public_blob".to_owned()],
            ShareDomain::Secret => self
                .member_share_modal
                .projection_edit
                .text
                .split(',')
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect(),
        };
        if projection.is_empty() {
            projection.push("value".to_owned());
        }
        let ttl_secs = match parse_opt_u64(&self.member_share_modal.ttl_secs_edit.text) {
            Ok(v) => v,
            Err(msg) => {
                self.member_share_modal.error = Some(msg);
                return;
            }
        };
        let max_views = match parse_opt_u64(&self.member_share_modal.max_views_edit.text) {
            Ok(v) => v,
            Err(msg) => {
                self.member_share_modal.error = Some(msg);
                return;
            }
        };
        let dto = MemberShareCreateDto {
            recipient_principal_id: recipient,
            vault_id,
            domain: self.member_share_modal.domain,
            item_id,
            pinned_row_version,
            projection,
            ttl_secs,
            max_views,
            expires_at: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_member_share(&dto)) {
            Ok(_) => {
                self.set_info("Share link created. Copy the token now; it is shown once.");
            }
            Err(e) => {
                self.member_share_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_member_share_redeem(&mut self) {
        self.member_share_modal.error = None;
        let trimmed = self.member_share_modal.token_edit.text.trim();
        if trimmed.is_empty() {
            self.member_share_modal.error = Some("Share token is required.".to_owned());
            return;
        }
        let token = SecretText::new(trimmed);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.redeem_member_share(token)) {
            Ok(_) => {
                self.member_share_modal.token_edit.replace_text("");
                self.set_info("Share redeemed.");
            }
            Err(e) => {
                self.member_share_modal.error = Some(e.to_string());
            }
        }
    }
}

fn parse_opt_u64(raw: &str) -> Result<Option<u64>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        trimmed
            .parse::<u64>()
            .map(Some)
            .map_err(|_| "Must be a non-negative integer.".to_owned())
    }
}
