//! Non-destructive `rune_kit::Dialog` modal overlays.
//!
//! Opening any modal here NEVER clears or resets `DesktopApp.editor` (`INV-UI-01`).

use std::path::PathBuf;
use std::sync::Arc;

use rune::{El, Tx, col, row, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Checkbox, ControlSize, Dialog, Field, Kit,
    SegmentedControl, Select, SelectAppearance, TextInput, glyphs,
};
use vaelguard_client::{ImportPassphraseSource, KeyOrCertExportFormat};
use vaelguard_core::{Id, PasskeyAlg, SecretText, VaultSecretKind};
use vaelguard_seal::{PassphraseGenConfig, PasswordGenConfig};

use crate::state::{
    ActiveModal, DesktopApp, ImportModalKind, OpenDropdown, PwGenTarget, RightPaneView,
    compatible_key_kinds, default_key_kind_for_usage, key_kind_label, parse_key_kind_label,
};
use crate::ui::{
    export_format_label, key_usage_label, meta_row, parse_export_format_label,
    parse_key_usage_label, secure_revealed_text,
};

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
        ActiveModal::GroupRenameMove { folder_id } => {
            build_group_rename_move_dialog(s, k, overlays, *folder_id);
        }
        ActiveModal::CreateAndLinkPasskey { login_id } => {
            build_create_passkey_dialog(s, k, overlays, *login_id);
        }
        ActiveModal::LinkExistingPasskey { login_id } => {
            build_link_passkey_dialog(s, k, overlays, *login_id);
        }
        ActiveModal::VersionInspect {
            secret_id,
            version_num,
        } => {
            build_version_inspect_dialog(s, k, overlays, *secret_id, *version_num);
        }
    }
}

fn build_pwgen_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, target: PwGenTarget) {
    let c = &k.c;
    let mode_idx = usize::from(s.gen_is_passphrase);
    let mut body = col().key("modal-pwgen-body").w_full().gap(10.0).child(
        SegmentedControl::new(
            &["Password (CSPRNG)", "Diceware Passphrase"],
            Some(mode_idx),
        )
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
        .child(
            Button::new("Regenerate")
                .icon(&glyphs::SPARKLE)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.generate_secret_preview())
                .build(k)
                .key("modal-pwgen-regen-btn"),
        )
        .child(
            Button::new("Copy (30s)")
                .icon(&glyphs::COPY)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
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
                .control_size(ControlSize::Small)
                .disabled(s.backend.generated_secret().is_none())
                .on_press(move |s: &mut DesktopApp| s.apply_generated_password_to_target(target))
                .build(k)
                .key("modal-pwgen-use-btn"),
        );
    }

    Dialog::new("pwgen-dialog", "Password & Passphrase Generator")
        .open(true)
        .description("Generate CSPRNG credentials without altering your active entry draft.")
        .width(520.0)
        .on_close(|s: &mut DesktopApp| {
            s.backend.clear_generated_secret();
            s.active_modal = ActiveModal::None;
        })
        .child(body.child(actions))
        .build(k, overlays);
}

fn build_keygen_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, from_editor: bool) {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let usages: Vec<&str> = ["SSH", "age", "TLS", "Signing", "Symmetric", "PGP"]
        .into_iter()
        .filter(|u| !fips || *u != "age")
        .collect();
    let compat = compatible_key_kinds(s.keygen_modal.usage, fips);
    let kinds: Vec<&str> = compat.iter().map(|kk| key_kind_label(*kk)).collect();

    let mut body = col().key("modal-keygen-body").w_full().gap(10.0);

    if let Some(ref err) = s.keygen_modal.error {
        body = body.child(modal_error_banner("modal-keygen-error", err, k));
    }

    body = body
        .child(
            Field::new()
                .label("Key Title *")
                .control(
                    TextInput::new(&s.keygen_modal.title_edit)
                        .placeholder("e.g. Prod Deploy Key")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.keygen_modal.title_edit)
                        .build(k)
                        .key("modal-keygen-title-input"),
                )
                .build(k),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    Field::new()
                        .label("Key Usage")
                        .control(
                            Select::new("modal-keygen-usage-select", &usages)
                                .label("Key Usage")
                                .current(Some(key_usage_label(s.keygen_modal.usage)))
                                .appearance(SelectAppearance::Field)
                                .width(170.0)
                                .open(s.open_dropdown == OpenDropdown::KeyGenUsage)
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.open_dropdown =
                                        if s.open_dropdown == OpenDropdown::KeyGenUsage {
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
                                    if let Some(u) = parse_key_usage_label(val) {
                                        let f = s.backend.has_active_fips_session();
                                        s.keygen_modal.usage = u;
                                        s.keygen_modal.key_kind = default_key_kind_for_usage(u, f);
                                    }
                                    s.open_dropdown = OpenDropdown::None;
                                })
                                .build(k, overlays),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label("Key Type / Algorithm")
                        .control(
                            Select::new("modal-keygen-kind-select", &kinds)
                                .label("Key Type")
                                .current(Some(key_kind_label(s.keygen_modal.key_kind)))
                                .appearance(SelectAppearance::Field)
                                .width(220.0)
                                .open(s.open_dropdown == OpenDropdown::KeyGenKind)
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.open_dropdown = if s.open_dropdown == OpenDropdown::KeyGenKind
                                    {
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
                                .build(k, overlays),
                        )
                        .build(k),
                ),
        )
        .child(
            Field::new()
                .label("Comment (optional)")
                .control(
                    TextInput::new(&s.keygen_modal.comment_edit)
                        .placeholder("alice@workstation")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.keygen_modal.comment_edit)
                        .build(k)
                        .key("modal-keygen-comment-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Optional Passphrase (creates <title>-secret and links it)")
                .control(
                    TextInput::new(&s.keygen_modal.passphrase_edit)
                        .placeholder("Leave blank for unencrypted stored secret")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.keygen_modal.passphrase_edit)
                        .build(k)
                        .key("modal-keygen-passphrase-input"),
                )
                .build(k),
        )
        .child(
            text(if fips {
                "FIPS mode active: Ed25519, X25519, and age are excluded."
            } else {
                "Keypair is generated cleanly in memory and encrypted inside VG01."
            })
            .font(k.ty.small)
            .color(c.text_muted),
        )
        .child(
            row().w_full().gap(8.0).child(
                Button::new("Generate & Store Key")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .on_press(move |s: &mut DesktopApp| s.submit_keygen_modal(from_editor))
                    .build(k)
                    .key("modal-keygen-submit-btn"),
            ),
        );

    Dialog::new("keygen-dialog", "Generate Cryptographic Key")
        .open(true)
        .width(480.0)
        .on_close(|s: &mut DesktopApp| {
            s.keygen_modal.wipe_secrets();
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
}

fn build_import_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, kind: ImportModalKind) {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let title_str = match kind {
        ImportModalKind::Key => "Import Key File (PKCS#8 / OpenSSH / age)",
        ImportModalKind::CertificateOrPfx => "Upload / Import Certificate or .pfx / .p12",
    };

    let candidates = s.backend.passphrase_secret_candidates();
    let mut pp_labels = vec!["(None — auto-create <title>-secret if encrypted)".to_owned()];
    let mut pp_ids: Vec<Option<Id>> = vec![None];
    for cand in candidates {
        let t = cand.title.as_deref().unwrap_or(&cand.path);
        pp_labels.push(format!("{t} ({})", cand.path));
        pp_ids.push(Some(cand.id));
    }
    let cur_pp_idx = pp_ids
        .iter()
        .position(|id| *id == s.import_modal.linked_passphrase_secret_id)
        .unwrap_or(0);
    let cur_pp_lbl = pp_labels[cur_pp_idx].clone();
    let pp_refs: Vec<&str> = pp_labels.iter().map(String::as_str).collect();
    let pp_labels_choose = pp_labels.clone();
    let pp_ids_choose = pp_ids.clone();

    let mut body = col().key("modal-import-body").w_full().gap(10.0);

    if let Some(ref err) = s.import_modal.error {
        body = body.child(modal_error_banner("modal-import-error", err, k));
    }

    body = body.child(
        Field::new()
            .label("File Path (<= 2 MiB)")
            .control(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.import_modal.file_path_edit)
                            .placeholder("/path/to/cert.pfx or id_ed25519")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.import_modal.file_path_edit)
                            .build(k)
                            .key("modal-import-path-input")
                            .grow(1.0),
                    )
                    .child(
                        Button::new("Load & Inspect")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.inspect_import_modal_file())
                            .build(k)
                            .key("modal-import-inspect-btn"),
                    ),
            )
            .build(k),
    );

    if let Some(ref prev) = s.import_modal.preview {
        let mut preview_box = col()
            .key("modal-import-preview-box")
            .w_full()
            .padding(8.0)
            .gap(4.0)
            .radius(k.radius.sm)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .child(
                        text(format!("Detected Format: {}", prev.detected_format))
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Badge::new(if prev.requires_passphrase {
                            "Encrypted"
                        } else {
                            "Unencrypted"
                        })
                        .variant(if prev.requires_passphrase {
                            BadgeVariant::Accent
                        } else {
                            BadgeVariant::Subtle
                        })
                        .build(k),
                    ),
            );
        if let Some(ref cm) = prev.cert_meta {
            preview_box = preview_box
                .child(meta_row(k, "Subject", &cm.subject))
                .child(meta_row(k, "Issuer", &cm.issuer))
                .child(meta_row(k, "Serial", &cm.serial))
                .child(meta_row(k, "SHA-256", &cm.fingerprint));
        }
        body = body.child(preview_box);
    }

    body = body.child(
        Field::new()
            .label("Entry Title (used for canonical path & auto <title>-secret)")
            .control(
                TextInput::new(&s.import_modal.title_edit)
                    .placeholder("e.g. prod-api-tls")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.import_modal.title_edit)
                    .build(k)
                    .key("modal-import-title-input"),
            )
            .build(k),
    );

    if kind == ImportModalKind::Key {
        let usages: Vec<&str> = ["SSH", "age", "TLS", "Signing", "Symmetric", "PGP"]
            .into_iter()
            .filter(|u| !fips || *u != "age")
            .collect();
        body = body.child(
            Field::new()
                .label("Key Usage")
                .control(
                    Select::new("modal-import-usage-select", &usages)
                        .label("Key Usage")
                        .current(Some(key_usage_label(s.import_modal.key_usage_hint)))
                        .appearance(SelectAppearance::Field)
                        .width(200.0)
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
                            if let Some(u) = parse_key_usage_label(val) {
                                s.import_modal.key_usage_hint = u;
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .build(k),
        );
    }

    body = body
        .child(
            Field::new()
                .label("Linked Passphrase Secret (optional)")
                .control(
                    Select::new("modal-import-passphrase-secret-select", &pp_refs)
                        .label("Linked Passphrase Secret")
                        .current(Some(cur_pp_lbl.as_str()))
                        .appearance(SelectAppearance::Field)
                        .width(420.0)
                        .open(s.open_dropdown == OpenDropdown::ImportPassphraseSecret)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown =
                                if s.open_dropdown == OpenDropdown::ImportPassphraseSecret {
                                    OpenDropdown::None
                                } else {
                                    OpenDropdown::ImportPassphraseSecret
                                };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::ImportPassphraseSecret {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                            s.import_modal.linked_passphrase_secret_id = pp_labels_choose
                                .iter()
                                .position(|l| l == val)
                                .and_then(|pos| pp_ids_choose[pos]);
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Import Passphrase (for encrypted .pfx/.p12/PEM/OpenSSH, or override)")
                .control(
                    TextInput::new(&s.import_modal.passphrase_edit)
                        .placeholder("Passphrase (if encrypted or overriding linked secret)")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.import_modal.passphrase_edit)
                        .build(k)
                        .key("modal-import-passphrase-input"),
                )
                .build(k),
        )
        .child(
            text("Encrypted files with no linked secret automatically create & link `<title>-secret`. Typing an override alongside a linked secret updates that secret after decryption succeeds.")
                .font(k.ty.small)
                .color(c.text_muted)
                .wrap()
                .w_full(),
        )
        .child(
            row().w_full().gap(8.0).child(
                Button::new("Import Entry")
                    .variant(ButtonVariant::Contrast)
                    .control_size(ControlSize::Regular)
                    .on_press(|s: &mut DesktopApp| s.submit_import_modal())
                    .build(k)
                    .key("modal-import-submit-btn"),
            ),
        );

    Dialog::new("import-dialog", title_str)
        .open(true)
        .width(560.0)
        .on_close(|s: &mut DesktopApp| {
            s.import_modal.wipe_secrets();
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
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
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Destination File Path (written atomically 0600)")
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
                .label("Passphrase Override (optional — defaults to linked Passphrase Secret)")
                .control(
                    TextInput::new(&s.export_modal.passphrase_override_edit)
                        .placeholder("Leave blank to use linked secret")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.export_modal.passphrase_override_edit)
                        .build(k)
                        .key("modal-export-passphrase-input"),
                )
                .build(k),
        )
        .child(
            Button::new("Export File")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .on_press(move |s: &mut DesktopApp| s.submit_export_modal(secret_id))
                .build(k)
                .key("modal-export-submit-btn"),
        );

    Dialog::new(
        "export-dialog",
        if is_cert {
            "Export Certificate / .pfx Bundle"
        } else {
            "Export Cryptographic Key"
        },
    )
    .open(true)
    .width(500.0)
    .on_close(|s: &mut DesktopApp| {
        s.export_modal.wipe_secrets();
        s.active_modal = ActiveModal::None;
    })
    .child(body)
    .build(k, overlays);
}

fn build_group_create_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    parent_id: Option<Id>,
) {
    let parent_label = parent_id
        .map(|pid| s.backend.folder_display_path(pid))
        .unwrap_or_else(|| "(Root)".to_owned());

    let mut body = col().w_full().gap(10.0);
    if let Some(ref err) = s.group_modal.error {
        body = body.child(modal_error_banner("modal-group-error", err, k));
    }
    body = body
        .child(meta_row(k, "Parent Group", &parent_label))
        .child(
            Field::new()
                .label("Group Name *")
                .control(
                    TextInput::new(&s.group_modal.name_edit)
                        .placeholder("e.g. Production")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.name_edit)
                        .build(k)
                        .key("modal-group-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Notes (optional)")
                .control(
                    TextInput::new(&s.group_modal.notes_edit)
                        .placeholder("Optional notes")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.notes_edit)
                        .build(k)
                        .key("modal-group-notes-input"),
                )
                .build(k),
        )
        .child(
            Button::new("Create Group")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .on_press(move |s: &mut DesktopApp| s.submit_group_create_modal(parent_id))
                .build(k)
                .key("modal-group-create-submit-btn"),
        );

    Dialog::new("group-create-dialog", "Create Group / Subfolder")
        .open(true)
        .width(440.0)
        .on_close(|s: &mut DesktopApp| {
            s.group_modal.error = None;
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
}

fn build_group_rename_move_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, folder_id: Id) {
    let mut parent_labels = vec!["(Root)".to_owned()];
    let mut parent_ids: Vec<Option<Id>> = vec![None];
    for f in s.backend.folders() {
        if f.id == folder_id {
            continue;
        }
        parent_labels.push(s.backend.folder_display_path(f.id));
        parent_ids.push(Some(f.id));
    }
    let cur_idx = parent_ids
        .iter()
        .position(|id| *id == s.group_modal.parent_id)
        .unwrap_or(0);
    let cur_lbl = parent_labels[cur_idx].clone();
    let label_refs: Vec<&str> = parent_labels.iter().map(String::as_str).collect();
    let labels_choose = parent_labels.clone();
    let ids_choose = parent_ids.clone();

    let mut body = col().w_full().gap(10.0);
    if let Some(ref err) = s.group_modal.error {
        body = body.child(modal_error_banner("modal-group-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("New Group Name *")
                .control(
                    TextInput::new(&s.group_modal.name_edit)
                        .placeholder("Group name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_modal.name_edit)
                        .build(k)
                        .key("modal-group-rename-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Parent Group")
                .control(
                    Select::new("modal-group-parent-select", &label_refs)
                        .label("Parent Group")
                        .current(Some(cur_lbl.as_str()))
                        .appearance(SelectAppearance::Field)
                        .width(340.0)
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
                        .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                            s.group_modal.parent_id = labels_choose
                                .iter()
                                .position(|l| l == val)
                                .and_then(|pos| ids_choose[pos]);
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    Button::new("Apply Rename / Move")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Regular)
                        .on_press(move |s: &mut DesktopApp| {
                            s.submit_group_rename_move_modal(folder_id);
                        })
                        .build(k)
                        .key("modal-group-rename-submit-btn"),
                )
                .child(
                    Button::new("Trash Group")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Regular)
                        .on_press(move |s: &mut DesktopApp| s.trash_group_modal(folder_id))
                        .build(k)
                        .key("modal-group-trash-btn"),
                ),
        );

    Dialog::new("group-rename-dialog", "Rename / Move Group")
        .open(true)
        .width(460.0)
        .on_close(|s: &mut DesktopApp| {
            s.group_modal.error = None;
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
}

fn build_create_passkey_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, login_id: Id) {
    let fips = s.backend.has_active_fips_session();
    let alg_idx = usize::from(s.passkey_modal.alg_is_ed25519);

    let mut body = col().w_full().gap(10.0);
    if let Some(ref err) = s.passkey_modal.error {
        body = body.child(modal_error_banner("modal-passkey-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Relying Party ID (rp_id) *")
                .control(
                    TextInput::new(&s.passkey_modal.rp_id_edit)
                        .placeholder("github.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.rp_id_edit)
                        .build(k)
                        .key("modal-passkey-rp-id-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Relying Party Name")
                .control(
                    TextInput::new(&s.passkey_modal.rp_name_edit)
                        .placeholder("GitHub")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.rp_name_edit)
                        .build(k)
                        .key("modal-passkey-rp-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("User Name *")
                .control(
                    TextInput::new(&s.passkey_modal.user_name_edit)
                        .placeholder("alice@example.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.passkey_modal.user_name_edit)
                        .build(k)
                        .key("modal-passkey-user-input"),
                )
                .build(k),
        )
        .child(
            SegmentedControl::new(&["ES256 (P-256, FIPS)", "Ed25519"], Some(alg_idx))
                .fit()
                .on_pick(move |s: &mut DesktopApp, idx, _| {
                    s.passkey_modal.alg_is_ed25519 = idx == 1 && !fips;
                })
                .build(k)
                .key("modal-passkey-alg-switch"),
        )
        .child(
            Button::new("Create & Link Passkey")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .on_press(move |s: &mut DesktopApp| s.submit_create_and_link_passkey(login_id))
                .build(k)
                .key("modal-create-passkey-submit-btn"),
        );

    Dialog::new("create-passkey-dialog", "Create & Link Passkey")
        .open(true)
        .width(460.0)
        .on_close(|s: &mut DesktopApp| {
            s.passkey_modal.error = None;
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
}

fn build_link_passkey_dialog(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>, login_id: Id) {
    let passkeys: Vec<_> = s
        .backend
        .all_vault_secrets()
        .iter()
        .filter(|item| item.secret_kind == VaultSecretKind::Passkey)
        .collect();
    let mut labels = vec!["(Select a Passkey)".to_owned()];
    let mut ids: Vec<Option<Id>> = vec![None];
    for pk in passkeys {
        let t = pk.title.as_deref().unwrap_or(&pk.path);
        labels.push(format!("{t} ({})", pk.path));
        ids.push(Some(pk.id));
    }
    let cur_idx = ids
        .iter()
        .position(|id| *id == s.passkey_modal.selected_existing_passkey_id)
        .unwrap_or(0);
    let cur_lbl = labels[cur_idx].clone();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let labels_choose = labels.clone();
    let ids_choose = ids.clone();

    let mut body = col().w_full().gap(10.0);
    if let Some(ref err) = s.passkey_modal.error {
        body = body.child(modal_error_banner("modal-passkey-error", err, k));
    }
    body = body
        .child(
            Field::new()
                .label("Existing Passkey Entry")
                .control(
                    Select::new("modal-link-passkey-select", &label_refs)
                        .label("Passkey")
                        .current(Some(cur_lbl.as_str()))
                        .appearance(SelectAppearance::Field)
                        .width(380.0)
                        .open(s.open_dropdown == OpenDropdown::LinkPasskeySelect)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::LinkPasskeySelect
                            {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::LinkPasskeySelect
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::LinkPasskeySelect {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                            s.passkey_modal.selected_existing_passkey_id = labels_choose
                                .iter()
                                .position(|l| l == val)
                                .and_then(|pos| ids_choose[pos]);
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .build(k),
        )
        .child(
            Button::new("Link Passkey")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Regular)
                .disabled(s.passkey_modal.selected_existing_passkey_id.is_none())
                .on_press(move |s: &mut DesktopApp| s.submit_link_existing_passkey(login_id))
                .build(k)
                .key("modal-link-passkey-submit-btn"),
        );

    Dialog::new("link-passkey-dialog", "Link Existing Passkey")
        .open(true)
        .width(440.0)
        .on_close(|s: &mut DesktopApp| {
            s.passkey_modal.error = None;
            s.active_modal = ActiveModal::None;
        })
        .child(body)
        .build(k, overlays);
}

fn build_version_inspect_dialog(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    secret_id: Id,
    version_num: u64,
) {
    let c = &k.c;
    let vault_id = s.backend.selected_vault_id();
    let inspected = s
        .backend
        .inspected_version()
        .filter(|r| r.secret_id == secret_id && r.version_num == version_num);

    let mut body = col().key("modal-version-inspect-body").w_full().gap(10.0);

    if let Some(rev) = inspected {
        body = body
            .child(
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
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .child(
                        Button::new("Copy (30s)")
                            .icon(&glyphs::COPY)
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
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
                            .control_size(ControlSize::Small)
                            .disabled(vault_id.is_none())
                            .on_press(move |s: &mut DesktopApp| {
                                if let Some(vid) = vault_id {
                                    s.restore_version_action(vid, secret_id, version_num);
                                    s.backend.clear_inspected_version();
                                    s.active_modal = ActiveModal::None;
                                }
                            })
                            .build(k)
                            .key("modal-version-restore-btn"),
                    ),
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
    .width(540.0)
    .on_close(|s: &mut DesktopApp| {
        s.backend.clear_inspected_version();
        s.active_modal = ActiveModal::None;
    })
    .child(body)
    .build(k, overlays);
}

fn modal_error_banner(key: &str, msg: &str, k: &Kit) -> El {
    let c = &k.c;
    row()
        .key(key.to_owned())
        .role("alert")
        .w_full()
        .padding(8.0)
        .radius(k.radius.sm)
        .fill(c.danger.bg)
        .border(1.0, c.danger.border)
        .child(
            text(msg)
                .font(k.ty.small_medium)
                .color(c.danger.fg)
                .wrap()
                .w_full(),
        )
}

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
            PwGenTarget::EditorSecretValue => {
                self.editor.secret_value_edit.replace_text(gen_sec.as_str());
            }
            PwGenTarget::EditorLoginPassword => {
                self.editor
                    .login_password_edit
                    .replace_text(gen_sec.as_str());
            }
            PwGenTarget::Standalone => {}
        }
        self.backend.clear_generated_secret();
        self.active_modal = ActiveModal::None;
        self.set_info("Inserted generated password without modifying other draft fields.");
    }

    pub(crate) fn submit_keygen_modal(&mut self, from_editor: bool) {
        self.keygen_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.keygen_modal.error = Some("Select a vault first.".to_owned());
            return;
        };
        let title = self.keygen_modal.title_edit.text.trim().to_owned();
        if title.is_empty() {
            self.keygen_modal.error = Some("Key title is required.".to_owned());
            return;
        }
        let comment = self.keygen_modal.comment_edit.text.trim().to_owned();
        let pp_opt = (!self.keygen_modal.passphrase_edit.text.is_empty())
            .then(|| SecretText::new(self.keygen_modal.passphrase_edit.text.as_str()));
        let folder_id = if from_editor {
            self.editor.folder_id
        } else {
            self.backend.selected_folder_id()
        };
        let usage = self.keygen_modal.usage;
        let kk = self.keygen_modal.key_kind;

        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.generate_and_store_key(
            vault_id,
            folder_id,
            &title,
            kk,
            usage,
            &comment,
            pp_opt.as_ref(),
            Vec::new(),
            None,
        )) {
            Ok((created, _)) => {
                self.keygen_modal.wipe_secrets();
                self.keygen_modal.title_edit.replace_text("");
                self.keygen_modal.comment_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                if from_editor {
                    self.editor.wipe_secrets();
                    self.switch_pane(RightPaneView::Detail);
                }
                self.set_info(format!(
                    "Generated {} key '{}'.",
                    key_kind_label(kk),
                    created.path
                ));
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
                if self.import_modal.title_edit.text.trim().is_empty() {
                    let hint = prev
                        .cert_meta
                        .as_ref()
                        .and_then(|cm| {
                            cm.subject
                                .split(',')
                                .find_map(|part| {
                                    let t = part.trim();
                                    t.strip_prefix("CN=").or_else(|| t.strip_prefix("cn="))
                                })
                                .map(|s| s.trim().to_owned())
                        })
                        .or_else(|| {
                            PathBuf::from(&path_str)
                                .file_stem()
                                .and_then(|s| s.to_str())
                                .map(str::to_owned)
                        });
                    if let Some(h) = hint
                        && !h.is_empty()
                    {
                        self.import_modal.title_edit.replace_text(&h);
                    }
                }
                self.import_modal.preview = Some(prev);
            }
            Err(e) => {
                self.import_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_import_modal(&mut self) {
        self.import_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.import_modal.error = Some("Select a vault first.".to_owned());
            return;
        };
        let path_str = self.import_modal.file_path_edit.text.trim().to_owned();
        if path_str.is_empty() {
            self.import_modal.error = Some("File path is required.".to_owned());
            return;
        }
        let title = self.import_modal.title_edit.text.trim().to_owned();
        let folder_id = if matches!(
            self.pane,
            RightPaneView::NewEntry | RightPaneView::NewVersion
        ) {
            self.editor.folder_id
        } else {
            self.backend.selected_folder_id()
        };
        let linked = self.import_modal.linked_passphrase_secret_id;
        let typed_pp = (!self.import_modal.passphrase_edit.text.is_empty())
            .then(|| SecretText::new(self.import_modal.passphrase_edit.text.as_str()));

        let pp_source = match (linked, typed_pp) {
            (None, None) => ImportPassphraseSource::None,
            (Some(secret_id), None) => ImportPassphraseSource::LinkedSecret { secret_id },
            (None, Some(passphrase)) => ImportPassphraseSource::ExplicitNew { passphrase },
            (Some(secret_id), Some(override_passphrase)) => {
                ImportPassphraseSource::LinkedSecretWithOverride {
                    secret_id,
                    override_passphrase,
                }
            }
        };
        let usage_hint = matches!(
            self.active_modal,
            ActiveModal::CertKeyImport {
                kind: ImportModalKind::Key
            }
        )
        .then_some(self.import_modal.key_usage_hint);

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
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.import_key_or_cert_file(
            vault_id,
            folder_id,
            &title_fallback,
            &PathBuf::from(&path_str),
            usage_hint,
            pp_source,
            Vec::new(),
            None,
        )) {
            Ok(imported) => {
                self.import_modal.wipe_secrets();
                self.import_modal.file_path_edit.replace_text("");
                self.import_modal.title_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                if matches!(
                    self.pane,
                    RightPaneView::NewEntry | RightPaneView::NewVersion
                ) {
                    self.editor.wipe_secrets();
                    self.switch_pane(RightPaneView::Detail);
                }
                let imported_path = imported
                    .certificate
                    .as_ref()
                    .or(imported.key.as_ref())
                    .map(|s| s.path.as_str())
                    .unwrap_or("imported");
                self.set_info(format!("Imported '{imported_path}'."));
            }
            Err(e) => {
                self.import_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_export_modal(&mut self, secret_id: Id) {
        self.export_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.export_modal.error = Some("Select a vault first.".to_owned());
            return;
        };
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
            vault_id,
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
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.group_modal.error = Some("Select a vault first.".to_owned());
            return;
        };
        let name = self.group_modal.name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.group_modal.error = Some("Group name is required.".to_owned());
            return;
        }
        let notes = self.group_modal.notes_edit.text.trim().to_owned();
        let icon = self.group_modal.icon_id.clone();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_group(
            vault_id,
            parent_id,
            &name,
            Some(&icon),
            (!notes.is_empty()).then_some(notes.as_str()),
        )) {
            Ok(f) => {
                self.group_modal.name_edit.replace_text("");
                self.group_modal.notes_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                self.set_info(format!(
                    "Created group '{}'.",
                    f.name.as_deref().unwrap_or("group")
                ));
            }
            Err(e) => {
                self.group_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_group_rename_move_modal(&mut self, folder_id: Id) {
        self.group_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.group_modal.error = Some("Select a vault first.".to_owned());
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            self.group_modal.error = Some("Group not found.".to_owned());
            return;
        };
        let new_name = self.group_modal.name_edit.text.trim().to_owned();
        let new_parent = self.group_modal.parent_id;
        let icon = self.group_modal.icon_id.clone();
        let notes = self.group_modal.notes_edit.text.trim().to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.rename_or_move_folder(
            vault_id,
            folder_id,
            new_parent,
            &new_name,
            Some(&icon),
            (!notes.is_empty()).then_some(notes.as_str()),
            rv,
        )) {
            Ok(f) => {
                self.active_modal = ActiveModal::None;
                self.set_info(format!(
                    "Updated group '{}' (paths cascaded).",
                    f.name.as_deref().unwrap_or("group")
                ));
            }
            Err(e) => {
                self.group_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn trash_group_modal(&mut self, folder_id: Id) {
        self.group_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.trash_group(vault_id, folder_id, rv)) {
            Ok(()) => {
                self.active_modal = ActiveModal::None;
                self.set_info("Group moved to trash.");
            }
            Err(e) => {
                self.group_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_create_and_link_passkey(&mut self, login_id: Id) {
        self.passkey_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let rp_id = self.passkey_modal.rp_id_edit.text.trim().to_owned();
        let user_name = self.passkey_modal.user_name_edit.text.trim().to_owned();
        if rp_id.is_empty() || user_name.is_empty() {
            self.passkey_modal.error = Some("rp_id and user_name are required.".to_owned());
            return;
        }
        let rp_name = if self.passkey_modal.rp_name_edit.text.trim().is_empty() {
            rp_id.clone()
        } else {
            self.passkey_modal.rp_name_edit.text.trim().to_owned()
        };
        let alg = if self.passkey_modal.alg_is_ed25519 {
            PasskeyAlg::Ed25519
        } else {
            PasskeyAlg::Es256
        };
        let folder_id = self.backend.selected_folder_id();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_and_link_passkey_to_login(
            vault_id, login_id, folder_id, &rp_id, &rp_name, &user_name, alg,
        )) {
            Ok(pk) => {
                self.passkey_modal.rp_id_edit.replace_text("");
                self.passkey_modal.rp_name_edit.replace_text("");
                self.passkey_modal.user_name_edit.replace_text("");
                self.active_modal = ActiveModal::None;
                self.set_info(format!("Created & linked passkey '{}'.", pk.path));
            }
            Err(e) => {
                self.passkey_modal.error = Some(e.to_string());
            }
        }
    }

    pub(crate) fn submit_link_existing_passkey(&mut self, login_id: Id) {
        self.passkey_modal.error = None;
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let Some(pk_id) = self.passkey_modal.selected_existing_passkey_id else {
            self.passkey_modal.error = Some("Select a Passkey to link.".to_owned());
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .link_existing_passkey_to_login(vault_id, login_id, pk_id),
        ) {
            Ok(()) => {
                self.active_modal = ActiveModal::None;
                self.set_info("Linked passkey to Login.");
            }
            Err(e) => {
                self.passkey_modal.error = Some(e.to_string());
            }
        }
    }
}
