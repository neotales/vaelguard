//! Right-pane detail inspector for Secrets, Certificates, and Keys.
//! Masked until revealed; encrypted notes/fields toggle per field; passkey
//! private material is never rendered (only non-secret RP metadata).

use std::path::PathBuf;
use std::sync::Arc;

use super::controls::{Button, TextArea, TextInput, inset_well};
use super::{
    heading_style, kind_icon_slug, kind_label, meta_row, render_entry_icon, secure_revealed_text,
};
use rune::{El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{
    ButtonVariant, Checkbox, ControlSize, Divider, Field, Kit, SegmentedControl, Select,
    SelectAppearance,
};
use vaelguard_core::api::{
    Base64Bytes, CreateCertDto, SecretFieldDto, SecretTagDto, UpdateCertDto, UpdateKeyDto,
    WireSecretText,
};
use vaelguard_core::{
    BUILTIN_ICONS, EncryptionMode, FieldTypeHint, Id, PathSegment, SecretAddressWrite, SecretKey,
    ShareDomain,
};

use crate::backend::{BackendMode, classify_expiry, format_public_key_bytes};
use crate::state::{
    ActiveModal, DesktopApp, DestructiveAction, DetailMoveState, DomainView, ImportModalKind,
    OpenDropdown, RightPaneView, SecretViewMode,
};
use crate::ui::key_usage_label;

fn section_heading(k: &Kit, label: &str) -> El {
    text(label.to_owned())
        .font(k.ty.ui_medium)
        .color(k.c.text_base)
}

fn sorted_groups(s: &DesktopApp) -> Vec<vaelguard_core::api::GroupDto> {
    let mut groups = s.backend.groups().to_vec();
    groups.sort_by_key(|g| (g.sort_order, g.id));
    groups
}

pub(crate) fn build_detail_view(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    match s.domain_view {
        DomainView::Certs => build_cert_detail(s, k),
        DomainView::Keys => build_key_detail(s, k),
        DomainView::Secrets => build_secret_detail(s, k, overlays),
    }
}

fn shell(_k: &Kit, key: &'static str, body: El) -> El {
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .padding(18.0)
        .gap(12.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(body)
}

fn empty_state(k: &Kit, msg: &str) -> El {
    col().w_full().gap(8.0).child(
        text(msg.to_owned())
            .font(k.ty.ui)
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    )
}

// ---------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------

fn build_secret_detail(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let Some(detail) = s.backend.selected_detail() else {
        let mut body = col()
            .w_full()
            .gap(10.0)
            .child(empty_state(k, "Select an entry to view its details."));
        if s.backend.selected_vault_id().is_some() {
            body = body.child(
                Button::new("New Entry")
                    .variant(ButtonVariant::Contrast)
                    .on_press(|s: &mut DesktopApp| s.open_create_editor("login"))
                    .build(k)
                    .key("detail-empty-new-entry-btn"),
            );
        }
        return shell(k, "detail-view", body);
    };
    let secret = &detail.secret;
    let secret_id = secret.id;
    let template = s
        .backend
        .template_for(&secret.secret_type, secret.template_revision);
    let revealed = s.backend.revealed().filter(|r| r.secret_id == secret_id);
    let is_revealed = revealed.is_some();

    let mut body = col().w_full().gap(12.0).child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                render_entry_icon(
                    s,
                    secret.icon_id.as_deref(),
                    kind_icon_slug(&secret.secret_type),
                    20.0,
                    c.text_base,
                )
                .a11y_hidden(),
            )
            .child(
                col()
                    .grow(1.0)
                    .shrink()
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(secret.leaf_key.as_str())
                            .role("heading")
                            .level(2)
                            .font(heading_style())
                            .color(c.text_base)
                            .truncate()
                            .a11y_hidden(),
                    )
                    .child(
                        text(secret.key.clone())
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .truncate()
                            .help_when_truncated(secret.key.as_str())
                            .a11y_hidden(),
                    ),
            )
            .child(
                Button::new("Edit")
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut DesktopApp| s.open_edit_editor())
                    .build(k)
                    .key("detail-edit-btn"),
            )
            .child(
                Button::new("Move / Rename")
                    .variant(ButtonVariant::GhostMuted)
                    .on_press(|s: &mut DesktopApp| s.toggle_detail_move())
                    .build(k)
                    .key("detail-move-toggle-btn"),
            )
            .child(
                Button::new("Trash")
                    .variant(ButtonVariant::Danger)
                    .on_press({
                        let trash_label = secret.leaf_key.clone();
                        move |s: &mut DesktopApp| {
                            s.active_modal =
                                ActiveModal::ConfirmDestructive(DestructiveAction::TrashSecret {
                                    secret_id,
                                    label: trash_label.clone(),
                                });
                        }
                    })
                    .build(k)
                    .key("detail-trash-btn"),
            ),
    );

    if s.detail_move.open {
        body = body.child(build_detail_move_bar(s, k, overlays));
    }

    let type_label = template.map_or_else(
        || kind_label(&secret.secret_type).to_owned(),
        |t| t.display_name.clone(),
    );
    body = body
        .child(meta_row(k, "Type", &type_label))
        .child(meta_row(k, "Key", &secret.key))
        .child(meta_row(k, "Version", &format!("v{}", secret.row_version)));
    if let Some(username) = &secret.username {
        body = body.child(meta_row(k, "Username", username));
    }
    if let Some(url) = &secret.url {
        body = body.child(meta_row(k, "URL", url));
    }
    let group_label = match secret.group_id {
        Some(gid) => {
            let path = s.backend.group_display_path(gid);
            if path.is_empty() {
                "Root".to_owned()
            } else {
                path
            }
        }
        None => "Root".to_owned(),
    };
    body = body.child(meta_row(k, "Group", &group_label));
    body = body.child(meta_row(k, "Updated", &secret.updated_at));
    if let Some(exp) = &secret.expires_at {
        let state_text = match classify_expiry(Some(exp.as_str())) {
            crate::backend::ExpiryState::Expired => " (expired)",
            crate::backend::ExpiryState::ExpiringSoon => " (expiring soon)",
            _ => "",
        };
        body = body.child(meta_row(k, "Expires", &format!("{exp}{state_text}")));
    }
    if secret.disabled {
        body = body.child(meta_row(k, "Status", "Disabled"));
    }

    // Primary value.
    let value_label = template.map_or_else(|| "Value".to_owned(), |t| t.value_label.clone());
    let mut value_section = col()
        .w_full()
        .gap(6.0)
        .child(section_heading(k, &value_label));
    if let Some(rev) = revealed {
        if let Some(txt) = rev.value_text() {
            value_section = value_section.child(
                col()
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(k.radius.sm)
                    .fill(c.layer_02)
                    .border(1.0, c.border_base)
                    .child(secure_revealed_text(
                        txt.as_str(),
                        "Secret value",
                        k.ty.body.mono(),
                        c.text_base,
                    )),
            );
        } else if rev.value.len() <= 512 {
            let hex = crate::backend::reveal::hex_encode_lower_secret(rev.value.expose());
            value_section = value_section.child(secure_revealed_text(
                hex.as_str(),
                "Secret value (hex)",
                k.ty.body.mono(),
                c.text_base,
            ));
        } else {
            value_section = value_section.child(
                text(format!("Binary value ({} bytes)", rev.value.len()))
                    .font(k.ty.small.mono())
                    .color(c.text_muted),
            );
        }
    } else {
        value_section =
            value_section.child(text("••••••••").font(k.ty.body.mono()).color(c.text_muted));
    }
    value_section = value_section.child(
        row()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new(if is_revealed { "Hide" } else { "Reveal" })
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut DesktopApp| s.toggle_reveal())
                    .build(k)
                    .key("detail-reveal-toggle-btn"),
            )
            .child(
                Button::new("Copy (30s)")
                    .variant(ButtonVariant::Outline)
                    .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.copy_revealed_secret(tx))
                    .build(k)
                    .key("detail-copy-btn"),
            ),
    );
    body = body.child(value_section);

    // SSH public key (public material only).
    if let Some(rev) = revealed {
        if let Some(pubkey) = rev.formatted_public_key() {
            let pubkey_copy = pubkey.clone();
            body = body.child(
                col()
                    .w_full()
                    .gap(6.0)
                    .child(section_heading(k, "SSH Public Key"))
                    .child(
                        text(pubkey)
                            .font(k.ty.small.mono())
                            .color(c.text_base)
                            .wrap()
                            .w_full(),
                    )
                    .child(
                        row().gap(8.0).child(
                            Button::new("Copy Public Key")
                                .variant(ButtonVariant::GhostMuted)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_non_secret_with_ttl(
                                        tx,
                                        &pubkey_copy,
                                        "SSH public key copied (30s).",
                                    );
                                })
                                .build(k)
                                .key("detail-copy-pubkey-btn"),
                        ),
                    ),
            );
        }
        // Notes (revealed via the main Reveal action; per-field hide toggle).
        if let Some(notes) = &rev.notes
            && !notes.as_str().is_empty()
        {
            let hidden = s.revealed_hidden_fields.contains("notes");
            let mut notes_section = col().w_full().gap(6.0).child(section_heading(k, "Notes"));
            if hidden {
                notes_section = notes_section.child(
                    row()
                        .gap(8.0)
                        .center_y()
                        .child(text("••••••••").font(k.ty.body.mono()).color(c.text_muted))
                        .child(
                            Button::new("Show Notes")
                                .variant(ButtonVariant::GhostMuted)
                                .on_press(|s: &mut DesktopApp| {
                                    s.revealed_hidden_fields.remove("notes");
                                })
                                .build(k)
                                .key("detail-show-notes-btn"),
                        ),
                );
            } else {
                notes_section = notes_section
                    .child(secure_revealed_text(
                        notes.as_str(),
                        "Secret notes",
                        k.ty.ui,
                        c.text_base,
                    ))
                    .child(
                        row().gap(8.0).child(
                            Button::new("Hide Notes")
                                .variant(ButtonVariant::GhostMuted)
                                .on_press(|s: &mut DesktopApp| {
                                    s.revealed_hidden_fields.insert("notes".to_owned());
                                })
                                .build(k)
                                .key("detail-hide-notes-btn"),
                        ),
                    );
            }
            body = body.child(notes_section);
        }
    }

    body = body
        .child(Divider::horizontal().build(k))
        .child(build_custom_fields_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_otp_section(s, k, detail))
        .child(Divider::horizontal().build(k))
        .child(build_tags_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_attachments_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_versions_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_icon_section(s, k, secret.icon_id.as_deref()))
        .child(Divider::horizontal().build(k))
        .child(build_share_section(
            s,
            k,
            secret_id,
            secret.row_version,
            &secret.leaf_key,
        ));

    shell(k, "detail-view", body)
}

fn build_detail_move_bar(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let groups = sorted_groups(s);
    let mut labels: Vec<String> = vec!["Root".to_owned()];
    labels.extend(groups.iter().map(|g| {
        if g.full_prefix.is_empty() {
            g.name.clone()
        } else {
            g.full_prefix.clone()
        }
    }));
    let current_idx = match s.detail_move.group_id {
        Some(gid) => groups.iter().position(|g| g.id == gid).map_or(0, |i| i + 1),
        None => 0,
    };
    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let groups_for_choose = groups.clone();
    let mode_idx = match s.detail_move.view_mode {
        SecretViewMode::Tree => 0,
        SecretViewMode::FlatKv => 1,
    };
    let key_label = match s.detail_move.view_mode {
        SecretViewMode::Tree => "Leaf key",
        SecretViewMode::FlatKv => "Full key",
    };
    col()
        .key("detail-move-bar")
        .w_full()
        .padding(10.0)
        .gap(8.0)
        .radius(k.radius.sm)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            text("Move / Rename")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    SegmentedControl::new(&["Tree", "Flat K/V"], Some(mode_idx))
                        .label("Addressing")
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.detail_move.view_mode = if idx == 1 {
                                SecretViewMode::FlatKv
                            } else {
                                SecretViewMode::Tree
                            };
                        })
                        .build(k)
                        .key("detail-move-mode"),
                )
                .child(
                    Select::new("detail-move-group", &refs)
                        .label("Target group")
                        .current(Some(&labels[current_idx]))
                        .appearance(SelectAppearance::Field)
                        .width(220.0)
                        .open(s.open_dropdown == OpenDropdown::DetailMoveGroup)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::DetailMoveGroup {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::DetailMoveGroup
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::DetailMoveGroup {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(move |s: &mut DesktopApp, value, _| {
                            let pos = labels.iter().position(|l| l == value).unwrap_or(0);
                            s.detail_move.group_id =
                                pos.checked_sub(1).map(|i| groups_for_choose[i].id);
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), overlays),
                ),
        )
        .child(
            Field::new()
                .label(key_label)
                .control(
                    TextInput::new(&s.detail_move.key_edit)
                        .label(key_label)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.detail_move.key_edit)
                        .build(k)
                        .key("detail-move-key-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Apply Move")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.apply_detail_move_rename())
                        .build(k)
                        .key("detail-move-apply-btn"),
                )
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .on_press(|s: &mut DesktopApp| s.detail_move.open = false)
                        .build(k)
                        .key("detail-move-cancel-btn"),
                ),
        )
}

fn field_type_label(hint: FieldTypeHint) -> &'static str {
    match hint {
        FieldTypeHint::Text => "Text",
        FieldTypeHint::Secret => "Secret",
        FieldTypeHint::Password => "Password",
        FieldTypeHint::Date => "Date",
        FieldTypeHint::Number => "Number",
        FieldTypeHint::Totp => "TOTP",
        FieldTypeHint::Hotp => "HOTP",
        FieldTypeHint::Url => "URL",
        FieldTypeHint::Email => "Email",
        FieldTypeHint::Multiline => "Multiline",
        FieldTypeHint::Passkey => "Passkey",
        FieldTypeHint::RecoveryCodes => "Recovery codes",
        FieldTypeHint::SshPublicKey => "SSH public key",
    }
}

fn build_custom_fields_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let Some(detail) = s.backend.selected_detail() else {
        return col().w_full();
    };
    let secret_id = detail.secret.id;
    let mut section = col()
        .w_full()
        .gap(8.0)
        .child(section_heading(k, "Custom Fields"));
    if detail.fields.is_empty() {
        section = section.child(
            text("No custom fields.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    let revealed_id = s
        .backend
        .revealed()
        .filter(|r| r.secret_id == secret_id)
        .map(|r| r.secret_id);
    for field in &detail.fields {
        let name = field.name.clone();
        let label = field.label.clone().unwrap_or_else(|| field.name.clone());
        let mut row_col = col().w_full().gap(3.0).child(
            row()
                .gap(8.0)
                .center_y()
                .child(text(label).font(k.ty.small_medium).color(c.text_base))
                .child(
                    text(format!(
                        "{} · {}",
                        field.name,
                        field_type_label(field.type_hint)
                    ))
                    .font(k.ty.small.mono())
                    .color(c.text_muted),
                )
                .child(
                    text(if field.encrypted || field.type_hint.must_be_sealed() {
                        "Encrypted"
                    } else {
                        "Plaintext"
                    })
                    .font(k.ty.small)
                    .color(c.text_muted),
                )
                .child(el().grow(1.0))
                .child(
                    Button::new("Remove")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press({
                            let name = name.clone();
                            move |s: &mut DesktopApp| s.delete_custom_field_action(&name)
                        })
                        .build(k)
                        .key(format!("detail-field-remove-{name}")),
                ),
        );
        if field.type_hint == FieldTypeHint::Passkey {
            // Never render raw passkey JSON (contains private material).
            if let Some(rev) = s.backend.revealed().filter(|r| r.secret_id == secret_id)
                && let Some(pk) = rev.passkey_json()
            {
                for key in ["rp_id", "rp_name", "user_name"] {
                    if let Some(v) = pk.get(key).and_then(serde_json::Value::as_str) {
                        row_col = row_col.child(meta_row(k, key, v));
                    }
                }
            }
            row_col = row_col.child(
                text("Private key material is sealed and is not shown.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        } else if let Some(rev) = s.backend.revealed().filter(|r| r.secret_id == secret_id) {
            if let Some(fv) = rev.field(&field.name) {
                let hidden = field.encrypted && s.revealed_hidden_fields.contains(&field.name);
                if hidden {
                    row_col = row_col.child(
                        row()
                            .gap(8.0)
                            .center_y()
                            .child(text("••••••••").font(k.ty.body.mono()).color(c.text_muted))
                            .child(
                                Button::new("Show")
                                    .variant(ButtonVariant::GhostMuted)
                                    .control_size(ControlSize::Mini)
                                    .on_press({
                                        let n = field.name.clone();
                                        move |s: &mut DesktopApp| {
                                            s.revealed_hidden_fields.remove(&n);
                                        }
                                    })
                                    .build(k)
                                    .key(format!("detail-field-show-{name}")),
                            ),
                    );
                } else {
                    let copy_text = fv.copyable_text();
                    let mut actions = row().gap(8.0).flex_wrap();
                    if let Some(txt) = copy_text {
                        actions = actions.child(
                            Button::new("Copy (30s)")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &txt,
                                        "Field copied to clipboard (30s).",
                                    );
                                })
                                .build(k)
                                .key(format!("detail-field-copy-{name}")),
                        );
                    }
                    if field.encrypted {
                        let n = field.name.clone();
                        actions = actions.child(
                            Button::new("Hide")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut DesktopApp| {
                                    s.revealed_hidden_fields.insert(n.clone());
                                })
                                .build(k)
                                .key(format!("detail-field-hide-{name}")),
                        );
                    }
                    row_col = row_col
                        .child(secure_revealed_text(
                            fv.as_display_text(),
                            &format!("Field {name}"),
                            k.ty.ui,
                            c.text_base,
                        ))
                        .child(actions);
                }
            } else {
                row_col =
                    row_col.child(text("••••••••").font(k.ty.body.mono()).color(c.text_muted));
            }
        } else {
            row_col = row_col.child(text("••••••••").font(k.ty.body.mono()).color(c.text_muted));
        }
        let _ = revealed_id;
        section = section.child(row_col);
    }

    section.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                TextInput::new(&s.custom_field_name_edit)
                    .label("New field name")
                    .placeholder("field_name")
                    .width(Some(150.0))
                    .on_edit(|s: &mut DesktopApp| &mut s.custom_field_name_edit)
                    .build(k)
                    .key("detail-add-field-name"),
            )
            .child(
                TextInput::new(&s.custom_field_value_edit)
                    .label("New field value")
                    .placeholder("Value")
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.custom_field_value_edit)
                    .build(k)
                    .key("detail-add-field-value")
                    .grow(1.0)
                    .shrink(),
            )
            .child(
                Checkbox::new(s.custom_field_encrypted)
                    .label("Encrypted")
                    .on_toggle(|s: &mut DesktopApp| {
                        s.custom_field_encrypted = !s.custom_field_encrypted;
                    })
                    .build(k)
                    .key("detail-add-field-encrypted"),
            )
            .child(
                Button::new("Add Field")
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut DesktopApp| s.add_custom_field_action())
                    .build(k)
                    .key("detail-add-field-btn"),
            ),
    )
}

fn build_otp_section(s: &DesktopApp, k: &Kit, detail: &vaelguard_core::api::SecretDetailDto) -> El {
    let c = &k.c;
    let has_totp = detail
        .fields
        .iter()
        .any(|f| f.type_hint == FieldTypeHint::Totp);
    let has_hotp = detail
        .fields
        .iter()
        .any(|f| f.type_hint == FieldTypeHint::Hotp);
    if !has_totp && !has_hotp {
        return col().w_full();
    }
    let mut section = col()
        .w_full()
        .gap(8.0)
        .child(section_heading(k, "One-Time Codes"));
    let mut actions = row().gap(8.0).flex_wrap();
    if has_totp {
        actions = actions.child(
            Button::new("Compute TOTP")
                .variant(ButtonVariant::Outline)
                .on_press(|s: &mut DesktopApp| s.compute_totp_action())
                .build(k)
                .key("detail-totp-btn"),
        );
    }
    if has_hotp {
        actions = actions.child(
            Button::new("Advance HOTP")
                .variant(ButtonVariant::Outline)
                .on_press(|s: &mut DesktopApp| s.advance_hotp_action())
                .build(k)
                .key("detail-hotp-btn"),
        );
    }
    section = section.child(actions);
    if let Some(totp) = s.backend.totp_code() {
        let remaining = s.backend.totp_remaining_secs();
        let ttl_text = remaining.map_or_else(
            || s.backend.totp_ttl_label().to_owned(),
            |secs| format!("expires in {secs}s"),
        );
        section = section
            .child(secure_revealed_text(
                totp.code.as_str(),
                "TOTP code",
                k.ty.body.mono(),
                c.text_base,
            ))
            .child(text(ttl_text).font(k.ty.small.mono()).color(c.text_muted));
    }
    if let Some(hotp) = s.backend.hotp_code() {
        section = section.child(secure_revealed_text(
            hotp.as_str(),
            "HOTP code",
            k.ty.body.mono(),
            c.text_base,
        ));
    }
    section
}

fn build_tags_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col().w_full().gap(8.0).child(section_heading(k, "Tags"));
    let tags = s.backend.selected_secret_tags().to_vec();
    if tags.is_empty() {
        section = section.child(text("No tags.").font(k.ty.small).color(c.text_faint));
    }
    for tag in &tags {
        let pair = tag.as_pair();
        let tag_owned = tag.clone();
        section = section.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(pair.clone())
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Remove")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.remove_tag_action(&tag_owned))
                        .build(k)
                        .key(format!("detail-tag-remove-{pair}")),
                ),
        );
    }
    section.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.detail_tag_key_edit)
                    .label("Tag key")
                    .placeholder("key")
                    .width(Some(140.0))
                    .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_key_edit)
                    .build(k)
                    .key("detail-tag-key-input"),
            )
            .child(
                TextInput::new(&s.detail_tag_value_edit)
                    .label("Tag value")
                    .placeholder("value")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_value_edit)
                    .build(k)
                    .key("detail-tag-value-input")
                    .grow(1.0)
                    .shrink(),
            )
            .child(
                Button::new("Add Tag")
                    .variant(ButtonVariant::Outline)
                    .on_press(|s: &mut DesktopApp| s.add_tag_action())
                    .build(k)
                    .key("detail-add-tag-btn"),
            ),
    )
}

fn build_attachments_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col()
        .w_full()
        .gap(8.0)
        .child(section_heading(k, "Attachments"));
    let attachments = s.backend.selected_attachments().to_vec();
    if attachments.is_empty() {
        section = section.child(text("No attachments.").font(k.ty.small).color(c.text_faint));
    }
    for att in &attachments {
        let att_id = att.attachment_id;
        let secret_id = s.backend.selected_detail().map(|d| d.secret.id);
        let label = att.filename.clone().unwrap_or_else(|| att.name.clone());
        let delete_label = label.clone();
        let media = att.media_type.clone().unwrap_or_default();
        section = section.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .child(
                            text(label.clone())
                                .font(k.ty.small_medium)
                                .color(c.text_base)
                                .truncate()
                                .a11y_hidden(),
                        )
                        .child(
                            text(format!(
                                "{} bytes{}",
                                att.byte_len,
                                if media.is_empty() {
                                    String::new()
                                } else {
                                    format!(" · {media}")
                                }
                            ))
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .a11y_hidden(),
                        ),
                )
                .child(
                    Button::new("Export")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.export_attachment_action(att_id))
                        .build(k)
                        .key(format!("detail-attachment-export-{att_id}")),
                )
                .child(
                    Button::new("Delete")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            if let Some(secret_id) = secret_id {
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::DeleteAttachment {
                                        secret_id,
                                        attachment_id: att_id,
                                        label: delete_label.clone(),
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key(format!("detail-attachment-delete-{att_id}")),
                ),
        );
    }
    section.child(
        col()
            .w_full()
            .gap(8.0)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.attachment_src_path_edit)
                            .label("Attachment file path")
                            .placeholder("/path/to/file")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.attachment_src_path_edit)
                            .build(k)
                            .key("detail-attachment-src-input")
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        TextInput::new(&s.attachment_export_path_edit)
                            .label("Export destination path")
                            .placeholder("/path/to/save")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.attachment_export_path_edit)
                            .build(k)
                            .key("detail-attachment-export-input")
                            .grow(1.0)
                            .shrink(),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.attachment_content_type_edit)
                            .label("Content type")
                            .width(Some(220.0))
                            .on_edit(|s: &mut DesktopApp| &mut s.attachment_content_type_edit)
                            .build(k)
                            .key("detail-attachment-type-input"),
                    )
                    .child(
                        Button::new("Attach File")
                            .variant(ButtonVariant::Outline)
                            .on_press(|s: &mut DesktopApp| s.attach_file_action())
                            .build(k)
                            .key("detail-attachment-attach-btn"),
                    ),
            ),
    )
}

fn build_versions_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let Some(detail) = s.backend.selected_detail() else {
        return col().w_full();
    };
    let secret_id = detail.secret.id;
    let mut section = col()
        .w_full()
        .gap(8.0)
        .child(section_heading(k, "Version History"));
    let versions = s.backend.selected_versions().to_vec();
    if versions.is_empty() {
        section = section.child(
            text("No version history.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    for v in &versions {
        let row_version = v.row_version;
        section = section.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!("v{row_version} · {}", v.recorded_at))
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .grow(1.0)
                        .truncate()
                        .a11y_hidden(),
                )
                .child(
                    Button::new("Inspect")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.inspect_version_action(secret_id, row_version);
                        })
                        .build(k)
                        .key(format!("detail-version-inspect-{row_version}")),
                )
                .child(
                    Button::new("Copy (30s)")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                            s.copy_version_action(secret_id, row_version, tx);
                        })
                        .build(k)
                        .key(format!("detail-version-copy-{row_version}")),
                )
                .child(
                    Button::new("Restore")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.active_modal = ActiveModal::ConfirmDestructive(
                                DestructiveAction::RestoreVersion {
                                    secret_id,
                                    version_num: row_version,
                                    label: format!("v{row_version}"),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("detail-version-restore-{row_version}")),
                ),
        );
    }
    section
}

fn build_icon_section(_s: &DesktopApp, k: &Kit, active_icon: Option<&str>) -> El {
    let c = &k.c;
    let mut section = col().w_full().gap(8.0).child(section_heading(k, "Icon"));
    let mut grid = row().w_full().gap(6.0).flex_wrap();
    grid = grid.child(
        Button::new("None")
            .variant(if active_icon.is_none() {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::GhostMuted
            })
            .control_size(ControlSize::Mini)
            .on_press(|s: &mut DesktopApp| s.set_selected_secret_icon(None))
            .build(k)
            .key("detail-icon-none-btn"),
    );
    for slug in BUILTIN_ICONS {
        let active = active_icon == Some(slug);
        grid = grid.child(
            Button::new(slug)
                .icon(super::builtin_svg_icon(slug))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::GhostMuted
                })
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut DesktopApp| {
                    s.set_selected_secret_icon(Some(slug.to_owned()));
                })
                .build(k)
                .key(format!("detail-icon-{slug}")),
        );
    }
    section = section.child(grid);
    let _ = c;
    section
}

fn shareable(s: &DesktopApp) -> bool {
    s.backend.mode() == BackendMode::Remote
        && s.backend
            .selected_vault()
            .is_some_and(|v| v.encryption_mode == EncryptionMode::ServerSealed)
}

fn build_share_section(
    s: &DesktopApp,
    k: &Kit,
    item_id: Id,
    _row_version: u64,
    _label: &str,
) -> El {
    let c = &k.c;
    if !shareable(s) {
        return col().w_full();
    }
    let mut section = col()
        .w_full()
        .gap(8.0)
        .child(section_heading(k, "Expiring Member Share Links"));
    section = section.child(
        row()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new("Create Share Link…")
                    .variant(ButtonVariant::Outline)
                    .on_press(move |s: &mut DesktopApp| {
                        s.member_share_modal
                            .item_id_edit
                            .replace_text(item_id.to_string());
                        if let Some(vid) = s.backend.selected_vault_id() {
                            s.member_share_modal
                                .vault_id_edit
                                .replace_text(vid.to_string());
                        }
                        s.member_share_modal.domain = ShareDomain::Secret;
                        s.active_modal = ActiveModal::MemberShareCreate;
                    })
                    .build(k)
                    .key("detail-create-share-btn"),
            )
            .child(
                Button::new("Refresh Shares")
                    .variant(ButtonVariant::GhostMuted)
                    .on_press(|s: &mut DesktopApp| s.refresh_member_shares_action())
                    .build(k)
                    .key("detail-refresh-shares-btn"),
            ),
    );
    for share in s.backend.member_shares() {
        if share.item_id != item_id || share.revoked_at.is_some() {
            continue;
        }
        let share_id = share.share_id;
        section = section.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!(
                        "Expires {} · {} views",
                        share.expires_at, share.view_count
                    ))
                    .font(k.ty.small.mono())
                    .color(c.text_muted)
                    .grow(1.0)
                    .truncate()
                    .a11y_hidden(),
                )
                .child(
                    Button::new("Revoke")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.active_modal = ActiveModal::ConfirmDestructive(
                                DestructiveAction::RevokeMemberShare {
                                    share_id,
                                    label: share_id.to_string(),
                                },
                            );
                        })
                        .build(k)
                        .key(format!("detail-share-revoke-{share_id}")),
                ),
        );
    }
    section
}

// ---------------------------------------------------------------------------
// Certificates
// ---------------------------------------------------------------------------

fn build_cert_detail(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let selected = s
        .selected_cert_id
        .and_then(|id| s.certs.iter().find(|cert| cert.id == id).cloned());
    let mut body = col().w_full().gap(12.0);
    if let Some(cert) = selected {
        let cert_id = cert.id;
        body = body
            .child(
                text(cert.name.as_str())
                    .role("heading")
                    .level(2)
                    .font(heading_style())
                    .color(c.text_base),
            )
            .child(meta_row(k, "Subject", &cert.subject))
            .child(meta_row(k, "Issuer", &cert.issuer))
            .child(meta_row(k, "Serial", &cert.serial))
            .child(meta_row(k, "Fingerprint (SHA-256)", &cert.fingerprint))
            .child(meta_row(k, "Valid from", &cert.not_before))
            .child(meta_row(k, "Valid until", &cert.not_after));
        if cert.disabled {
            body = body.child(meta_row(k, "Status", "Disabled"));
        }
        let paired = cert.key_id.and_then(|kid| {
            s.keys
                .iter()
                .find(|key| key.id == kid)
                .map(|key| key.name.as_str())
        });
        if let Some(name) = paired {
            body = body.child(meta_row(k, "Paired key", name));
        }
        if let Some(revealed_cert) = s.backend.revealed_cert().filter(|d| d.cert.id == cert_id)
            && let Some(leaf) = &revealed_cert.leaf
        {
            let leaf_text = cert_leaf_text(&leaf.0);
            body = body.child(section_heading(k, "Certificate")).child(
                text(leaf_text)
                    .font(k.ty.small.mono())
                    .color(c.text_base)
                    .wrap()
                    .w_full(),
            );
        }
        body = body
            .child(Divider::horizontal().build(k))
            .child(section_heading(k, "Edit Certificate"))
            .child(cert_key_edit_fields(s, k))
            .child(
                row()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        Button::new("Save Changes")
                            .variant(ButtonVariant::Contrast)
                            .on_press(move |s: &mut DesktopApp| s.save_cert_edit_action(cert_id))
                            .build(k)
                            .key("cert-save-btn"),
                    )
                    .child(
                        Button::new(if cert.disabled { "Enable" } else { "Disable" })
                            .variant(ButtonVariant::Outline)
                            .on_press(move |s: &mut DesktopApp| {
                                s.set_cert_disabled_action(cert_id, !cert.disabled)
                            })
                            .build(k)
                            .key("cert-toggle-disabled-btn"),
                    )
                    .child(
                        Button::new("Export…")
                            .variant(ButtonVariant::Outline)
                            .on_press(move |s: &mut DesktopApp| s.open_export_modal(cert_id, true))
                            .build(k)
                            .key("cert-export-btn"),
                    )
                    .child(
                        Button::new("Trash")
                            .variant(ButtonVariant::Danger)
                            .on_press(move |s: &mut DesktopApp| {
                                let label = s
                                    .certs
                                    .iter()
                                    .find(|cert| cert.id == cert_id)
                                    .map_or_else(String::new, |cert| cert.name.clone());
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::DeleteCert { cert_id, label },
                                );
                            })
                            .build(k)
                            .key("cert-trash-btn"),
                    ),
            )
            .child(share_button_row(
                s,
                k,
                cert_id,
                ShareDomain::Cert,
                "cert-create-share-btn",
            ));
        if !s.keys.is_empty() {
            let mut pair_row = row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(section_heading(k, "Pair with Key"));
            for key in &s.keys {
                let key_id = key.id;
                let key_name = key.name.clone();
                pair_row = pair_row.child(
                    Button::new(format!("Pair {key_name}"))
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.pair_cert_key_action(cert_id, key_id))
                        .build(k)
                        .key(format!("cert-pair-key-{key_id}")),
                );
            }
            body = body.child(pair_row);
        }
    } else {
        body = body
            .child(
                text("Certificates")
                    .role("heading")
                    .level(2)
                    .font(heading_style())
                    .color(c.text_base),
            )
            .child(text("Select a certificate, or add one below. Importing a PEM or PFX file is also available from the list.").font(k.ty.small).color(c.text_muted).wrap().w_full())
            .child(cert_key_edit_fields(s, k))
            .child(
                Field::new()
                    .label("Certificate PEM")
                    .control(
                        TextArea::new(&s.cert_leaf_pem_edit)
                            .label("Certificate PEM")
                            .placeholder("-----BEGIN CERTIFICATE-----")
                            .rows(8)
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.cert_leaf_pem_edit)
                            .build(k)
                            .key("cert-pem-input"),
                    )
                    .build(k),
            )
            .child(
                row()
                    .gap(8.0)
                    .child(
                        Button::new("Create Certificate")
                            .variant(ButtonVariant::Contrast)
                            .disabled(s.backend.selected_vault_id().is_none() || s.cert_leaf_pem_edit.text.trim().is_empty())
                            .on_press(|s: &mut DesktopApp| s.create_cert_from_pem_action())
                            .build(k)
                            .key("cert-create-btn"),
                    )
                    .child(
                        Button::new("Import File…")
                            .variant(ButtonVariant::Outline)
                            .disabled(!s.backend.has_direct_local_client())
                            .on_press(|s: &mut DesktopApp| {
                                s.open_import_modal(ImportModalKind::CertificateOrPfx);
                            })
                            .build(k)
                            .key("cert-import-btn"),
                    ),
            );
    }
    shell(k, "cert-detail-view", body)
}

fn cert_leaf_text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => format!("<{} bytes>", bytes.len()),
    }
}

fn cert_key_edit_fields(s: &DesktopApp, k: &Kit) -> El {
    col()
        .w_full()
        .gap(8.0)
        .child(
            Field::new()
                .label("Name")
                .control(
                    TextInput::new(&s.cert_key_name_edit)
                        .label("Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.cert_key_name_edit)
                        .build(k)
                        .key("cert-key-name-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Description")
                .control(
                    TextInput::new(&s.cert_key_desc_edit)
                        .label("Description")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.cert_key_desc_edit)
                        .build(k)
                        .key("cert-key-desc-input"),
                )
                .build(k),
        )
}

fn share_button_row(
    s: &DesktopApp,
    k: &Kit,
    item_id: Id,
    domain: ShareDomain,
    key: &'static str,
) -> El {
    if !shareable(s) {
        return col().w_full();
    }
    row().gap(8.0).child(
        Button::new("Create Share Link…")
            .variant(ButtonVariant::Outline)
            .on_press(move |s: &mut DesktopApp| {
                s.member_share_modal
                    .item_id_edit
                    .replace_text(item_id.to_string());
                if let Some(vid) = s.backend.selected_vault_id() {
                    s.member_share_modal
                        .vault_id_edit
                        .replace_text(vid.to_string());
                }
                s.member_share_modal.domain = domain;
                s.active_modal = ActiveModal::MemberShareCreate;
            })
            .build(k)
            .key(key.to_owned()),
    )
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

fn build_key_detail(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let selected = s
        .selected_key_id
        .and_then(|id| s.keys.iter().find(|key| key.id == id).cloned());
    let mut body = col().w_full().gap(12.0);
    if let Some(key) = selected {
        let key_id = key.id;
        let revoked = key.revoked_at.is_some();
        let kind_text = match key.key_kind {
            Some(kk) => crate::state::key_kind_label(kk).to_owned(),
            None => key.algorithm.clone(),
        };
        body = body
            .child(
                text(key.name.as_str())
                    .role("heading")
                    .level(2)
                    .font(heading_style())
                    .color(c.text_base),
            )
            .child(meta_row(k, "Usage", key_usage_label(key.key_usage)))
            .child(meta_row(k, "Kind", &kind_text))
            .child(meta_row(k, "Algorithm", &key.algorithm))
            .child(meta_row(k, "Fingerprint (SHA-256)", &key.fingerprint));
        if let Some(comment) = &key.comment
            && !comment.is_empty()
        {
            body = body.child(meta_row(k, "Comment", comment));
        }
        if let Some(at) = &key.revoked_at {
            body = body.child(meta_row(k, "Revoked", at));
        }
        if let Some(exp) = &key.expires_at {
            body = body.child(meta_row(k, "Expires", exp));
        }
        if let Some(pub_blob) = &key.public_blob
            && let Some(line) = format_public_key_bytes(
                key.key_usage,
                key.key_kind,
                &pub_blob.0,
                key.comment.as_deref(),
            )
        {
            let copy_line = line.clone();
            body = body
                .child(section_heading(k, "Public Key"))
                .child(
                    text(line)
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .wrap()
                        .w_full(),
                )
                .child(
                    row().gap(8.0).child(
                        Button::new("Copy Public Key")
                            .variant(ButtonVariant::GhostMuted)
                            .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                s.copy_non_secret_with_ttl(
                                    tx,
                                    &copy_line,
                                    "Public key copied (30s).",
                                );
                            })
                            .build(k)
                            .key("key-copy-pubkey-btn"),
                    ),
                );
        }
        // Private material.
        if revoked {
            body = body.child(
                text("Revoked keys cannot be revealed or exported.")
                    .font(k.ty.small)
                    .color(c.danger.fg)
                    .wrap()
                    .w_full(),
            );
        } else if let Some(revealed_key) = s.backend.revealed_key().filter(|d| d.key.id == key_id) {
            let mut priv_section = col()
                .w_full()
                .gap(6.0)
                .child(section_heading(k, "Private Key"));
            match &revealed_key.private_key {
                Some(bytes) => {
                    let raw = bytes.as_secret().expose();
                    match std::str::from_utf8(raw) {
                        Ok(text) => {
                            priv_section = priv_section.child(secure_revealed_text(
                                text,
                                "Private key",
                                k.ty.small.mono(),
                                c.text_base,
                            ));
                        }
                        Err(_) => {
                            priv_section = priv_section.child(
                                text(format!("Binary key material ({} bytes)", raw.len()))
                                    .font(k.ty.small.mono())
                                    .color(c.text_muted),
                            );
                        }
                    }
                }
                None => {
                    priv_section = priv_section.child(
                        text("No plaintext private key in this reveal.")
                            .font(k.ty.small)
                            .color(c.text_muted),
                    );
                }
            }
            priv_section = priv_section.child(
                row().gap(8.0).child(
                    Button::new("Hide Private Key")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| {
                            s.backend.hide_revealed();
                            s.set_info("Private key hidden and wiped from memory.");
                        })
                        .build(k)
                        .key("key-hide-private-btn"),
                ),
            );
            body = body.child(priv_section);
        } else {
            body = body.child(
                row().gap(8.0).child(
                    Button::new("Reveal Private Key")
                        .variant(ButtonVariant::Outline)
                        .on_press(move |s: &mut DesktopApp| s.reveal_key_action(key_id))
                        .build(k)
                        .key("key-reveal-private-btn"),
                ),
            );
        }
        body =
            body.child(Divider::horizontal().build(k))
                .child(section_heading(k, "Edit Key"))
                .child(cert_key_edit_fields(s, k))
                .child(
                    row()
                        .gap(8.0)
                        .flex_wrap()
                        .child(
                            Button::new("Save Changes")
                                .variant(ButtonVariant::Contrast)
                                .on_press(move |s: &mut DesktopApp| s.save_key_edit_action(key_id))
                                .build(k)
                                .key("key-save-btn"),
                        )
                        .child(
                            Button::new("Export…")
                                .variant(ButtonVariant::Outline)
                                .disabled(revoked)
                                .on_press(move |s: &mut DesktopApp| {
                                    s.open_export_modal(key_id, false)
                                })
                                .build(k)
                                .key("key-export-btn"),
                        )
                        .child(
                            Button::new("Revoke Key")
                                .variant(ButtonVariant::Danger)
                                .disabled(revoked)
                                .on_press(move |s: &mut DesktopApp| {
                                    let label = s
                                        .keys
                                        .iter()
                                        .find(|key| key.id == key_id)
                                        .map_or_else(String::new, |key| key.name.clone());
                                    s.active_modal = ActiveModal::ConfirmDestructive(
                                        DestructiveAction::RevokeKey { key_id, label },
                                    );
                                })
                                .build(k)
                                .key("key-revoke-btn"),
                        )
                        .child(
                            Button::new("Trash")
                                .variant(ButtonVariant::Danger)
                                .on_press(move |s: &mut DesktopApp| {
                                    let label = s
                                        .keys
                                        .iter()
                                        .find(|key| key.id == key_id)
                                        .map_or_else(String::new, |key| key.name.clone());
                                    s.active_modal = ActiveModal::ConfirmDestructive(
                                        DestructiveAction::DeleteKey { key_id, label },
                                    );
                                })
                                .build(k)
                                .key("key-trash-btn"),
                        ),
                )
                .child(share_button_row(
                    s,
                    k,
                    key_id,
                    ShareDomain::Key,
                    "key-create-share-btn",
                ));
    } else {
        body = body
            .child(
                text("Keys")
                    .role("heading")
                    .level(2)
                    .font(heading_style())
                    .color(c.text_base),
            )
            .child(empty_state(k, "Select a key to view its details."))
            .child(
                row()
                    .gap(8.0)
                    .flex_wrap()
                    .child(
                        Button::new("Generate Key…")
                            .variant(ButtonVariant::Contrast)
                            .disabled(s.backend.selected_vault_id().is_none())
                            .on_press(|s: &mut DesktopApp| s.open_keygen_modal(false))
                            .build(k)
                            .key("key-generate-btn"),
                    )
                    .child(
                        Button::new("Import File…")
                            .variant(ButtonVariant::Outline)
                            .disabled(!s.backend.has_direct_local_client())
                            .on_press(|s: &mut DesktopApp| {
                                s.open_import_modal(ImportModalKind::Key);
                            })
                            .build(k)
                            .key("key-import-btn"),
                    ),
            );
    }
    shell(k, "key-detail-view", body)
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

impl DesktopApp {
    pub(crate) fn select_cert(&mut self, cert_id: Id) {
        self.selected_cert_id = Some(cert_id);
        if let Some(cert) = self.certs.iter().find(|cert| cert.id == cert_id) {
            self.cert_key_name_edit.replace_text(cert.name.as_str());
            self.cert_key_desc_edit
                .replace_text(cert.description.as_deref().unwrap_or(""));
        }
        self.pane = RightPaneView::Detail;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reveal_cert(cert_id)) {
            Ok(_) => {}
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn select_key(&mut self, key_id: Id) {
        self.selected_key_id = Some(key_id);
        if let Some(key) = self.keys.iter().find(|key| key.id == key_id) {
            self.cert_key_name_edit.replace_text(key.name.as_str());
            self.cert_key_desc_edit
                .replace_text(key.description.as_deref().unwrap_or(""));
        }
        self.pane = RightPaneView::Detail;
    }

    pub(crate) fn toggle_detail_move(&mut self) {
        if self.detail_move.open {
            self.detail_move.open = false;
            return;
        }
        if let Some(detail) = self.backend.selected_detail() {
            let key_text = match self.secret_view_mode {
                SecretViewMode::Tree => detail.secret.leaf_key.clone(),
                SecretViewMode::FlatKv => detail.secret.key.clone(),
            };
            self.detail_move = DetailMoveState {
                open: true,
                group_id: detail.secret.group_id,
                key_edit: rune::TextEdit::new(key_text),
                view_mode: self.secret_view_mode,
            };
        }
    }

    pub(crate) fn apply_detail_move_rename(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let raw = self.detail_move.key_edit.text.trim().to_owned();
        if raw.is_empty() {
            self.set_error("Key is required for move/rename.");
            return;
        }
        let address = match self.detail_move.view_mode {
            SecretViewMode::Tree => match PathSegment::parse(&raw) {
                Ok(leaf) => SecretAddressWrite::ByGroup {
                    group_id: self.detail_move.group_id,
                    leaf_key: leaf,
                },
                Err(e) => {
                    self.set_error(format!("Invalid leaf key: {e}"));
                    return;
                }
            },
            SecretViewMode::FlatKv => match SecretKey::parse(&raw) {
                Ok(key) => SecretAddressWrite::ByKey {
                    key,
                    create_missing_groups: true,
                },
                Err(e) => {
                    self.set_error(format!("Invalid full key: {e}"));
                    return;
                }
            },
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.move_or_rename_secret(secret_id, address)) {
            Ok(updated) => {
                self.detail_move.open = false;
                self.backend.hide_revealed();
                self.set_info(format!("Moved/renamed to '{}'.", updated.key));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn inspect_version_action(&mut self, secret_id: Id, row_version: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.inspect_secret_version(secret_id, row_version)) {
            Ok(_) => {
                self.active_modal = ActiveModal::VersionInspect {
                    secret_id,
                    version_num: row_version,
                };
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn restore_version_action(&mut self, secret_id: Id, row_version: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.restore_secret_version(secret_id, row_version)) {
            Ok(()) => self.set_info(format!("Restored v{row_version} as the current version.")),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn copy_version_action(&mut self, secret_id: Id, row_version: u64, tx: &mut Tx) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.inspect_secret_version(secret_id, row_version)) {
            Ok(rev) => {
                let sec = rev.primary_secret_text();
                self.backend.clear_inspected_version();
                if let Some(val) = sec {
                    self.copy_secret_with_ttl(
                        tx,
                        &val,
                        &format!("Copied v{row_version} secret to clipboard (30s)."),
                    );
                } else {
                    self.set_info(format!("No copyable secret text on v{row_version}."));
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_selected_secret_icon(&mut self, icon_id: Option<String>) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_icon(secret_id, icon_id.as_deref())) {
            Ok(()) => self.set_info("Entry icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn add_tag_action(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let key = self.detail_tag_key_edit.text.trim().to_owned();
        let value = self.detail_tag_value_edit.text.trim().to_owned();
        if key.is_empty() || value.is_empty() {
            self.set_error("Tag key and value are required (key=value).");
            return;
        }
        let new_tag = match SecretTagDto::parse_pair(&format!("{key}={value}")) {
            Ok(tag) => tag,
            Err(_) => {
                self.set_error("Invalid tag: key must match [a-z0-9][a-z0-9._-]{0,63} and value 1..=128 bytes.");
                return;
            }
        };
        let mut tags = self.backend.selected_secret_tags().to_vec();
        tags.retain(|t| t.key != new_tag.key);
        tags.push(new_tag);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(secret_id, &tags)) {
            Ok(()) => {
                self.detail_tag_key_edit.replace_text("");
                self.detail_tag_value_edit.replace_text("");
                self.set_info("Tag added.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn remove_tag_action(&mut self, tag: &SecretTagDto) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let tags: Vec<SecretTagDto> = self
            .backend
            .selected_secret_tags()
            .iter()
            .filter(|t| *t != tag)
            .cloned()
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(secret_id, &tags)) {
            Ok(()) => self.set_info("Tag removed."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn add_custom_field_action(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let name = self.custom_field_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Custom field name is required.");
            return;
        }
        if vaelguard_core::FieldKey::parse(&name).is_err() {
            self.set_error(format!(
                "Invalid field key '{name}': must match [a-z][a-z0-9_]{{0,63}}."
            ));
            return;
        }
        let value_text = self.custom_field_value_edit.text.clone();
        let encrypted = self.custom_field_encrypted;
        let dto = SecretFieldDto {
            field_id: None,
            name: name.clone(),
            label: None,
            type_hint: if encrypted {
                FieldTypeHint::Secret
            } else {
                FieldTypeHint::Text
            },
            encrypted,
            sort_order: i64::try_from(detail.fields.len()).unwrap_or(i64::MAX),
            value: Some(WireSecretText::from_str_slice(&value_text)),
            sealed_value: None,
            seal_id: None,
            key_id: None,
            outer_key_id: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.put_secret_field(secret_id, dto)) {
            Ok(()) => {
                self.custom_field_name_edit.replace_text("");
                self.custom_field_value_edit.replace_text("");
                self.set_info("Custom field saved.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn delete_custom_field_action(&mut self, field_name: &str) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.delete_secret_field(secret_id, field_name)) {
            Ok(()) => {
                self.revealed_hidden_fields.remove(field_name);
                self.set_info("Custom field removed.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn attach_file_action(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let src_path = PathBuf::from(self.attachment_src_path_edit.text.trim());
        let content_type = if self.attachment_content_type_edit.text.trim().is_empty() {
            "application/octet-stream".to_owned()
        } else {
            self.attachment_content_type_edit.text.trim().to_owned()
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .attach_file(secret_id, &src_path, &content_type),
        ) {
            Ok(meta) => self.set_info(format!(
                "Encrypted attachment stored ({} bytes).",
                meta.byte_len
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn export_attachment_action(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let dest = PathBuf::from(self.attachment_export_path_edit.text.trim());
        if dest.as_os_str().is_empty() {
            self.set_error("Export destination path is required.");
            return;
        }
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .export_attachment(secret_id, attachment_id, &dest),
        ) {
            Ok(meta) => self.set_info(format!(
                "Saved decrypted attachment ({} bytes) to {}.",
                meta.byte_len,
                dest.display()
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn delete_attachment_action(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.delete_attachment(secret_id, attachment_id)) {
            Ok(()) => self.set_info("Attachment deleted."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn compute_totp_action(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.compute_totp(secret_id)) {
            Ok(_) => self.set_info("Computed live TOTP code."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn advance_hotp_action(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let secret_id = detail.secret.id;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.advance_hotp(secret_id)) {
            Ok(_) => self.set_info("Generated next HOTP code (counter persisted)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn save_cert_edit_action(&mut self, cert_id: Id) {
        let Some(cert) = self.certs.iter().find(|cert| cert.id == cert_id).cloned() else {
            return;
        };
        let name = self.cert_key_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Certificate name is required.");
            return;
        }
        let desc = self.cert_key_desc_edit.text.trim().to_owned();
        let dto = UpdateCertDto {
            expected_row_version: cert.row_version,
            name: Some(name),
            description: (!desc.is_empty()).then_some(desc),
            encoding: None,
            fingerprint: None,
            subject: None,
            issuer: None,
            serial: None,
            not_before: None,
            not_after: None,
            key_id: None,
            leaf: None,
            chain: None,
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: None,
            expires_at: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.update_cert(cert_id, dto)) {
            Ok(_) => {
                let _ = rt.block_on(self.backend.reveal_cert(cert_id));
                self.sync_domain_state();
                self.set_info("Certificate updated.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_cert_disabled_action(&mut self, cert_id: Id, disabled: bool) {
        let Some(cert) = self.certs.iter().find(|cert| cert.id == cert_id).cloned() else {
            return;
        };
        let dto = UpdateCertDto {
            expected_row_version: cert.row_version,
            name: None,
            description: None,
            encoding: None,
            fingerprint: None,
            subject: None,
            issuer: None,
            serial: None,
            not_before: None,
            not_after: None,
            key_id: None,
            leaf: None,
            chain: None,
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: Some(disabled),
            expires_at: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.update_cert(cert_id, dto)) {
            Ok(_) => {
                self.sync_domain_state();
                self.set_info(if disabled {
                    "Certificate disabled."
                } else {
                    "Certificate enabled."
                });
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn pair_cert_key_action(&mut self, cert_id: Id, key_id: Id) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.link_cert_key(cert_id, key_id)) {
            Ok(()) => {
                let _ = rt.block_on(self.backend.reveal_cert(cert_id));
                self.sync_domain_state();
                self.set_info("Certificate paired with key.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn create_cert_from_pem_action(&mut self) {
        let name = self.cert_key_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Certificate name is required.");
            return;
        }
        let pem = self.cert_leaf_pem_edit.text.clone();
        let raw = zeroize::Zeroizing::new(pem.into_bytes());
        let preview = match crate::backend::DesktopBackend::inspect_import_bytes(raw.clone()) {
            Ok(preview) => preview,
            Err(e) => {
                self.set_error(e);
                return;
            }
        };
        let Some(meta) = preview.cert_meta.clone() else {
            self.set_error("No certificate metadata found in the PEM text.");
            return;
        };
        let encoding = preview
            .cert_encoding
            .unwrap_or(vaelguard_core::CertEncoding::Pem);
        let chain: Vec<Base64Bytes> = preview
            .cert_chain_pems
            .iter()
            .map(|bytes| Base64Bytes(bytes.clone()))
            .collect();
        let desc = self.cert_key_desc_edit.text.trim().to_owned();
        let dto = CreateCertDto {
            id: None,
            name,
            description: (!desc.is_empty()).then_some(desc),
            encoding,
            fingerprint: Some(meta.fingerprint.clone()),
            subject: meta.subject.clone(),
            issuer: meta.issuer.clone(),
            serial: meta.serial.clone(),
            not_before: crate::backend::DesktopBackend::format_cert_timestamp(meta.not_before),
            not_after: crate::backend::DesktopBackend::format_cert_timestamp(meta.not_after),
            key_id: self.selected_key_id,
            leaf: Some(Base64Bytes(raw.to_vec())),
            chain,
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_cert(dto)) {
            Ok(detail) => {
                self.selected_cert_id = Some(detail.cert.id);
                self.cert_leaf_pem_edit.replace_text("");
                self.sync_domain_state();
                let _ = rt.block_on(self.backend.reveal_cert(detail.cert.id));
                self.set_info("Certificate created.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn save_key_edit_action(&mut self, key_id: Id) {
        let Some(key) = self.keys.iter().find(|key| key.id == key_id).cloned() else {
            return;
        };
        let name = self.cert_key_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Key name is required.");
            return;
        }
        let desc = self.cert_key_desc_edit.text.trim().to_owned();
        let dto = UpdateKeyDto {
            expected_row_version: key.row_version,
            name: Some(name),
            description: (!desc.is_empty()).then_some(desc),
            key_usage: None,
            key_kind: None,
            visibility: None,
            algorithm: None,
            fingerprint: None,
            public_blob: None,
            comment: None,
            private_key: None,
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: None,
            expires_at: None,
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.update_key(key_id, dto)) {
            Ok(_) => {
                self.sync_domain_state();
                self.set_info("Key updated.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn reveal_key_action(&mut self, key_id: Id) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reveal_key(key_id)) {
            Ok(_) => self.set_info("Private key decrypted into zeroizing buffer."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn refresh_member_shares_action(&mut self) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.list_member_shares()) {
            Ok(_) => self.set_info("Share links refreshed."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_share_action(&mut self, share_id: Id) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_member_share(share_id)) {
            Ok(()) => self.set_info("Share link revoked."),
            Err(e) => self.set_error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_leaf_text_shows_pem_and_placeholders_binary() {
        let pem = b"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----";
        assert_eq!(cert_leaf_text(pem), std::str::from_utf8(pem).unwrap());
        assert_eq!(cert_leaf_text(&[0xff, 0xfe, 0x00]), "<3 bytes>");
    }
}
