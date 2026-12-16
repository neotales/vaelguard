//! Data-driven entry editor (Create / NewVersion) rendered from
//! `TemplateDto` descriptors. Addressing is Tree (`group_id` + `leaf_key`
//! with a live `vg://` preview) or Flat K/V (full `key`). Validation errors
//! preserve every draft input.

use std::sync::Arc;

use super::controls::{Button, TextArea, TextInput, inset_well};
use super::heading_style;
use rune::{El, ScrollSpec, TextEdit, col, row, text};
use rune_kit::{
    ButtonVariant, Checkbox, ControlSize, Divider, Field, Kit, SegmentedControl, Select,
    SelectAppearance,
};
use vaelguard_core::api::TemplateDto;
use vaelguard_core::{BUILTIN_ICONS, FieldTypeHint, SecretKey, VaultSlug, VgAuthority, VgUri};

use crate::backend::{PasskeyAlg, generate_passkey_body};
use crate::state::{
    DesktopApp, EntryEditorMode, OpenDropdown, PwGenTarget, RightPaneView, SecretViewMode,
};

const HINTS: [FieldTypeHint; 13] = [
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
];

fn hint_label(hint: FieldTypeHint) -> &'static str {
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

fn available_templates(s: &DesktopApp) -> Vec<TemplateDto> {
    if s.templates.is_empty() {
        vaelguard_core::builtin_templates()
            .iter()
            .map(TemplateDto::from_manifest)
            .collect()
    } else {
        s.templates.clone()
    }
}

/// Canonical `vg://<vault_slug>/<encoded_key>` preview for the editor.
///
/// The key is validated and percent-encoded through [`VgUri`] so the
/// preview is byte-identical to the address that will resolve after save.
/// While the draft key is still invalid (or no vault is selected yet) the
/// plain `vg://<key>` form is shown instead of hiding the preview.
fn canonical_vg_preview(slug: Option<&str>, key: &str) -> String {
    let key = key.trim().trim_matches('/');
    if key.is_empty() {
        return String::new();
    }
    if let Some(slug) = slug
        && let (Ok(slug), Ok(secret_key)) = (VaultSlug::parse(slug), SecretKey::parse(key))
    {
        return VgUri::new(VgAuthority::Vault(slug), secret_key, None).to_string();
    }
    match slug.filter(|s| !s.is_empty()) {
        Some(slug) => format!("vg://{slug}/{key}"),
        None => format!("vg://{key}"),
    }
}

fn error_banner(k: &Kit, key: &str, msg: &str) -> El {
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

pub(crate) fn build_entry_editor_panel(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let is_new_version = matches!(s.editor.mode, EntryEditorMode::NewVersion { .. });
    let title = if is_new_version {
        "New Version"
    } else {
        "New Entry"
    };
    let templates = available_templates(s);
    let current_template = templates
        .iter()
        .find(|t| t.secret_type == s.editor.secret_type && t.revision == s.editor.template_revision)
        .or_else(|| {
            templates
                .iter()
                .find(|t| t.secret_type == s.editor.secret_type)
        });
    let leaf_label = current_template.map_or_else(|| "Title".to_owned(), |t| t.leaf_label.clone());
    let value_label =
        current_template.map_or_else(|| "Value".to_owned(), |t| t.value_label.clone());

    let mut body = col()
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
            text(title)
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );

    if s.pending_editor_nav.is_some() {
        body = body.child(
            row()
                .key("editor-discard-confirm")
                .role("alert")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.warning.bg)
                .border(1.0, c.warning.border)
                .child(
                    text("Discard unsaved changes?")
                        .font(k.ty.small_medium)
                        .color(c.warning.fg)
                        .grow(1.0),
                )
                .child(
                    Button::new("Discard and Continue")
                        .variant(ButtonVariant::Danger)
                        .on_press(|s: &mut DesktopApp| s.confirm_discard_editor_and_navigate())
                        .build(k)
                        .key("editor-discard-confirm-btn"),
                )
                .child(
                    Button::new("Keep Editing")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| s.cancel_discard_editor_nav())
                        .build(k)
                        .key("editor-discard-cancel-btn"),
                ),
        );
    }

    if let Some(err) = &s.editor.validation_error {
        body = body.child(error_banner(k, "editor-validation-error", err));
    }

    // Template selector (Create mode) or fixed type label (NewVersion).
    if is_new_version {
        let type_text = current_template.map_or_else(
            || s.editor.secret_type.clone(),
            |t| format!("{} ({})", t.display_name, t.secret_type),
        );
        body = body.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text("Type")
                        .font(k.ty.small_medium)
                        .color(c.text_muted)
                        .w(120.0),
                )
                .child(text(type_text).font(k.ty.ui).color(c.text_base)),
        );
    } else {
        let labels: Vec<&str> = templates.iter().map(|t| t.display_name.as_str()).collect();
        let owned = templates.clone();
        let current_label =
            current_template.map_or(s.editor.secret_type.as_str(), |t| t.display_name.as_str());
        body = body.child(
            Field::new()
                .label("Template")
                .control(
                    Select::new("editor-template-select", &labels)
                        .label("Template")
                        .current(Some(current_label))
                        .appearance(SelectAppearance::Field)
                        .width(320.0)
                        .open(s.open_dropdown == OpenDropdown::EditorTemplate)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::EditorTemplate {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::EditorTemplate
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::EditorTemplate {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(move |s: &mut DesktopApp, value, _| {
                            if let Some(t) = owned.iter().find(|t| t.display_name == value) {
                                let secret_type = t.secret_type.clone();
                                s.switch_editor_template(&secret_type);
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), overlays)
                        .key("editor-template-input"),
                )
                .build(k),
        );
    }

    let mode_idx = match s.editor.view_mode {
        SecretViewMode::Tree => 0,
        SecretViewMode::FlatKv => 1,
    };
    body = body.child(
        row().w_full().gap(8.0).center_y().child(
            SegmentedControl::new(&["Tree", "Flat K/V"], Some(mode_idx))
                .label("Addressing")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.set_secret_view_mode(if idx == 1 {
                        SecretViewMode::FlatKv
                    } else {
                        SecretViewMode::Tree
                    });
                })
                .build(k)
                .key("editor-view-mode-switcher"),
        ),
    );

    // Addressing.
    match s.editor.view_mode {
        SecretViewMode::Tree => {
            let mut groups = s.backend.groups().to_vec();
            groups.sort_by_key(|g| (g.sort_order, g.id));
            let mut labels: Vec<String> = vec!["Root".to_owned()];
            labels.extend(groups.iter().map(|g| {
                if g.full_prefix.is_empty() {
                    g.name.clone()
                } else {
                    g.full_prefix.clone()
                }
            }));
            let current_idx = match s.editor.group_id {
                Some(gid) => groups.iter().position(|g| g.id == gid).map_or(0, |i| i + 1),
                None => 0,
            };
            let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
            let groups_for_choose = groups.clone();
            let leaf = s.editor.leaf_key_edit.text.trim().to_owned();
            let preview = if leaf.is_empty() {
                String::new()
            } else {
                canonical_vg_preview(
                    s.backend.selected_vault().map(|v| v.slug.as_str()),
                    &s.backend.preview_key_path(s.editor.group_id, &leaf),
                )
            };
            body = body
                .child(
                    Field::new()
                        .label("Group")
                        .control(
                            Select::new("editor-group-select", &refs)
                                .label("Group")
                                .current(Some(&labels[current_idx]))
                                .appearance(SelectAppearance::Field)
                                .width(320.0)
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
                                .on_choose(move |s: &mut DesktopApp, value, _| {
                                    let pos = labels.iter().position(|l| l == value).unwrap_or(0);
                                    s.editor.group_id =
                                        pos.checked_sub(1).map(|i| groups_for_choose[i].id);
                                    s.open_dropdown = OpenDropdown::None;
                                })
                                .build(&inset_well(k), overlays)
                                .key("editor-group-input"),
                        )
                        .build(k),
                )
                .child(
                    Field::new()
                        .label(leaf_label.clone())
                        .control(
                            TextInput::new(&s.editor.leaf_key_edit)
                                .label(leaf_label.clone())
                                .placeholder("Title")
                                .invalid(s.editor.validation_error.is_some())
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.leaf_key_edit)
                                .build(k)
                                .key("editor-leaf-key-input"),
                        )
                        .build(k),
                );
            if !preview.is_empty() {
                body = body.child(
                    text(preview)
                        .key("editor-vg-uri-preview")
                        .role("status")
                        .label("Canonical vault address preview")
                        .font(k.ty.small.mono())
                        .color(c.text_muted)
                        .truncate(),
                );
            }
        }
        SecretViewMode::FlatKv => {
            let key_text = s.editor.key_edit.text.trim().to_owned();
            body = body.child(
                Field::new()
                    .label("Full key")
                    .control(
                        TextInput::new(&s.editor.key_edit)
                            .label("Full key")
                            .placeholder("team/service/api-key")
                            .invalid(s.editor.validation_error.is_some())
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.key_edit)
                            .build(k)
                            .key("editor-full-key-input"),
                    )
                    .build(k),
            );
            if !key_text.is_empty() {
                body = body.child(
                    text(canonical_vg_preview(
                        s.backend.selected_vault().map(|v| v.slug.as_str()),
                        &key_text,
                    ))
                    .key("editor-vg-uri-preview")
                    .role("status")
                    .label("Canonical vault address preview")
                    .font(k.ty.small.mono())
                    .color(c.text_muted)
                    .truncate(),
                );
            }
            body = body.child(
                text("Missing ancestor groups are created on save.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        }
    }

    // Common slots.
    body = body
        .child(
            Field::new()
                .label(value_label.clone())
                .control(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            TextInput::new(&s.editor.value_edit)
                                .label(value_label.clone())
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.value_edit)
                                .build(k)
                                .key("editor-value-input")
                                .grow(1.0)
                                .shrink(),
                        )
                        .child(
                            Button::new("Generate…")
                                .variant(ButtonVariant::Outline)
                                .on_press(|s: &mut DesktopApp| {
                                    s.open_pwgen_modal(PwGenTarget::EditorValue);
                                })
                                .build(k)
                                .key("editor-generate-value-btn"),
                        ),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Username")
                .control(
                    TextInput::new(&s.editor.username_edit)
                        .label("Username")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.username_edit)
                        .build(k)
                        .key("editor-username-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("URL")
                .control(
                    TextInput::new(&s.editor.url_edit)
                        .label("URL")
                        .placeholder("https://example.com")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.url_edit)
                        .build(k)
                        .key("editor-url-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Notes")
                .control(
                    col()
                        .w_full()
                        .gap(6.0)
                        .child(
                            TextArea::new(&s.editor.notes_edit)
                                .label("Notes")
                                .rows(4)
                                .secure()
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.editor.notes_edit)
                                .build(k)
                                .key("editor-notes-input"),
                        )
                        .child(
                            row().gap(8.0).child(
                                Button::new("Generate…")
                                    .variant(ButtonVariant::GhostMuted)
                                    .on_press(|s: &mut DesktopApp| {
                                        s.open_pwgen_modal(PwGenTarget::EditorNotes);
                                    })
                                    .build(k)
                                    .key("editor-generate-notes-btn"),
                            ),
                        ),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Expires (RFC3339, optional)")
                .control(
                    TextInput::new(&s.editor.expires_edit)
                        .label("Expires")
                        .placeholder("2027-01-01T00:00:00Z")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.editor.expires_edit)
                        .build(k)
                        .key("editor-expires-input"),
                )
                .build(k),
        );

    // Passkey generation drafts (only when the template carries a passkey field).
    let has_passkey_field = current_template.is_some_and(|t| {
        t.fields
            .iter()
            .any(|f| f.type_hint == FieldTypeHint::Passkey)
    }) || s
        .editor
        .fields
        .iter()
        .any(|f| f.type_hint == FieldTypeHint::Passkey);
    if has_passkey_field {
        let fips = s.backend.has_active_fips_session();
        body = body
            .child(Divider::horizontal().build(k))
            .child(text("Passkey").font(k.ty.ui_medium).color(c.text_base))
            .child(
                text("Fill these values to generate a passkey into the sealed passkey field on save.")
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .wrap()
                    .w_full(),
            )
            .child(
                Field::new()
                    .label("Relying party ID (rp_id)")
                    .control(
                        TextInput::new(&s.editor.passkey_rp_id_edit)
                            .label("rp_id")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_rp_id_edit)
                            .build(k)
                            .key("editor-passkey-rp-id-input"),
                    )
                    .build(k),
            )
            .child(
                Field::new()
                    .label("Relying party name (rp_name)")
                    .control(
                        TextInput::new(&s.editor.passkey_rp_name_edit)
                            .label("rp_name")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_rp_name_edit)
                            .build(k)
                            .key("editor-passkey-rp-name-input"),
                    )
                    .build(k),
            )
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.editor.passkey_user_name_edit)
                            .label("User name")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.editor.passkey_user_name_edit)
                            .build(k)
                            .key("editor-passkey-user-input")
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        Checkbox::new(s.editor.passkey_alg_is_ed25519)
                            .label("Ed25519")
                            .disabled(fips)
                            .on_toggle(|s: &mut DesktopApp| {
                                if !s.backend.has_active_fips_session() {
                                    s.editor.passkey_alg_is_ed25519 = !s.editor.passkey_alg_is_ed25519;
                                }
                            })
                            .build(k)
                            .key("editor-passkey-ed25519-checkbox"),
                    ),
            );
    }

    body = body
        .child(Divider::horizontal().build(k))
        .child(build_custom_fields_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_tags_section(s, k))
        .child(Divider::horizontal().build(k))
        .child(build_editor_icon_row(s, k))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    Button::new(if is_new_version {
                        "Save New Version"
                    } else {
                        "Create Entry"
                    })
                    .variant(ButtonVariant::Contrast)
                    .on_press(|s: &mut DesktopApp| s.submit_entry_editor())
                    .build(k)
                    .key("editor-save-btn"),
                )
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .on_press(|s: &mut DesktopApp| s.cancel_entry_editor())
                        .build(k)
                        .key("editor-cancel-btn"),
                ),
        );

    body
}

fn build_custom_fields_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .center_y()
            .child(
                text("Custom Fields")
                    .font(k.ty.ui_medium)
                    .color(c.text_base)
                    .grow(1.0),
            )
            .child(
                Button::new("Add Field")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut DesktopApp| s.editor.add_field_draft())
                    .build(k)
                    .key("editor-add-field-btn"),
            ),
    );
    if s.editor.fields.is_empty() {
        section = section.child(
            text("No custom fields.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    for idx in 0..s.editor.fields.len() {
        let field = &s.editor.fields[idx];
        let locked = field.template_locked;
        let must_sealed = field.type_hint.must_be_sealed();
        let effective = field.effective_encrypted();
        let multiline = matches!(
            field.type_hint,
            FieldTypeHint::Multiline | FieldTypeHint::RecoveryCodes | FieldTypeHint::Passkey
        );
        let value_input = if multiline {
            let wrapper = TextArea::new(&field.value)
                .label("Value")
                .rows(3)
                .width(None)
                .on_edit(move |s: &mut DesktopApp| &mut s.editor.fields[idx].value);
            let wrapper = if effective { wrapper.secure() } else { wrapper };
            wrapper
                .build(k)
                .key(format!("editor-field-value-{idx}"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
        } else {
            let wrapper = TextInput::new(&field.value)
                .label("Value")
                .width(None)
                .on_edit(move |s: &mut DesktopApp| &mut s.editor.fields[idx].value);
            let wrapper = if effective { wrapper.secure() } else { wrapper };
            wrapper
                .build(k)
                .key(format!("editor-field-value-{idx}"))
                .grow(1.0)
                .shrink()
                .min_w(0.0)
        };
        let mut row_el = row()
            .key(format!("editor-field-row-{idx}"))
            .w_full()
            .gap(6.0)
            .center_y()
            .child(
                TextInput::new(&field.name)
                    .label("Field key")
                    .placeholder("field_key")
                    .width(Some(150.0))
                    .disabled(locked)
                    .on_edit(move |s: &mut DesktopApp| &mut s.editor.fields[idx].name)
                    .build(k)
                    .key(format!("editor-field-name-{idx}")),
            );
        if let Some(label) = &field.label {
            row_el = row_el.child(
                text(label.as_str())
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .truncate()
                    .a11y_hidden(),
            );
        }
        if locked {
            row_el = row_el.child(
                text(hint_label(field.type_hint).to_owned())
                    .font(k.ty.small.mono())
                    .color(c.text_muted),
            );
        } else {
            let current = field.type_hint;
            row_el = row_el.child(
                Button::new(format!("Type: {}", hint_label(current)))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(move |s: &mut DesktopApp| {
                        if let Some(f) = s.editor.fields.get_mut(idx) {
                            let pos = HINTS.iter().position(|h| *h == f.type_hint).unwrap_or(0);
                            f.type_hint = HINTS[(pos + 1) % HINTS.len()];
                            if f.type_hint.must_be_sealed() {
                                f.encrypted = true;
                                let txt = f.value.text.clone();
                                f.value = TextEdit::new(txt).secure();
                            }
                        }
                    })
                    .build(k)
                    .key(format!("editor-field-type-{idx}")),
            );
        }
        row_el = row_el
            .child(
                Checkbox::new(effective)
                    .label("Encrypted")
                    .disabled(locked || must_sealed)
                    .on_toggle(move |s: &mut DesktopApp| {
                        if let Some(f) = s.editor.fields.get_mut(idx) {
                            if f.template_locked || f.type_hint.must_be_sealed() {
                                return;
                            }
                            let next = !f.encrypted;
                            f.encrypted = next;
                            let txt = f.value.text.clone();
                            f.value = if next || f.type_hint.must_be_sealed() {
                                TextEdit::new(txt).secure()
                            } else {
                                TextEdit::new(txt)
                            };
                        }
                    })
                    .build(k)
                    .key(format!("editor-field-encrypted-{idx}")),
            )
            .child(
                Button::new("Remove")
                    .variant(ButtonVariant::GhostMuted)
                    .control_size(ControlSize::Mini)
                    .disabled(locked)
                    .on_press(move |s: &mut DesktopApp| {
                        if idx < s.editor.fields.len() {
                            s.editor.fields[idx].value.replace_text("");
                            s.editor.remove_field_draft(idx);
                        }
                    })
                    .build(k)
                    .key(format!("editor-field-remove-{idx}")),
            );
        // Value input is attached below the controls row for readability.
        section = section.child(row_el).child(value_input);
    }
    section
}

fn build_tags_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col().w_full().gap(8.0).child(
        row()
            .w_full()
            .center_y()
            .child(
                text("Tags (key=value)")
                    .font(k.ty.ui_medium)
                    .color(c.text_base)
                    .grow(1.0),
            )
            .child(
                Button::new("Add Tag")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .on_press(|s: &mut DesktopApp| s.editor.add_tag_row())
                    .build(k)
                    .key("editor-add-tag-btn"),
            ),
    );
    for idx in 0..s.editor.tags.len() {
        section = section.child(
            row()
                .key(format!("editor-tag-row-{idx}"))
                .w_full()
                .gap(6.0)
                .center_y()
                .child(
                    TextInput::new(&s.editor.tags[idx].key)
                        .label("Tag key")
                        .placeholder("key")
                        .width(Some(160.0))
                        .on_edit(move |s: &mut DesktopApp| &mut s.editor.tags[idx].key)
                        .build(k)
                        .key(format!("editor-tag-key-{idx}")),
                )
                .child(
                    TextInput::new(&s.editor.tags[idx].value)
                        .label("Tag value")
                        .placeholder("value")
                        .width(None)
                        .on_edit(move |s: &mut DesktopApp| &mut s.editor.tags[idx].value)
                        .build(k)
                        .key(format!("editor-tag-value-{idx}"))
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Remove")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            if idx < s.editor.tags.len() {
                                s.editor.tags.remove(idx);
                            }
                        })
                        .build(k)
                        .key(format!("editor-tag-remove-{idx}")),
                ),
        );
    }
    section
}

fn build_editor_icon_row(s: &DesktopApp, k: &Kit) -> El {
    let mut grid = row().w_full().gap(6.0).flex_wrap();
    grid = grid.child(
        Button::new("None")
            .variant(if s.editor.icon_id.is_none() {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::GhostMuted
            })
            .control_size(ControlSize::Mini)
            .on_press(|s: &mut DesktopApp| s.editor.icon_id = None)
            .build(k)
            .key("editor-icon-none-btn"),
    );
    for slug in BUILTIN_ICONS {
        let active = s.editor.icon_id.as_deref() == Some(slug);
        let slug_owned = slug.to_owned();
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
                    s.editor.icon_id = Some(slug_owned.clone());
                })
                .build(k)
                .key(format!("editor-icon-{slug}")),
        );
    }
    col()
        .w_full()
        .gap(8.0)
        .child(text("Icon").font(k.ty.ui_medium).color(k.c.text_base))
        .child(grid)
}

impl DesktopApp {
    /// Switch the Create-mode template, preserving entered common-slot values
    /// and user (non-template-locked) custom fields.
    pub(crate) fn switch_editor_template(&mut self, secret_type: &str) {
        if matches!(self.editor.mode, EntryEditorMode::NewVersion { .. }) {
            return;
        }
        let templates = available_templates(self);
        let template = templates
            .iter()
            .find(|t| t.secret_type == secret_type)
            .cloned();
        let old_value = self.editor.value_edit.text.clone();
        let old_username = self.editor.username_edit.text.clone();
        let old_url = self.editor.url_edit.text.clone();
        let old_notes = self.editor.notes_edit.text.clone();
        let old_leaf = self.editor.leaf_key_edit.text.clone();
        let old_key = self.editor.key_edit.text.clone();
        let old_expires = self.editor.expires_edit.text.clone();
        let group_id = self.editor.group_id;
        let view_mode = self.editor.view_mode;
        let mut old_tags = std::mem::take(&mut self.editor.tags);
        let old_fields = std::mem::take(&mut self.editor.fields);
        let mut next = crate::state::EntryEditorState::new_create(
            secret_type,
            group_id,
            view_mode,
            template.as_ref(),
        );
        next.value_edit.replace_text(&old_value);
        next.username_edit.replace_text(&old_username);
        next.url_edit.replace_text(&old_url);
        next.notes_edit.replace_text(&old_notes);
        next.leaf_key_edit.replace_text(&old_leaf);
        next.key_edit.replace_text(&old_key);
        next.expires_edit.replace_text(&old_expires);
        next.tags.append(&mut old_tags);
        for f in old_fields {
            if !f.template_locked {
                next.fields.push(f);
            }
        }
        self.editor = next;
    }

    pub(crate) fn submit_entry_editor(&mut self) {
        self.editor.validation_error = None;
        if self.backend.selected_vault_id().is_none() {
            let msg = "Select or unlock a vault first.".to_owned();
            self.editor.validation_error = Some(msg.clone());
            self.set_error(msg);
            return;
        }
        // Login entries require a username (mandatory username invariant);
        // rejection preserves every other draft buffer.
        if self.editor.secret_type == "login" && self.editor.username_edit.text.trim().is_empty() {
            let msg = "Username is required for login entries.".to_owned();
            self.editor.validation_error = Some(msg.clone());
            self.set_error(msg);
            return;
        }
        // Generate a passkey into an empty sealed passkey field when RP drafts are filled.
        let rp_id = self.editor.passkey_rp_id_edit.text.trim().to_owned();
        if !rp_id.is_empty() {
            let rp_name_raw = self.editor.passkey_rp_name_edit.text.trim().to_owned();
            let rp_name = if rp_name_raw.is_empty() {
                rp_id.clone()
            } else {
                rp_name_raw
            };
            let user_name = self.editor.passkey_user_name_edit.text.trim().to_owned();
            let alg =
                if self.editor.passkey_alg_is_ed25519 && !self.backend.has_active_fips_session() {
                    PasskeyAlg::Ed25519
                } else {
                    PasskeyAlg::Es256
                };
            let needs_passkey = self
                .editor
                .fields
                .iter()
                .any(|f| f.type_hint == FieldTypeHint::Passkey && f.value.text.is_empty());
            if needs_passkey {
                match generate_passkey_body(&rp_id, &rp_name, &user_name, alg) {
                    Ok(body) => {
                        let text = body.to_field_text();
                        for f in &mut self.editor.fields {
                            if f.type_hint == FieldTypeHint::Passkey && f.value.text.is_empty() {
                                f.value.replace_text(text.as_str());
                            }
                        }
                    }
                    Err(e) => {
                        self.editor.validation_error = Some(e.to_string());
                        self.set_error(e);
                        return;
                    }
                }
            }
        }

        let mode = self.editor.mode;
        let rt = Arc::clone(&self.tokio_rt);
        let result = match mode {
            EntryEditorMode::Create => match self.editor.to_create_dto() {
                Ok(dto) => rt.block_on(self.backend.create_secret(dto)).map(|s| s.key),
                Err(msg) => {
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                    return;
                }
            },
            EntryEditorMode::NewVersion {
                secret_id,
                expected_row_version,
            } => match self.editor.to_update_dto(expected_row_version) {
                Ok(dto) => rt
                    .block_on(self.backend.update_secret(secret_id, dto))
                    .map(|s| s.key),
                Err(msg) => {
                    self.editor.validation_error = Some(msg.clone());
                    self.set_error(msg);
                    return;
                }
            },
        };
        match result {
            Ok(saved_key) => {
                let secret_type = self.editor.secret_type.clone();
                let group_id = self.editor.group_id;
                let view_mode = self.editor.view_mode;
                let template = self
                    .backend
                    .template_for(&secret_type, self.editor.template_revision)
                    .cloned();
                self.editor
                    .reset_clean(&secret_type, group_id, view_mode, template.as_ref());
                self.pending_editor_nav = None;
                self.pane = RightPaneView::Detail;
                self.set_info(format!("Saved '{saved_key}'."));
            }
            Err(e) => {
                let msg = e.to_string();
                self.editor.validation_error = Some(msg.clone());
                self.set_error(msg);
            }
        }
    }

    pub(crate) fn cancel_entry_editor(&mut self) {
        let secret_type = self.editor.secret_type.clone();
        let group_id = self.editor.group_id;
        let view_mode = self.editor.view_mode;
        let template = self
            .backend
            .template_for(&secret_type, self.editor.template_revision)
            .cloned();
        self.editor
            .reset_clean(&secret_type, group_id, view_mode, template.as_ref());
        self.pending_editor_nav = None;
        self.pane = RightPaneView::Detail;
        self.set_info("Edit cancelled.");
    }
}
