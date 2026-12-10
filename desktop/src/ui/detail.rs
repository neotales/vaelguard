//! Right-pane entry inspector (`detail-pane` -> `Detail` view):
//! - Selected entry metadata + inline Move/Rename bar (`move_or_rename_secret`, no version bump)
//! - Secret / Login / Key / Certificate / Note / Passkey structured displays
//! - Public Key always visible & copyable; Private Key masked `[Reveal]` & 30s copy (blocked if revoked)
//! - Certificate parsed metadata, Expiry badge, Linked Private Key jump card, `[Export .pfx / .pem / .der…]`
//! - Link Passphrase Secret picker (`SecretLinkKind::Passphrase`) on Keys & Certificates
//! - Login TOTP live countdown, `[Next HOTP]`, and inline Passkey links (`LoginPasskey`)
//! - Custom Fields add/remove, Attachments, KV Tags, and Version History (`[Inspect]`, `[Restore]`, `[Copy]`).

use std::path::PathBuf;
use std::sync::Arc;

use super::controls::{Button, TextInput};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, Checkbox, ControlSize, Field, Kit, Select,
    SelectAppearance, glyphs,
};
use vaelguard_core::api::SecretDetailDto;
use vaelguard_core::{
    BUILTIN_ICONS, CustomField, CustomFieldKind, Id, SecretBytes, SecretLinkKind, SecretText,
    VaultIconKind, VaultSecretKind,
};

use crate::backend::{
    ExpiryState, RevealedPayload, RevealedSecret, classify_expiry, format_public_key_bytes,
};
use crate::state::{
    ActiveModal, DesktopApp, DestructiveAction, DetailMoveState, OpenDropdown,
    PasskeyLinkModalState, parse_key_kind_label,
};
use crate::ui::{
    heading_style, key_usage_label, kind_icon_slug, kind_label, meta_row, render_entry_icon,
    secure_revealed_text,
};

pub(crate) fn build_detail_view(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let Some(detail) = s.backend.selected_detail() else {
        return col()
            .key("detail-empty-state")
            .w_full()
            .h_full()
            .padding(28.0)
            .gap(10.0)
            .child(
                text(if s.backend.is_active_ready() {
                    "Select an entry to inspect or create a new entry."
                } else {
                    "Unlock a local .vgdb vault or connect to a remote server to begin."
                })
                .font(k.ty.body)
                .color(c.text_muted),
            )
            .child(if s.backend.selected_vault_id().is_some() {
                row()
                    .gap(8.0)
                    .child(
                        Button::new("+ New Entry")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Regular)
                            .on_press(|s: &mut DesktopApp| {
                                s.open_create_editor(VaultSecretKind::Secret);
                            })
                            .build(k)
                            .key("empty-new-entry-btn"),
                    )
                    .child(
                        Button::new("Import Key / Cert / PFX…")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Regular)
                            .disabled(!s.backend.has_direct_local_client())
                            .on_press(|s: &mut DesktopApp| {
                                s.open_import_modal(
                                    crate::state::ImportModalKind::CertificateOrPfx,
                                );
                            })
                            .build(k)
                            .key("empty-import-btn"),
                    )
            } else {
                rune::el().a11y_hidden()
            });
    };

    let secret_id = detail.secret.id;
    let kind = detail.secret.secret_kind;
    let title_str = detail
        .secret
        .title
        .as_deref()
        .unwrap_or(&detail.secret.path);
    let expiry = classify_expiry(detail.secret.expires_at.as_deref());
    let is_revealed = s
        .backend
        .revealed()
        .is_some_and(|r| r.secret_id == secret_id);
    let is_revoked_key = detail
        .key_meta
        .as_ref()
        .is_some_and(|km| km.revoked_at.is_some());
    let icon_id = s.backend.selected_secret_icon_id();

    // Header & primary actions
    let mut header_badges = row().gap(6.0).center_y().flex_wrap();
    let kind_badge_label = match (kind, detail.key_meta.as_ref().map(|km| km.key_usage)) {
        (VaultSecretKind::Key, Some(u)) => format!("Key · {}", key_usage_label(u)),
        _ => kind_label(kind).to_owned(),
    };
    header_badges = header_badges.child(
        Badge::new(kind_badge_label)
            .variant(BadgeVariant::Subtle)
            .build(k)
            .key("detail-kind-badge"),
    );
    header_badges = header_badges.child(
        Badge::new(format!("v{}", detail.secret.current_version_num))
            .variant(BadgeVariant::Neutral)
            .build(k)
            .key("detail-version-badge"),
    );
    match expiry {
        ExpiryState::Expired => {
            header_badges = header_badges.child(
                Badge::new("Expired")
                    .variant(BadgeVariant::Accent)
                    .build(k)
                    .key("detail-expiry-badge"),
            );
        }
        ExpiryState::ExpiringSoon => {
            header_badges = header_badges.child(
                Badge::new("Expiring soon")
                    .variant(BadgeVariant::Neutral)
                    .build(k)
                    .key("detail-expiry-badge"),
            );
        }
        ExpiryState::Active | ExpiryState::None => {}
    }
    if is_revoked_key {
        header_badges = header_badges.child(
            Badge::new("Key Revoked")
                .variant(BadgeVariant::Accent)
                .build(k)
                .key("detail-revoked-badge"),
        );
    }

    let mut actions = row().w_full().gap(6.0).center_y().flex_wrap();
    actions = actions
        .child(
            Button::new(if is_revealed { "Hide" } else { "Reveal Secret" })
                .icon(if is_revealed {
                    &glyphs::EYE_OFF
                } else {
                    &glyphs::EYE
                })
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .disabled(is_revoked_key && !is_revealed)
                .on_press(|s: &mut DesktopApp| s.toggle_reveal())
                .build(k)
                .key("reveal-toggle-btn"),
        )
        .child(
            Button::new("Copy Secret (30s)")
                .icon(&glyphs::COPY)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(is_revoked_key)
                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.copy_revealed_secret(tx))
                .build(k)
                .key("copy-secret-btn"),
        )
        .child(
            Button::new("Edit / New Version")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .disabled(is_revoked_key)
                .on_press(|s: &mut DesktopApp| s.open_edit_editor())
                .build(k)
                .key("new-version-btn"),
        )
        .child(
            Button::new("Move / Rename")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.toggle_detail_move())
                .build(k)
                .key("detail-move-toggle-btn"),
        );

    if let Some(vault) = s
        .backend
        .vaults()
        .iter()
        .find(|v| v.id == detail.secret.vault_id)
        && let Some(uri) = canonical_entry_uri(&vault.slug, kind, &detail.secret.path)
    {
        let copy = uri.clone();
        actions = actions.child(
            Button::new("Copy vg://")
                .icon(&glyphs::COPY)
                .variant(ButtonVariant::Outline)
                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                    s.copy_non_secret_with_ttl(tx, &copy, "Copied vg:// URI");
                })
                .build(k)
                .key("copy-vg-uri-btn"),
        );
    }

    if matches!(kind, VaultSecretKind::Key | VaultSecretKind::Certificate) {
        let is_cert = kind == VaultSecretKind::Certificate;
        actions = actions.child(
            Button::new(if is_cert {
                "Export .pfx / .pem / .der…"
            } else {
                "Export Key…"
            })
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Small)
            .disabled(is_revoked_key || !s.backend.has_direct_local_client())
            .on_press(move |s: &mut DesktopApp| s.open_export_modal(secret_id, is_cert))
            .build(k)
            .key("detail-export-btn"),
        );
    }

    if let Some(ref km) = detail.key_meta
        && !is_revoked_key
    {
        let vid = detail.secret.vault_id;
        let key_rv = km.row_version;
        let lbl = title_str.to_owned();
        actions = actions.child(
            Button::new("Revoke Key")
                .variant(ButtonVariant::Danger)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut DesktopApp| {
                    s.active_modal =
                        ActiveModal::ConfirmDestructive(DestructiveAction::RevokeKey {
                            vault_id: vid,
                            secret_id,
                            expected_key_row_version: key_rv,
                            label: lbl.clone(),
                        });
                })
                .build(k)
                .key("revoke-key-btn"),
        );
    }

    {
        let vid = detail.secret.vault_id;
        let rv = detail.secret.row_version;
        let lbl = title_str.to_owned();
        actions = actions.child(
            Button::new("Trash")
                .variant(ButtonVariant::GhostMuted)
                .control_size(ControlSize::Small)
                .on_press(move |s: &mut DesktopApp| {
                    s.active_modal =
                        ActiveModal::ConfirmDestructive(DestructiveAction::TrashSecret {
                            vault_id: vid,
                            secret_id,
                            expected_row_version: rv,
                            label: lbl.clone(),
                        });
                })
                .build(k)
                .key("trash-entry-btn"),
        );
    }

    let uri = s
        .backend
        .vaults()
        .iter()
        .find(|v| v.id == detail.secret.vault_id)
        .and_then(|v| canonical_entry_uri(&v.slug, kind, &detail.secret.path))
        .unwrap_or_else(|| detail.secret.path.clone());
    let mut body = col()
        .key("detail-body")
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
                .gap(8.0)
                .center_y()
                .child(render_entry_icon(
                    s,
                    icon_id,
                    kind_icon_slug(kind),
                    20.0,
                    c.text_base,
                ))
                .child(
                    text(title_str)
                        .key("detail-title")
                        .font(heading_style())
                        .color(c.text_base)
                        .grow(1.0)
                        .truncate(),
                )
                .child(header_badges),
        )
        .child(
            text(uri)
                .key("detail-path")
                .font(k.ty.small.mono())
                .color(c.text_muted),
        )
        .child(actions);

    if s.detail_move.open {
        body = body.child(build_detail_move_card(s, k, detail, overlays));
    }

    // Metadata summary card
    let group_display = detail
        .secret
        .folder_id
        .map(|fid| s.backend.folder_display_path(fid))
        .unwrap_or_else(|| "(Root — No Group)".to_owned());

    let meta_card = col()
        .w_full()
        .gap(6.0)
        .child(meta_row(k, "Canonical Path", &detail.secret.path))
        .child(meta_row(k, "Group", &group_display))
        .child(meta_row(
            k,
            "Expires",
            detail.secret.expires_at.as_deref().unwrap_or("Never"),
        ))
        .child(meta_row(k, "Updated", &detail.secret.updated_at));
    body = body.child(meta_card);

    // Kind-specific Public Key / Certificate / Passkey / OTP cards
    if let Some(ref km) = detail.key_meta {
        body = body.child(build_key_inspector_card(
            s,
            k,
            overlays,
            detail,
            km,
            is_revoked_key,
        ));
    }
    if let Some(ref cm) = detail.cert_meta {
        body = body.child(build_cert_inspector_card(s, k, overlays, detail, cm));
    }
    if kind == VaultSecretKind::Login {
        body = body.child(build_login_otp_card(s, k));
        body = body.child(build_login_passkeys_card(s, k, detail));
    }
    if kind == VaultSecretKind::Passkey {
        body = body.child(build_passkey_linked_logins_card(s, k, detail));
    }

    // Revealed or Masked Secret Payload box
    if let Some(revealed) = s.backend.revealed().filter(|r| r.secret_id == secret_id) {
        body = body.child(render_revealed_payload_card(s, k, revealed, is_revoked_key));
    } else if !is_revoked_key {
        body = body.child(
            row()
                .key("masked-secret-placeholder")
                .w_full()
                .padding(12.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_muted)
                .child(
                    text("••••••••••••  Hidden")
                        .font(k.ty.small.mono())
                        .color(c.text_muted)
                        .grow(1.0),
                ),
        );
    }

    // KV Tags card
    body = body.child(build_kv_tags_card(s, k));

    // Encrypted Custom Fields card
    body = body.child(build_custom_fields_card(s, k, is_revealed));

    // Entry Icon quick selector
    body = body.child(build_entry_icon_card(s, k, icon_id));

    // Encrypted Attachments card
    if !s.backend.is_remote_mode() {
        body = body.child(build_attachments_card(s, k));
    }

    // Version History card (Secrets, Logins, Certificates, Keys — all entries)
    body = body.child(build_version_history_card(s, k, detail));

    body
}

fn canonical_entry_uri(slug: &str, kind: VaultSecretKind, path: &str) -> Option<String> {
    let slug = vaelguard_core::VaultSlug::parse(slug).ok()?;
    let path = vaelguard_core::VaultPath::parse(path).ok()?;
    vaelguard_core::VgUri::new(slug, kind, path, None)
        .ok()
        .map(|uri| uri.to_string())
}

fn build_detail_move_card(
    s: &DesktopApp,
    k: &Kit,
    detail: &SecretDetailDto,
    overlays: &mut Vec<El>,
) -> El {
    let c = &k.c;
    let mut folder_labels: Vec<String> = vec!["(Root — No Group)".to_owned()];
    let mut folder_ids: Vec<Option<Id>> = vec![None];
    for f in s.backend.folders() {
        folder_labels.push(s.backend.folder_display_path(f.id));
        folder_ids.push(Some(f.id));
    }
    let label_refs: Vec<&str> = folder_labels.iter().map(String::as_str).collect();
    let current_idx = folder_ids
        .iter()
        .position(|id| *id == s.detail_move.folder_id)
        .unwrap_or(0);
    let current_label = folder_labels[current_idx].clone();
    let preview = s
        .backend
        .preview_canonical_path(s.detail_move.folder_id, &s.detail_move.title_edit.text);

    let folder_ids_for_choose = folder_ids.clone();
    let folder_labels_for_choose = folder_labels.clone();

    col()
        .key("detail-move-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_focus)
        .child(
            text("Move / rename entry")
                .font(k.ty.small_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    Select::new("detail-move-group-select", &label_refs)
                        .label("Target Group")
                        .current(Some(current_label.as_str()))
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
                        .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                            if let Some(pos) =
                                folder_labels_for_choose.iter().position(|lbl| lbl == val)
                            {
                                s.detail_move.folder_id = folder_ids_for_choose[pos];
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
                )
                .child(
                    TextInput::new(&s.detail_move.title_edit)
                        .label("New Title")
                        .placeholder(detail.secret.title.as_deref().unwrap_or("Entry title"))
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.detail_move.title_edit)
                        .build(k)
                        .key("detail-move-title-input")
                        .grow(1.0)
                        .shrink()
                        .min_w(120.0),
                )
                .child(
                    Button::new("Apply Move/Rename")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.apply_detail_move_rename())
                        .build(k)
                        .key("detail-move-apply-btn"),
                ),
        )
        .child(
            text(format!("Path: {preview}"))
                .key("detail-move-path-preview")
                .font(k.ty.small.mono())
                .color(c.text_muted),
        )
}

fn build_key_inspector_card(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    detail: &SecretDetailDto,
    km: &vaelguard_core::api::KeyMetaDto,
    is_revoked: bool,
) -> El {
    let c = &k.c;
    let secret_id = detail.secret.id;
    let vault_id = detail.secret.vault_id;
    let revealed_for_entry = s.backend.revealed().filter(|r| r.secret_id == secret_id);

    let formatted_pub = revealed_for_entry
        .and_then(RevealedSecret::formatted_public_key)
        .or_else(|| {
            km.public_blob.as_ref().and_then(|b| {
                format_public_key_bytes(
                    km.key_usage,
                    parse_key_kind_label(&km.algorithm),
                    &b.0,
                    km.comment.as_deref(),
                )
            })
        });

    let mut card = col()
        .key("key-inspector-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            text("Key Details & Passphrase Link")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(meta_row(k, "Usage", key_usage_label(km.key_usage)))
        .child(meta_row(k, "Algorithm / Kind", &km.algorithm))
        .child(meta_row(
            k,
            "Status",
            if is_revoked { "Revoked" } else { "Active" },
        ))
        .child(meta_row(k, "Fingerprint", &km.fingerprint));

    if let Some(ref comment) = km.comment {
        card = card.child(meta_row(k, "Comment", comment));
    }

    if let Some(pub_txt) = formatted_pub {
        let pub_for_copy = pub_txt.clone();
        card = card.child(
            col()
                .key("public-key-box")
                .w_full()
                .padding(8.0)
                .gap(4.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .child(
                            text("Public Key (always copyable)")
                                .font(k.ty.small_medium)
                                .color(c.text_muted)
                                .grow(1.0),
                        )
                        .child(
                            Button::new("Copy Public Key")
                                .icon(&glyphs::COPY)
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_non_secret_with_ttl(
                                        tx,
                                        &pub_for_copy,
                                        "Public key copied to clipboard.",
                                    );
                                })
                                .build(k)
                                .key("copy-public-key-btn"),
                        ),
                )
                .child(
                    text(pub_txt)
                        .key("public-key-text")
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .wrap()
                        .w_full(),
                ),
        );
    }

    if is_revoked {
        card = card.child(
            text("Private key material is blocked because this key is revoked.")
                .key("revoked-key-notice")
                .font(k.ty.small_medium)
                .color(c.danger.fg),
        );
    }

    for cert_id in s.backend.linked_key_cert_ids(detail) {
        let cert_summary = s
            .backend
            .all_vault_secrets()
            .iter()
            .find(|item| item.id == cert_id);
        let cert_label = cert_summary
            .and_then(|item| item.title.as_deref().or(Some(item.path.as_str())))
            .unwrap_or("Linked Certificate");
        card = card.child(
            row()
                .key(format!("key-linked-cert-{cert_id}"))
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    text(format!("Linked Certificate: {cert_label}"))
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0)
                        .shrink()
                        .truncate(),
                )
                .child(
                    Button::new("Open Certificate")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, cert_id))
                        .build(k)
                        .key(format!("open-linked-cert-{cert_id}")),
                ),
        );
    }

    card = card.child(build_passphrase_link_row(
        s, k, overlays, detail, vault_id, secret_id,
    ));

    card
}

fn build_cert_inspector_card(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    detail: &SecretDetailDto,
    cm: &vaelguard_core::api::CertMetaDto,
) -> El {
    let c = &k.c;
    let vault_id = detail.secret.vault_id;
    let secret_id = detail.secret.id;
    let fp_copy = cm.fingerprint.clone();

    let mut card = col()
        .key("cert-inspector-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .center_y()
                .child(
                    text("X.509 / SSH Certificate Metadata")
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Copy SHA-256")
                        .icon(&glyphs::COPY)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                            s.copy_non_secret_with_ttl(
                                tx,
                                &fp_copy,
                                "Certificate SHA-256 fingerprint copied.",
                            );
                        })
                        .build(k)
                        .key("copy-cert-fp-btn"),
                ),
        )
        .child(meta_row(k, "Subject", &cm.subject))
        .child(meta_row(k, "Issuer", &cm.issuer))
        .child(meta_row(k, "Serial", &cm.serial))
        .child(meta_row(k, "Valid From", &cm.not_before))
        .child(meta_row(k, "Valid Until", &cm.not_after))
        .child(meta_row(k, "SHA-256", &cm.fingerprint));

    if let Some(key_id) = s.backend.linked_cert_key_id(detail) {
        let key_summary = s
            .backend
            .all_vault_secrets()
            .iter()
            .find(|item| item.id == key_id);
        let key_label = key_summary
            .and_then(|item| item.title.as_deref().or(Some(item.path.as_str())))
            .unwrap_or("Linked Private Key");
        card = card.child(
            row()
                .key("cert-linked-key-card")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    text(format!("Linked Private Key: {key_label}"))
                        .font(k.ty.small_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Open Private Key")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, key_id))
                        .build(k)
                        .key("open-linked-private-key-btn"),
                ),
        );
    }

    card = card.child(build_passphrase_link_row(
        s, k, overlays, detail, vault_id, secret_id,
    ));

    card
}

fn build_passphrase_link_row(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    detail: &SecretDetailDto,
    vault_id: Id,
    secret_id: Id,
) -> El {
    let linked_id = s.backend.linked_passphrase_secret_id(detail);
    let candidates = s.backend.passphrase_secret_candidates();
    let mut labels = vec!["(No linked passphrase secret)".to_owned()];
    let mut ids: Vec<Option<Id>> = vec![None];
    for cand in candidates {
        if cand.id == secret_id {
            continue;
        }
        let title = cand.title.as_deref().unwrap_or(&cand.path);
        labels.push(format!("{title} ({})", cand.path));
        ids.push(Some(cand.id));
    }
    let current_idx = ids.iter().position(|id| *id == linked_id).unwrap_or(0);
    let current_lbl = labels[current_idx].clone();
    let label_refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let labels_for_choose = labels.clone();
    let ids_for_choose = ids.clone();

    let mut r = row().w_full().gap(8.0).items_end().flex_wrap().child(
        Field::new()
            .label("Linked Passphrase Secret")
            .control(
                Select::new("detail-passphrase-link-select", &label_refs)
                    .label("Linked Passphrase Secret")
                    .current(Some(current_lbl.as_str()))
                    .appearance(SelectAppearance::Field)
                    .width(260.0)
                    .open(s.open_dropdown == OpenDropdown::DetailPassphraseSecret)
                    .on_toggle(|s: &mut DesktopApp| {
                        s.open_dropdown = if s.open_dropdown == OpenDropdown::DetailPassphraseSecret
                        {
                            OpenDropdown::None
                        } else {
                            OpenDropdown::DetailPassphraseSecret
                        };
                    })
                    .on_close(|s: &mut DesktopApp| {
                        if s.open_dropdown == OpenDropdown::DetailPassphraseSecret {
                            s.open_dropdown = OpenDropdown::None;
                        }
                    })
                    .on_choose(move |s: &mut DesktopApp, val: &str, _| {
                        let chosen = labels_for_choose
                            .iter()
                            .position(|l| l == val)
                            .and_then(|pos| ids_for_choose[pos]);
                        s.link_selected_passphrase_secret(vault_id, secret_id, chosen);
                        s.open_dropdown = OpenDropdown::None;
                    })
                    .build(k, overlays),
            )
            .build(k)
            .w(260.0),
    );

    if let Some(pid) = linked_id {
        r = r.child(
            Button::new("Open Secret")
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Mini)
                .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, pid))
                .build(k)
                .key("open-linked-passphrase-btn"),
        );
    }
    r
}

fn build_login_otp_card(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let is_remote = s.backend.is_remote_mode();
    let mut otp_panel = col()
        .key("otp-panel")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text("One-Time Passwords (TOTP / HOTP)")
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Compute TOTP")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_remote)
                        .on_press(|s: &mut DesktopApp| s.compute_selected_totp())
                        .build(k)
                        .key("compute-totp-btn"),
                )
                .child(
                    Button::new("Next HOTP")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_remote)
                        .on_press(|s: &mut DesktopApp| s.advance_selected_hotp())
                        .build(k)
                        .key("advance-hotp-btn"),
                ),
        );
    if is_remote {
        otp_panel = otp_panel.child(
            text("Live TOTP/HOTP computation requires Local/Daemon mode (click Reveal Secret to inspect OTP parameters).")
                .font(k.ty.small)
                .color(c.text_muted),
        );
    }

    if let Some(totp) = s.backend.totp_code() {
        otp_panel = otp_panel.child(
            row()
                .key("totp-code-box")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    col()
                        .grow(1.0)
                        .child(secure_revealed_text(
                            totp.code.as_str(),
                            "Live TOTP Code",
                            k.ty.body.mono(),
                            c.text_base,
                        ))
                        .child(
                            text(s.backend.totp_ttl_label())
                                .font(k.ty.small)
                                .color(c.text_muted),
                        ),
                )
                .child(
                    Button::new("Copy TOTP")
                        .icon(&glyphs::COPY)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(t) = s.backend.totp_code().map(|c| c.code.clone()) {
                                s.copy_secret_with_ttl(
                                    tx,
                                    &t,
                                    "TOTP code copied to clipboard (30s).",
                                );
                            }
                        })
                        .build(k)
                        .key("copy-totp-btn"),
                ),
        );
    }

    if let Some(hotp) = s.backend.hotp_code() {
        otp_panel = otp_panel.child(
            row()
                .key("hotp-code-box")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(
                    col()
                        .grow(1.0)
                        .child(secure_revealed_text(
                            hotp.as_str(),
                            "Live HOTP Code",
                            k.ty.body.mono(),
                            c.text_base,
                        ))
                        .child(
                            text("HOTP counter advanced on server/vault")
                                .font(k.ty.small)
                                .color(c.text_muted),
                        ),
                )
                .child(
                    Button::new("Copy HOTP")
                        .icon(&glyphs::COPY)
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(h) = s.backend.hotp_code().cloned() {
                                s.copy_secret_with_ttl(
                                    tx,
                                    &h,
                                    "HOTP code copied to clipboard (30s).",
                                );
                            }
                        })
                        .build(k)
                        .key("copy-hotp-btn"),
                ),
        );
    }

    otp_panel
}

fn build_login_passkeys_card(s: &DesktopApp, k: &Kit, detail: &SecretDetailDto) -> El {
    let c = &k.c;
    let vault_id = detail.secret.vault_id;
    let login_id = detail.secret.id;
    let linked_ids = s.backend.linked_login_passkey_ids(detail);

    let is_remote = s.backend.is_remote_mode();
    let mut card = col()
        .key("login-passkeys-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    text("Passkeys Linked to This Login")
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .wrap()
                        .grow(1.0),
                )
                .child(
                    Button::new("+ Create & Link Passkey")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Mini)
                        .disabled(is_remote)
                        .on_press(move |s: &mut DesktopApp| {
                            s.passkey_modal = PasskeyLinkModalState::default();
                            s.active_modal = ActiveModal::CreateAndLinkPasskey { login_id };
                        })
                        .build(k)
                        .key("create-link-passkey-btn"),
                )
                .child(
                    Button::new("Link Existing Passkey")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(is_remote)
                        .on_press(move |s: &mut DesktopApp| {
                            s.passkey_modal = PasskeyLinkModalState::default();
                            s.active_modal = ActiveModal::LinkExistingPasskey { login_id };
                        })
                        .build(k)
                        .key("link-existing-passkey-btn"),
                ),
        );

    if linked_ids.is_empty() {
        card = card.child(
            text("No passkeys linked to this login yet.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    } else {
        for pk_id in linked_ids {
            let pk_summary = s
                .backend
                .all_vault_secrets()
                .iter()
                .find(|item| item.id == pk_id);
            let label = pk_summary
                .and_then(|item| item.title.as_deref().or(Some(item.path.as_str())))
                .unwrap_or("Passkey");
            let path = pk_summary.map(|item| item.path.as_str()).unwrap_or("");
            card = card.child(
                row()
                    .key(format!("linked-passkey-{pk_id}"))
                    .w_full()
                    .padding(6.0)
                    .gap(6.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(c.layer_02)
                    .border(1.0, c.border_base)
                    .child(render_entry_icon(
                        s,
                        Some("passkey"),
                        "passkey",
                        14.0,
                        c.text_base,
                    ))
                    .child(
                        text(format!("{label} ({path})"))
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0)
                            .truncate(),
                    )
                    .child(
                        Button::new("Open")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, pk_id))
                            .build(k)
                            .key(format!("open-linked-passkey-{pk_id}")),
                    )
                    .child(
                        Button::new("Unlink")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                s.unlink_secret_link_action(
                                    vault_id,
                                    login_id,
                                    pk_id,
                                    SecretLinkKind::LoginPasskey,
                                );
                            })
                            .build(k)
                            .key(format!("unlink-passkey-{pk_id}")),
                    ),
            );
        }
    }

    card
}

fn build_passkey_linked_logins_card(s: &DesktopApp, k: &Kit, detail: &SecretDetailDto) -> El {
    let c = &k.c;
    let vault_id = detail.secret.vault_id;
    let passkey_id = detail.secret.id;
    let linked_ids = s.backend.linked_passkey_login_ids(detail);

    let mut card = col()
        .key("passkey-linked-logins-card")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_01)
        .border(1.0, c.border_base)
        .child(
            text("Logins Linked to This Passkey")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        );

    if linked_ids.is_empty() {
        card = card.child(
            text("No logins linked to this passkey yet.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    } else {
        for login_id in linked_ids {
            let login_summary = s
                .backend
                .all_vault_secrets()
                .iter()
                .find(|item| item.id == login_id);
            let label = login_summary
                .and_then(|item| item.title.as_deref().or(Some(item.path.as_str())))
                .unwrap_or("Login");
            let path = login_summary.map(|item| item.path.as_str()).unwrap_or("");
            card = card.child(
                row()
                    .key(format!("linked-login-{login_id}"))
                    .w_full()
                    .padding(6.0)
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .radius(k.radius.sm)
                    .fill(c.layer_02)
                    .border(1.0, c.border_base)
                    .child(render_entry_icon(
                        s,
                        Some("login"),
                        "login",
                        14.0,
                        c.text_base,
                    ))
                    .child(
                        text(format!("{label} ({path})"))
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .truncate(),
                    )
                    .child(
                        Button::new("Open")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, login_id))
                            .build(k)
                            .key(format!("open-linked-login-{login_id}")),
                    )
                    .child(
                        Button::new("Unlink")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                s.unlink_secret_link_action(
                                    vault_id,
                                    login_id,
                                    passkey_id,
                                    SecretLinkKind::LoginPasskey,
                                );
                            })
                            .build(k)
                            .key(format!("unlink-login-passkey-{login_id}")),
                    ),
            );
        }
    }

    card
}

fn render_revealed_payload_card(
    _s: &DesktopApp,
    k: &Kit,
    revealed: &RevealedSecret,
    is_revoked_key: bool,
) -> El {
    let c = &k.c;
    let body_font = match revealed.secret_kind {
        VaultSecretKind::Note => k.ty.body,
        _ => k.ty.body.mono(),
    };

    let mut box_col = col()
        .key("revealed-payload-box")
        .w_full()
        .padding(12.0)
        .gap(8.0)
        .radius(k.radius.md)
        .fill(c.layer_02)
        .border(1.0, c.warning.border);

    match &revealed.payload {
        RevealedPayload::SecretOpaque { .. } | RevealedPayload::SecretKv { .. } => {
            if let RevealedPayload::SecretKv { fields } = &revealed.payload {
                for (idx, field) in fields.iter().enumerate() {
                    let val_copy = SecretText::from_utf8(field.value.expose()).unwrap_or_default();
                    let label_copy = field.name.clone();
                    box_col = box_col.child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(format!("{}:", field.name))
                                    .font(k.ty.small_medium)
                                    .color(c.text_muted)
                                    .w(110.0),
                            )
                            .child(
                                secure_revealed_text(
                                    val_copy.as_str(),
                                    &field.name,
                                    k.ty.body.mono(),
                                    c.text_base,
                                )
                                .grow(1.0),
                            )
                            .child(
                                Button::new("Copy")
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                        s.copy_secret_with_ttl(
                                            tx,
                                            &val_copy,
                                            &format!("Copied '{label_copy}' to clipboard (30s)."),
                                        );
                                    })
                                    .build(k)
                                    .key(format!("copy-secret-field-{idx}")),
                            ),
                    );
                }
            } else {
                box_col = box_col.child(secure_revealed_text(
                    revealed.as_display_text(),
                    "Revealed secret payload",
                    body_font,
                    c.text_base,
                ));
            }
            for (idx, u) in revealed.secret_urls.iter().enumerate() {
                let u_copy = u.clone();
                box_col = box_col.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(format!("URL {}:", idx + 1))
                                .font(k.ty.small_medium)
                                .color(c.text_muted),
                        )
                        .child(
                            secure_revealed_text(
                                u.as_str(),
                                &format!("URL {}", idx + 1),
                                k.ty.small,
                                c.text_base,
                            )
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new("Copy URL")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &u_copy,
                                        "URL copied to clipboard (30s).",
                                    );
                                })
                                .build(k)
                                .key(format!("copy-secret-url-{idx}")),
                        ),
                );
            }
            if !revealed.secret_notes.as_str().is_empty() {
                box_col = box_col.child(secure_revealed_text(
                    revealed.secret_notes.as_str(),
                    "Secret notes",
                    k.ty.body,
                    c.text_base,
                ));
            }
        }
        RevealedPayload::Login {
            username,
            password,
            urls,
            notes,
            ..
        } => {
            let user_copy = username.clone();
            let pw_copy = password.clone();
            box_col = box_col
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text("Username:")
                                .font(k.ty.small_medium)
                                .color(c.text_muted)
                                .w(100.0),
                        )
                        .child(
                            secure_revealed_text(
                                username.as_str(),
                                "Login username",
                                k.ty.body.mono(),
                                c.text_base,
                            )
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new("Copy User")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &user_copy,
                                        "Username copied (30s).",
                                    );
                                })
                                .build(k)
                                .key("copy-login-user-btn"),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text("Password:")
                                .font(k.ty.small_medium)
                                .color(c.text_muted)
                                .w(100.0),
                        )
                        .child(
                            secure_revealed_text(
                                password.as_str(),
                                "Login password",
                                k.ty.body.mono(),
                                c.text_base,
                            )
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new("Copy Password")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_secret_with_ttl(tx, &pw_copy, "Password copied (30s).");
                                })
                                .build(k)
                                .key("copy-login-password-btn"),
                        ),
                );
            for (idx, u) in urls.iter().enumerate() {
                let u_copy = u.clone();
                box_col = box_col.child(
                    row()
                        .w_full()
                        .gap(6.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            text(format!("Website {}:", idx + 1))
                                .font(k.ty.small_medium)
                                .color(c.text_muted),
                        )
                        .child(
                            secure_revealed_text(
                                u.as_str(),
                                &format!("Website {}", idx + 1),
                                k.ty.small,
                                c.text_base,
                            )
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0),
                        )
                        .child(
                            Button::new("Copy URL")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Mini)
                                .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                    s.copy_secret_with_ttl(
                                        tx,
                                        &u_copy,
                                        "URL copied to clipboard (30s).",
                                    );
                                })
                                .build(k)
                                .key(format!("copy-login-url-{idx}")),
                        ),
                );
            }
            if !notes.as_str().is_empty() {
                box_col = box_col.child(secure_revealed_text(
                    notes.as_str(),
                    "Login notes",
                    k.ty.body,
                    c.text_base,
                ));
            }
        }
        RevealedPayload::Key { .. } => {
            if is_revoked_key {
                box_col = box_col.child(
                    text("Private key display suppressed (key revoked).")
                        .font(k.ty.small_medium)
                        .color(c.danger.fg),
                );
            } else if let Some(priv_txt) = revealed.private_key_display() {
                let priv_copy = priv_txt.clone();
                box_col = box_col
                    .child(
                        row()
                            .w_full()
                            .center_y()
                            .child(
                                text("Private Key Material")
                                    .font(k.ty.small_medium)
                                    .color(c.text_muted)
                                    .grow(1.0),
                            )
                            .child(
                                Button::new("Copy Private Key (30s)")
                                    .icon(&glyphs::COPY)
                                    .variant(ButtonVariant::Outline)
                                    .control_size(ControlSize::Mini)
                                    .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                        s.copy_secret_with_ttl(
                                            tx,
                                            &priv_copy,
                                            "Private key copied to clipboard (30s).",
                                        );
                                    })
                                    .build(k)
                                    .key("copy-private-key-btn"),
                            ),
                    )
                    .child(secure_revealed_text(
                        priv_txt.as_str(),
                        "Revealed private key material",
                        k.ty.small.mono(),
                        c.text_base,
                    ));
            } else {
                box_col = box_col.child(secure_revealed_text(
                    revealed.as_display_text(),
                    "Revealed key payload",
                    body_font,
                    c.text_base,
                ));
            }
        }
        _ => {
            box_col = box_col.child(secure_revealed_text(
                revealed.as_display_text(),
                "Revealed secret payload",
                body_font,
                c.text_base,
            ));
        }
    }

    box_col
}

fn build_kv_tags_card(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let is_remote = s.backend.is_remote_mode();
    let mut tags_row = row().w_full().gap(6.0).center_y().flex_wrap();
    if s.backend.selected_secret_tags().is_empty() {
        tags_row = tags_row.child(text("No KV tags").font(k.ty.small).color(c.text_faint));
    } else {
        for tag in s.backend.selected_secret_tags() {
            let tk = tag.tag_key.clone();
            let label = match &tag.tag_value {
                Some(v) if !v.is_empty() => format!("{}={v}", tag.tag_key),
                _ => tag.tag_key.clone(),
            };
            tags_row = tags_row.child(
                Button::new(format!("{label} ×"))
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .disabled(is_remote)
                    .on_press(move |s: &mut DesktopApp| {
                        s.remove_kv_tag_from_selected_secret(&tk);
                    })
                    .build(k)
                    .key(format!("remove-tag-{}", tag.tag_key)),
            );
        }
    }

    let mut card = col()
        .key("detail-tags-card")
        .w_full()
        .py(14.0)
        .gap(8.0)
        .fill(c.layer_01.alpha(0.20))
        .border_sides([1.0, 0.0, 0.0, 0.0], c.border_muted)
        .child(text("KV Tags").font(k.ty.ui_medium).color(c.text_base))
        .child(tags_row)
        .child(
            row()
                .w_full()
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&s.detail_tag_key_edit)
                        .placeholder("Tag key")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_key_edit)
                        .build(k)
                        .key("detail-tag-key-input"),
                )
                .child(
                    TextInput::new(&s.detail_tag_value_edit)
                        .placeholder("Value (optional)")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.detail_tag_value_edit)
                        .build(k)
                        .key("detail-tag-value-input")
                        .grow(1.0)
                        .shrink()
                        .min_w(100.0),
                )
                .child(
                    Button::new("Add Tag")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(is_remote)
                        .on_press(|s: &mut DesktopApp| s.add_kv_tag_to_selected_secret())
                        .build(k)
                        .key("add-kv-tag-btn"),
                ),
        );
    if is_remote {
        card = card.child(
            text("KV tag edits require local mode.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    card
}

fn build_custom_fields_card(s: &DesktopApp, k: &Kit, is_revealed: bool) -> El {
    let c = &k.c;
    let is_remote = s.backend.is_remote_mode();
    let mut card = col()
        .key("detail-custom-fields-card")
        .w_full()
        .py(14.0)
        .gap(8.0)
        .fill(c.layer_01.alpha(0.20))
        .border_sides([1.0, 0.0, 0.0, 0.0], c.border_muted)
        .child(
            text("Encrypted Custom Fields")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        );

    if is_revealed && let Some(rev) = s.backend.revealed() {
        if rev.custom_fields.is_empty() {
            card = card.child(
                text("No custom fields on this version.")
                    .font(k.ty.small)
                    .color(c.text_faint),
            );
        } else {
            for cf in &rev.custom_fields {
                let name_owned = cf.name.clone();
                let copy_txt = cf.copyable_text();
                let is_hidden = cf.kind == CustomFieldKind::Hidden;
                let show_plain = !is_hidden || s.revealed_hidden_fields.contains(&cf.name);
                let mut r = row()
                    .key(format!("custom-field-{}", cf.name))
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .flex_wrap()
                    .child(
                        Badge::new(if is_hidden { "Hidden" } else { "Text" })
                            .variant(BadgeVariant::Subtle)
                            .build(k),
                    )
                    .child(
                        text(format!("{}:", cf.name))
                            .font(k.ty.small_medium)
                            .color(c.text_muted)
                            .w(110.0),
                    )
                    .child(if show_plain {
                        secure_revealed_text(
                            cf.as_display_text(),
                            &cf.name,
                            k.ty.small.mono(),
                            c.text_base,
                        )
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                    } else {
                        text("••••••••••••")
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .grow(1.0)
                    });
                if is_hidden {
                    let toggle_name = cf.name.clone();
                    r = r.child(
                        Button::new(if show_plain { "Hide" } else { "Show" })
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                if !s.revealed_hidden_fields.remove(&toggle_name) {
                                    s.revealed_hidden_fields.insert(toggle_name.clone());
                                }
                            })
                            .build(k)
                            .key(format!("toggle-cf-{}", cf.name)),
                    );
                }
                if let Some(sec) = copy_txt {
                    let lbl = cf.name.clone();
                    r = r.child(
                        Button::new("Copy")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                                s.copy_secret_with_ttl(
                                    tx,
                                    &sec,
                                    &format!("Copied custom field '{lbl}' (30s)."),
                                );
                            })
                            .build(k)
                            .key(format!("copy-cf-{}", cf.name)),
                    );
                }
                r = r.child(
                    Button::new("Remove")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(is_remote)
                        .on_press(move |s: &mut DesktopApp| {
                            s.remove_custom_field_from_selected_secret(&name_owned);
                        })
                        .build(k)
                        .key(format!("remove-cf-{}", cf.name)),
                );
                card = card.child(r);
            }
        }
    } else {
        card = card.child(
            text("Reveal entry to inspect custom fields, or add one below.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }

    card = card.child(
        row()
            .w_full()
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                TextInput::new(&s.custom_field_name_edit)
                    .placeholder("Field name")
                    .width(Some(140.0))
                    .on_edit(|s: &mut DesktopApp| &mut s.custom_field_name_edit)
                    .build(k)
                    .key("custom-field-name-input"),
            )
            .child(
                TextInput::new(&s.custom_field_value_edit)
                    .placeholder("Field value")
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.custom_field_value_edit)
                    .build(k)
                    .key("custom-field-value-input")
                    .grow(1.0)
                    .shrink()
                    .min_w(100.0),
            )
            .child(
                Checkbox::new(s.custom_field_hidden)
                    .label("Hidden")
                    .on_toggle(|s: &mut DesktopApp| {
                        s.custom_field_hidden = !s.custom_field_hidden;
                    })
                    .build(k)
                    .key("custom-field-hidden-chk"),
            )
            .child(
                Button::new("Add Field")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .disabled(is_remote)
                    .on_press(|s: &mut DesktopApp| s.add_custom_field_to_selected_secret())
                    .build(k)
                    .key("add-custom-field-btn"),
            ),
    );
    if is_remote {
        card = card.child(
            text("In-place custom field edits require local mode (use New Version to update payload).")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    card
}

fn build_entry_icon_card(s: &DesktopApp, k: &Kit, active_icon: Option<&str>) -> El {
    let c = &k.c;
    let has_local = s.backend.has_direct_local_client();
    let mut icon_row = row().w_full().gap(4.0).center_y().flex_wrap();
    for slug in BUILTIN_ICONS.iter().take(8) {
        let slug_owned = (*slug).to_owned();
        let active = active_icon == Some(*slug);
        icon_row = icon_row.child(
            Button::new(*slug)
                .chip(active)
                .disabled(!has_local)
                .on_press(move |s: &mut DesktopApp| s.set_selected_secret_icon(Some(&slug_owned)))
                .build(k)
                .key(format!("entry-icon-{slug}")),
        );
    }
    for ic in s
        .backend
        .icons()
        .iter()
        .filter(|i| i.kind == VaultIconKind::CustomPng)
    {
        let id_owned = ic.id.clone();
        let active = active_icon == Some(ic.id.as_str());
        icon_row = icon_row.child(
            Button::new(ic.id.as_str())
                .chip(active)
                .disabled(!has_local)
                .on_press(move |s: &mut DesktopApp| s.set_selected_secret_icon(Some(&id_owned)))
                .build(k)
                .key(format!("entry-custom-icon-{}", ic.id)),
        );
    }

    let mut card = col()
        .w_full()
        .py(14.0)
        .gap(6.0)
        .fill(c.layer_01.alpha(0.20))
        .border_sides([1.0, 0.0, 0.0, 0.0], c.border_muted)
        .child(
            text("Entry Icon")
                .font(k.ty.small_medium)
                .color(c.text_muted),
        )
        .child(icon_row);
    if !has_local {
        card = card.child(
            text("Entry icon updates require direct local unlock.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    }
    card
}

fn build_attachments_card(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut card = col()
        .key("attachments-card")
        .w_full()
        .py(14.0)
        .gap(8.0)
        .fill(c.layer_01.alpha(0.20))
        .border_sides([1.0, 0.0, 0.0, 0.0], c.border_muted)
        .child(
            text("Encrypted Attachments (<= 2 MiB)")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        );

    for att in s.backend.selected_attachments() {
        let aid = att.id;
        card = card.child(
            row()
                .key(format!("attachment-{aid}"))
                .w_full()
                .gap(6.0)
                .center_y()
                .child(secure_revealed_text(
                    att.filename.as_str(),
                    "Attachment filename",
                    k.ty.small.mono(),
                    c.text_base,
                ))
                .child(
                    Badge::new(format!("{} B", att.byte_len))
                        .variant(BadgeVariant::Subtle)
                        .build(k),
                )
                .child(
                    Button::new("Export")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.export_attachment_to_path(aid))
                        .build(k)
                        .key(format!("export-att-{aid}")),
                )
                .child(
                    Button::new("Delete")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| s.delete_attachment_by_id(aid))
                        .build(k)
                        .key(format!("delete-att-{aid}")),
                ),
        );
    }

    card.child(
        row()
            .w_full()
            .gap(6.0)
            .center_y()
            .flex_wrap()
            .child(
                TextInput::new(&s.attachment_src_path_edit)
                    .placeholder("File path to attach…")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.attachment_src_path_edit)
                    .build(k)
                    .key("attachment-src-input")
                    .grow(1.0)
                    .shrink()
                    .min_w(120.0),
            )
            .child(
                TextInput::new(&s.attachment_export_path_edit)
                    .placeholder("Export destination path…")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.attachment_export_path_edit)
                    .build(k)
                    .key("attachment-export-input")
                    .grow(1.0)
                    .shrink()
                    .min_w(120.0),
            )
            .child(
                Button::new("Attach File")
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut DesktopApp| s.attach_file_to_selected_secret())
                    .build(k)
                    .key("attach-file-btn"),
            ),
    )
}

fn build_version_history_card(s: &DesktopApp, k: &Kit, detail: &SecretDetailDto) -> El {
    let c = &k.c;
    let vault_id = detail.secret.vault_id;
    let secret_id = detail.secret.id;
    let current_ver = detail.secret.current_version_num;
    let is_revoked_key = detail
        .key_meta
        .as_ref()
        .is_some_and(|km| km.revoked_at.is_some());

    let mut card = col()
        .key("version-history-card")
        .w_full()
        .py(14.0)
        .gap(8.0)
        .fill(c.layer_01.alpha(0.20))
        .border_sides([1.0, 0.0, 0.0, 0.0], c.border_muted)
        .child(
            text(format!(
                "Version History ({})",
                s.backend.selected_versions().len()
            ))
            .font(k.ty.ui_medium)
            .color(c.text_base),
        );

    if s.backend.selected_versions().is_empty() {
        card = card.child(
            text("No version history recorded.")
                .font(k.ty.small)
                .color(c.text_faint),
        );
    } else {
        for v in s.backend.selected_versions() {
            let vnum = v.version_num;
            let is_current = vnum == current_ver;
            let mut r = row()
                .key(format!("version-row-{vnum}"))
                .w_full()
                .padding(6.0)
                .gap(6.0)
                .center_y()
                .flex_wrap()
                .fill(c.layer_01.alpha(0.30))
                .child(
                    Badge::new(format!("v{vnum}"))
                        .variant(if is_current {
                            BadgeVariant::Accent
                        } else {
                            BadgeVariant::Neutral
                        })
                        .build(k),
                );
            if is_current {
                r = r.child(Badge::new("Current").variant(BadgeVariant::Subtle).build(k));
            }
            r = r
                .child(
                    text(v.created_at.as_str())
                        .font(k.ty.small.mono())
                        .color(c.text_muted)
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .truncate(),
                )
                .child(
                    Button::new("Inspect")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(is_revoked_key)
                        .on_press(move |s: &mut DesktopApp| {
                            s.inspect_version_action(vault_id, secret_id, vnum);
                        })
                        .build(k)
                        .key(format!("inspect-version-{vnum}")),
                )
                .child(
                    Button::new("Copy")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(is_revoked_key)
                        .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                            s.copy_version_action(vault_id, secret_id, vnum, tx);
                        })
                        .build(k)
                        .key(format!("copy-version-{vnum}")),
                )
                .child(
                    Button::new("Restore")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Mini)
                        .disabled(is_current || is_revoked_key)
                        .on_press(move |s: &mut DesktopApp| {
                            s.restore_version_action(vault_id, secret_id, vnum);
                        })
                        .build(k)
                        .key(format!("restore-version-{vnum}")),
                );
            card = card.child(r);
        }
    }

    card
}

impl DesktopApp {
    pub(crate) fn toggle_detail_move(&mut self) {
        if self.detail_move.open {
            self.detail_move.open = false;
            return;
        }
        if let Some(detail) = self.backend.selected_detail() {
            let title = detail.secret.title.clone().unwrap_or_default();
            self.detail_move = DetailMoveState {
                open: true,
                folder_id: detail.secret.folder_id,
                title_edit: rune::TextEdit::new(title),
            };
        }
    }

    pub(crate) fn apply_detail_move_rename(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id, rv) = (
            detail.secret.vault_id,
            detail.secret.id,
            detail.secret.row_version,
        );
        let folder_id = self.detail_move.folder_id;
        let new_title = self.detail_move.title_edit.text.trim().to_owned();
        if new_title.is_empty() {
            self.set_error("Title is required for move/rename.");
            return;
        }
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .move_or_rename_secret(vault_id, secret_id, folder_id, &new_title, rv),
        ) {
            Ok(updated) => {
                self.detail_move.open = false;
                self.set_info(format!("Moved/renamed to '{}'.", updated.path));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn link_selected_passphrase_secret(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        passphrase_secret_id: Option<Id>,
    ) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.link_passphrase_secret(
            vault_id,
            secret_id,
            passphrase_secret_id,
        )) {
            Ok(()) => self.set_info(if passphrase_secret_id.is_some() {
                "Linked passphrase secret updated."
            } else {
                "Passphrase secret unlinked."
            }),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn unlink_secret_link_action(
        &mut self,
        vault_id: Id,
        source_id: Id,
        target_id: Id,
        kind: SecretLinkKind,
    ) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .unlink_secret_link(vault_id, kind, source_id, target_id, source_id),
        ) {
            Ok(()) => self.set_info("Secret link removed."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn inspect_version_action(&mut self, vault_id: Id, secret_id: Id, version_num: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .inspect_secret_version(vault_id, secret_id, version_num),
        ) {
            Ok(_) => {
                self.active_modal = ActiveModal::VersionInspect {
                    secret_id,
                    version_num,
                };
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn restore_version_action(&mut self, vault_id: Id, secret_id: Id, version_num: u64) {
        let Some(expected_rv) = self
            .backend
            .selected_detail()
            .filter(|d| d.secret.id == secret_id)
            .map(|d| d.secret.row_version)
        else {
            self.set_error("Entry not selected.");
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.restore_secret_version(
            vault_id,
            secret_id,
            version_num,
            expected_rv,
        )) {
            Ok(updated) => self.set_info(format!(
                "Restored v{version_num} as new current version v{}.",
                updated.current_version_num
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn copy_version_action(
        &mut self,
        vault_id: Id,
        secret_id: Id,
        version_num: u64,
        tx: &mut Tx,
    ) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .inspect_secret_version(vault_id, secret_id, version_num),
        ) {
            Ok(rev) => {
                let sec = rev.primary_secret_text();
                self.backend.clear_inspected_version();
                if let Some(val) = sec {
                    self.copy_secret_with_ttl(
                        tx,
                        &val,
                        &format!("Copied v{version_num} secret to clipboard (30s)."),
                    );
                } else {
                    self.set_info(format!("No copyable secret text on v{version_num}."));
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_selected_secret_icon(&mut self, icon_id: Option<&str>) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_icon(vault_id, secret_id, icon_id)) {
            Ok(()) => self.set_info("Entry icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn add_kv_tag_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let key = self.detail_tag_key_edit.text.trim().to_owned();
        let val_raw = self.detail_tag_value_edit.text.trim().to_owned();
        if key.is_empty() {
            self.set_error("Tag key is required.");
            return;
        }
        let mut combined: Vec<(String, Option<String>)> = self
            .backend
            .selected_secret_tags()
            .iter()
            .filter(|t| t.tag_key != key)
            .map(|t| (t.tag_key.clone(), t.tag_value.clone()))
            .collect();
        combined.push((key, (!val_raw.is_empty()).then_some(val_raw)));
        let borrowed: Vec<(&str, Option<&str>)> = combined
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_deref()))
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(vault_id, secret_id, &borrowed)) {
            Ok(()) => {
                self.detail_tag_key_edit.replace_text("");
                self.detail_tag_value_edit.replace_text("");
                self.set_info("KV tags updated.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn remove_kv_tag_from_selected_secret(&mut self, tag_key: &str) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let remaining: Vec<(String, Option<String>)> = self
            .backend
            .selected_secret_tags()
            .iter()
            .filter(|t| t.tag_key != tag_key)
            .map(|t| (t.tag_key.clone(), t.tag_value.clone()))
            .collect();
        let borrowed: Vec<(&str, Option<&str>)> = remaining
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_deref()))
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_secret_tags(vault_id, secret_id, &borrowed)) {
            Ok(()) => self.set_info("KV tag removed."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn add_custom_field_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let name = self.custom_field_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Custom field name is required.");
            return;
        }
        let val = SecretBytes::from_slice(self.custom_field_value_edit.text.as_bytes());
        let kind = if self.custom_field_hidden {
            CustomFieldKind::Hidden
        } else {
            CustomFieldKind::Text
        };

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            let mut fields: Vec<CustomField> = if let Some(r) = self.backend.revealed()
                && r.secret_id == secret_id
            {
                r.custom_fields
                    .iter()
                    .map(|cf| CustomField {
                        name: cf.name.clone(),
                        kind: cf.kind,
                        value: SecretBytes::from_slice(cf.value.expose()),
                    })
                    .collect()
            } else {
                let r = self
                    .backend
                    .reveal_secret(vault_id, secret_id, None)
                    .await?;
                let list = r
                    .custom_fields
                    .iter()
                    .map(|cf| CustomField {
                        name: cf.name.clone(),
                        kind: cf.kind,
                        value: SecretBytes::from_slice(cf.value.expose()),
                    })
                    .collect();
                self.backend.hide_revealed();
                list
            };
            fields.retain(|f| f.name != name);
            fields.push(CustomField {
                name,
                kind,
                value: val,
            });
            self.backend
                .set_secret_custom_fields(vault_id, secret_id, fields)
                .await
        });
        match res {
            Ok(()) => {
                self.custom_field_name_edit.replace_text("");
                self.custom_field_value_edit.replace_text("");
                self.set_info("Encrypted custom field saved.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn remove_custom_field_from_selected_secret(&mut self, field_name: &str) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let Some(r) = self.backend.revealed() else {
            return;
        };
        let fields: Vec<CustomField> = r
            .custom_fields
            .iter()
            .filter(|cf| cf.name != field_name)
            .map(|cf| CustomField {
                name: cf.name.clone(),
                kind: cf.kind,
                value: SecretBytes::from_slice(cf.value.expose()),
            })
            .collect();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .set_secret_custom_fields(vault_id, secret_id, fields),
        ) {
            Ok(()) => self.set_info("Custom field removed."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn attach_file_to_selected_secret(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let src_path = PathBuf::from(self.attachment_src_path_edit.text.trim());
        let content_type = if self.attachment_content_type_edit.text.trim().is_empty() {
            "application/octet-stream".to_owned()
        } else {
            self.attachment_content_type_edit.text.trim().to_owned()
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .attach_file(vault_id, secret_id, &src_path, &content_type),
        ) {
            Ok(meta) => self.set_info(format!(
                "Encrypted attachment stored ({} bytes).",
                meta.byte_len
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn export_attachment_to_path(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let vault_id = detail.secret.vault_id;
        let dest = PathBuf::from(self.attachment_export_path_edit.text.trim());
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .export_attachment(vault_id, attachment_id, &dest),
        ) {
            Ok(meta) => self.set_info(format!(
                "Saved decrypted attachment ({} bytes) to {}.",
                meta.byte_len,
                dest.display()
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn delete_attachment_by_id(&mut self, attachment_id: Id) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .delete_attachment(vault_id, attachment_id, secret_id),
        ) {
            Ok(()) => self.set_info("Attachment deleted."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn compute_selected_totp(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.compute_totp(vault_id, secret_id)) {
            Ok(_) => self.set_info("Computed live TOTP code."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn advance_selected_hotp(&mut self) {
        let Some(detail) = self.backend.selected_detail() else {
            return;
        };
        let (vault_id, secret_id) = (detail.secret.vault_id, detail.secret.id);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.advance_hotp(vault_id, secret_id)) {
            Ok(_) => self.set_info("Generated next HOTP code (counter persisted)."),
            Err(e) => self.set_error(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uri_includes_kind_and_path() {
        assert_eq!(
            canonical_entry_uri("work", VaultSecretKind::Login, "team/service").as_deref(),
            Some("vg://work/logins/team/service")
        );
        assert!(
            canonical_entry_uri("invalid slug", VaultSecretKind::Login, "team/service").is_none()
        );
    }
}
