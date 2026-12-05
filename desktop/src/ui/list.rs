//! Center column: search bar, horizontal entry filter chips (`All`, `Secrets`, `Logins`,
//! `Certificates`, `SSH Keys`, `age Keys`, `Other Keys`, `Notes`, `Passkeys`), `+ New`, `Import…`,
//! and scrollable entry list.

use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Kit, TextInput, glyphs};
use vaelguard_core::VaultSecretKind;

use crate::backend::{EntryFilterChip, ExpiryState, classify_expiry};
use crate::state::{DesktopApp, ImportModalKind};
use crate::ui::{key_usage_label, kind_icon_slug, kind_label, render_entry_icon};

pub(crate) fn build_entry_list(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;

    let search = TextInput::new(&s.search_edit)
        .label("Search entries")
        .placeholder("Filter by title, path, or tag…")
        .leading_icon(&glyphs::SEARCH)
        .width(None)
        .on_edit(|s: &mut DesktopApp| &mut s.search_edit)
        .on_change(|s: &mut DesktopApp, _| s.refresh_secrets_from_search())
        .build(k)
        .key("search-box");

    // Horizontal filter chips arranged across two clean compact rows so none clip at 340px width.
    let active_chip = s.backend.filter_chip();
    let chip_btn = |chip: EntryFilterChip| -> El {
        let is_active = active_chip == chip;
        Button::new(chip.label())
            .variant(if is_active {
                ButtonVariant::Contrast
            } else {
                ButtonVariant::Outline
            })
            .control_size(ControlSize::Mini)
            .on_press(move |s: &mut DesktopApp| s.select_filter_chip(chip))
            .build(k)
            .key(chip.a11y_key())
    };

    let filter_chips = col()
        .key("filter-chips")
        .role("tablist")
        .label("Entry filter chips")
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .gap(4.0)
                .child(chip_btn(EntryFilterChip::All))
                .child(chip_btn(EntryFilterChip::Secrets))
                .child(chip_btn(EntryFilterChip::Logins))
                .child(chip_btn(EntryFilterChip::Certificates))
                .child(chip_btn(EntryFilterChip::Notes)),
        )
        .child(
            row()
                .w_full()
                .gap(4.0)
                .child(chip_btn(EntryFilterChip::SshKeys))
                .child(chip_btn(EntryFilterChip::AgeKeys))
                .child(chip_btn(EntryFilterChip::OtherKeys))
                .child(chip_btn(EntryFilterChip::Passkeys)),
        );

    let mut list_col = col()
        .key("entries-list")
        .role("list")
        .label("Vault entries")
        .w_full()
        .gap(6.0);

    if s.backend.secrets().is_empty() {
        list_col = list_col.child(
            text(if s.backend.selected_vault_id().is_some() {
                "No matching entries"
            } else {
                "Select a vault to inspect entries"
            })
            .font(k.ty.body)
            .color(c.text_faint)
            .padding(12.0),
        );
    } else {
        for secret in s.backend.secrets() {
            let secret_id = secret.id;
            let vault_id = secret.vault_id;
            let selected = s
                .backend
                .selected_detail()
                .is_some_and(|d| d.secret.id == secret_id);
            let fill = if selected { c.layer_02 } else { c.layer_01 };
            let border = if selected {
                c.border_focus
            } else {
                c.border_base
            };
            let title_text = secret.title.as_deref().unwrap_or(&secret.path);
            let expiry = classify_expiry(secret.expires_at.as_deref());
            let icon_id = s.backend.secret_icon_id(secret_id);

            let badge_txt = match (secret.secret_kind, secret.key_usage) {
                (VaultSecretKind::Key, Some(u)) => key_usage_label(u),
                _ => kind_label(secret.secret_kind),
            };

            let mut badges = row().gap(4.0).center_y();
            badges = badges.child(
                Badge::new(badge_txt)
                    .variant(BadgeVariant::Subtle)
                    .build(k)
                    .a11y_hidden(),
            );
            badges = badges.child(
                Badge::new(format!("v{}", secret.current_version_num))
                    .variant(BadgeVariant::Neutral)
                    .build(k)
                    .a11y_hidden(),
            );
            match expiry {
                ExpiryState::Expired => {
                    badges = badges.child(
                        Badge::new("Expired")
                            .variant(BadgeVariant::Accent)
                            .build(k)
                            .a11y_hidden(),
                    );
                }
                ExpiryState::ExpiringSoon => {
                    badges = badges.child(
                        Badge::new("Expiring soon")
                            .variant(BadgeVariant::Neutral)
                            .build(k)
                            .a11y_hidden(),
                    );
                }
                ExpiryState::None | ExpiryState::Active => {}
            }
            if secret.disabled {
                badges = badges.child(
                    Badge::new("Disabled")
                        .variant(BadgeVariant::Neutral)
                        .build(k)
                        .a11y_hidden(),
                );
            }

            list_col = list_col.child(
                col()
                    .key(format!("entry-{}", secret.id))
                    .role("button")
                    .label(format!("{title_text} ({})", secret.path))
                    .checked(selected)
                    .focusable(true)
                    .w_full()
                    .padding(10.0)
                    .gap(4.0)
                    .radius(k.radius.md)
                    .fill(fill)
                    .border(1.0, border)
                    .hover(c.hover)
                    .focus_ring(2.0, 1.0, c.border_focus)
                    .on_press(move |s: &mut DesktopApp| s.select_secret(vault_id, secret_id))
                    .child(
                        row()
                            .w_full()
                            .gap(6.0)
                            .center_y()
                            .child(
                                render_entry_icon(
                                    s,
                                    icon_id,
                                    kind_icon_slug(secret.secret_kind),
                                    14.0,
                                    c.text_muted,
                                )
                                .a11y_hidden(),
                            )
                            .child(
                                text(title_text)
                                    .font(k.ty.ui_medium)
                                    .color(c.text_base)
                                    .grow(1.0)
                                    .truncate()
                                    .a11y_hidden(),
                            )
                            .child(badges),
                    )
                    .child(
                        text(secret.path.as_str())
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .truncate()
                            .a11y_hidden(),
                    ),
            );
        }
    }

    let default_create_kind = active_chip.as_kind().unwrap_or(VaultSecretKind::Secret);

    col()
        .key("entry-list-pane")
        .w(340.0)
        .h_full()
        .padding(12.0)
        .gap(8.0)
        .fill(c.bg_base)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(
                    text(format!("Entries ({})", s.backend.secrets().len()))
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Import…")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Small)
                        .disabled(
                            s.backend.selected_vault_id().is_none()
                                || !s.backend.has_direct_local_client(),
                        )
                        .on_press(|s: &mut DesktopApp| {
                            s.open_import_modal(ImportModalKind::CertificateOrPfx);
                        })
                        .build(k)
                        .key("list-import-btn"),
                )
                .child(
                    Button::new("+ New")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .disabled(s.backend.selected_vault_id().is_none())
                        .on_press(move |s: &mut DesktopApp| {
                            s.open_create_editor(default_create_kind);
                        })
                        .build(k)
                        .key("new-entry-btn"),
                ),
        )
        .child(search)
        .child(filter_chips)
        .child(
            col()
                .w_full()
                .grow(1.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(list_col),
        )
}
