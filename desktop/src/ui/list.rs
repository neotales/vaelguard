//! Metadata-only search, composable facets, and flat master list.
use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{ButtonVariant, Kit, Select, SelectAppearance, glyphs};
use vaelguard_core::VaultSecretKind;

use super::controls::{Button, TextInput, selection_row};
use super::{kind_icon_slug, kind_label, render_entry_icon};
use crate::backend::{EntryFilterChip, EntrySort, ExpiryState, HealthFilter, classify_expiry};
use crate::state::{DesktopApp, ImportModalKind, OpenDropdown};

pub(crate) fn build_entry_list(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mut input_kit = k.clone();
    input_kit.c.bg_base = k.c.surface_base;
    input_kit.c.bg_button_neutral = k.c.surface_base;
    let search = row()
        .w_full()
        .gap(6.0)
        .center_y()
        .child(
            TextInput::new(&s.search_edit)
                .label("Search entry metadata")
                .placeholder("Search entries…  Ctrl+K")
                .leading_icon(&glyphs::SEARCH)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.search_edit)
                .on_change(|s: &mut DesktopApp, _| s.refresh_secrets_from_search())
                .build(&input_kit)
                .key("search-box")
                .grow(1.0)
                .shrink()
                .min_w(0.0),
        )
        .child(
            Button::new(if s.backend.search_all_vaults() {
                "All vaults"
            } else {
                "This vault"
            })
            .variant(ButtonVariant::Outline)
            .on_press(|s: &mut DesktopApp| s.toggle_search_scope())
            .build(k)
            .key("search-scope")
            .help("Change search scope"),
        );

    let mut kinds = row()
        .key("filter-chips")
        .label("Entry kind")
        .w_full()
        .gap(4.0)
        .flex_wrap();
    for chip in EntryFilterChip::USER_CHIPS {
        kinds = kinds.child(
            Button::new(chip.label())
                .chip(s.backend.filter_chip() == chip)
                .on_press(move |s: &mut DesktopApp| s.select_filter_chip(chip))
                .build(k)
                .checked(s.backend.filter_chip() == chip)
                .key(chip.a11y_key()),
        );
    }
    let health_labels = ["All health", "Expiring soon", "Expired", "Revoked"];
    let health_index = HealthFilter::ALL
        .iter()
        .position(|filter| *filter == s.backend.health_filter())
        .unwrap_or(0);
    let health = Select::new("health-filter", &health_labels)
        .label("Entry health")
        .current(Some(health_labels[health_index]))
        .open(s.open_dropdown == OpenDropdown::ListHealth)
        .on_toggle(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::ListHealth {
                OpenDropdown::None
            } else {
                OpenDropdown::ListHealth
            };
        })
        .on_close(|s: &mut DesktopApp| s.open_dropdown = OpenDropdown::None)
        .on_choose(move |s: &mut DesktopApp, value, _| {
            if let Some(index) = health_labels.iter().position(|label| *label == value) {
                s.backend.hide_revealed();
                s.backend.set_health_filter(HealthFilter::ALL[index]);
            }
            s.open_dropdown = OpenDropdown::None;
        })
        .build(k, overlays)
        .px(4.0);
    let sort_labels = EntrySort::ALL.map(EntrySort::label);
    let sorting = Select::new("sort-entries", &sort_labels)
        .label("Sort entries")
        .current(Some(s.backend.entry_sort().label()))
        .open(s.open_dropdown == OpenDropdown::ListSort)
        .on_toggle(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::ListSort {
                OpenDropdown::None
            } else {
                OpenDropdown::ListSort
            };
        })
        .on_close(|s: &mut DesktopApp| s.open_dropdown = OpenDropdown::None)
        .on_choose(|s: &mut DesktopApp, value, _| {
            if let Some(sort) = EntrySort::ALL
                .into_iter()
                .find(|sort| sort.label() == value)
            {
                s.backend.set_entry_sort(sort);
            }
            s.open_dropdown = OpenDropdown::None;
        })
        .build(k, overlays)
        .px(4.0);
    let mut facets = col().w_full().gap(6.0).child(kinds);
    if !s.backend.vault_tags().is_empty() {
        let tags = s.backend.vault_tags().to_vec();
        let current = s.backend.tag_filter();
        let mut labels = vec!["All tags".to_owned()];
        labels.extend(tags.iter().map(|(key, value)| {
            value.as_ref().map_or_else(
                || format!("Tag: {key}"),
                |value| format!("Tag: {key}={value}"),
            )
        }));
        let index = current
            .and_then(|t| tags.iter().position(|v| v == t))
            .map_or(0, |i| i + 1);
        let refs: Vec<_> = labels.iter().map(String::as_str).collect();
        let labels_choose = labels.clone();
        facets = facets.child(
            Select::new("tag-filter", &refs)
                .label("Filter by tag")
                .current(Some(&labels[index]))
                .appearance(SelectAppearance::Field)
                .width(316.0)
                .open(s.open_dropdown == OpenDropdown::ListTag)
                .on_toggle(|s: &mut DesktopApp| {
                    s.open_dropdown = if s.open_dropdown == OpenDropdown::ListTag {
                        OpenDropdown::None
                    } else {
                        OpenDropdown::ListTag
                    };
                })
                .on_close(|s: &mut DesktopApp| s.open_dropdown = OpenDropdown::None)
                .on_choose(move |s: &mut DesktopApp, value, _| {
                    let picked = labels_choose.iter().position(|label| label == value);
                    s.select_tag_filter(
                        picked
                            .and_then(|i| i.checked_sub(1))
                            .map(|i| tags[i].clone()),
                    );
                    s.open_dropdown = OpenDropdown::None;
                })
                .build(k, overlays),
        );
    }

    let mut entries = col()
        .key("entries-list")
        .role("list")
        .label("Vault entries")
        .w_full();
    for secret in s.backend.secrets() {
        let id = secret.id;
        let vault = secret.vault_id;
        let selected = s
            .backend
            .selected_detail()
            .is_some_and(|d| d.secret.id == id);
        let title = secret.title.as_deref().unwrap_or(&secret.path);
        let expiry = match classify_expiry(secret.expires_at.as_deref()) {
            ExpiryState::Expired => " · Expired",
            ExpiryState::ExpiringSoon => " · Expiring soon",
            _ => "",
        };
        entries = entries.child(
            selection_row(row(), k, selected)
                .key(format!("entry-{id}"))
                .role("button")
                .label(format!("{title} ({})", secret.path))
                .help(secret.path.as_str())
                .checked(selected)
                .focusable(true)
                .w_full()
                .min_h(64.0)
                .px(10.0)
                .py(9.0)
                .gap(10.0)
                .center_y()
                .on_press(move |s: &mut DesktopApp| s.select_secret(vault, id))
                .child(
                    render_entry_icon(
                        s,
                        s.backend.secret_icon_id(id),
                        kind_icon_slug(secret.secret_kind),
                        16.0,
                        c.text_muted,
                    )
                    .a11y_hidden(),
                )
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .min_w(0.0)
                        .gap(3.0)
                        .child(
                            text(title)
                                .font(k.ty.ui_medium)
                                .color(c.text_base)
                                .truncate()
                                .help_when_truncated(title)
                                .a11y_hidden(),
                        )
                        .child(
                            text(if s.backend.search_all_vaults() {
                                let slug = s
                                    .backend
                                    .vaults()
                                    .iter()
                                    .find(|v| v.id == vault)
                                    .map_or("", |v| v.slug.as_str());
                                format!("{slug} / {}", secret.path)
                            } else {
                                secret.path.clone()
                            })
                            .font(k.ty.small)
                            .color(c.text_muted)
                            .truncate()
                            .a11y_hidden(),
                        )
                        .child(
                            text(format!(
                                "{} · v{}{expiry}",
                                kind_label(secret.secret_kind),
                                secret.current_version_num
                            ))
                            .font(k.ty.small.mono())
                            .color(if expiry.is_empty() {
                                c.text_muted
                            } else {
                                c.warning.fg
                            })
                            .truncate()
                            .a11y_hidden(),
                        ),
                ),
        );
    }
    if s.backend.secrets().is_empty() {
        entries = entries.child(
            text(if s.backend.selected_vault_id().is_some() {
                "No matching entries. Try clearing filters."
            } else {
                "Unlock a vault to see entries."
            })
            .font(k.ty.ui)
            .color(c.text_muted)
            .padding(12.0)
            .wrap()
            .w_full(),
        );
    }
    let kind = s
        .backend
        .filter_chip()
        .as_kind()
        .unwrap_or(VaultSecretKind::Secret);
    let mut count = row()
        .w_full()
        .gap(4.0)
        .center_y()
        .child(health)
        .child(sorting)
        .child(
            text(format!(
                "{} of {}",
                s.backend.secrets().len(),
                if s.backend.search_all_vaults() {
                    s.backend.cross_vault_secrets.len()
                } else {
                    s.backend.all_vault_secrets().len()
                }
            ))
            .key("match-count")
            .role("status")
            .font(k.ty.small.mono())
            .color(c.text_muted)
            .grow(1.0),
        );
    if s.backend.has_entry_filters() {
        count = count.child(
            rune_kit::Button::new("Clear")
                .variant(ButtonVariant::GhostMuted)
                .on_press(|s: &mut DesktopApp| {
                    s.search_edit.replace_text("");
                    s.backend.hide_revealed();
                    s.backend.clear_entry_filters();
                })
                .build(k)
                .px(6.0)
                .help("Clear filters")
                .key("clear-filters"),
        );
    }
    col()
        .key("entry-list-pane")
        .w(340.0)
        .h_full()
        .fill(c.bg_base)
        .child(
            col()
                .w_full()
                .padding(12.0)
                .gap(6.0)
                .fill(c.layer_01)
                .child(
                    row()
                        .w_full()
                        .center_y()
                        .gap(6.0)
                        .child(
                            text("Entries")
                                .font(k.ty.ui_medium)
                                .color(c.text_base)
                                .grow(1.0),
                        )
                        .child(
                            Button::new("Import…")
                                .variant(ButtonVariant::Outline)
                                .disabled(
                                    s.backend.selected_vault_id().is_none()
                                        || !s.backend.has_direct_local_client(),
                                )
                                .on_press(|s: &mut DesktopApp| {
                                    s.open_import_modal(ImportModalKind::CertificateOrPfx)
                                })
                                .build(k)
                                .key("list-import-btn"),
                        )
                        .child(
                            Button::new("New")
                                .variant(ButtonVariant::Contrast)
                                .disabled(s.backend.selected_vault_id().is_none())
                                .on_press(move |s: &mut DesktopApp| s.open_create_editor(kind))
                                .build(k)
                                .key("new-entry-btn"),
                        ),
                )
                .child(search)
                .child(facets)
                .child(count),
        )
        .child(rune::el().w_full().h(1.0).fill(c.border_muted))
        .child(
            col()
                .w_full()
                .grow(1.0)
                .shrink()
                .min_h(0.0)
                .scroll(ScrollSpec {
                    stick_bottom: false,
                })
                .child(entries),
        )
}
