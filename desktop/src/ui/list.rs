//! Center list pane: metadata-only search and facets for Secrets, plus plain
//! list panes for the Certs and Keys domains.

use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{ButtonVariant, Kit, Menu, MenuItem, Placement, Select, SelectAppearance, glyphs};
use vaelguard_core::api::{CertSummaryDto, KeySummaryDto};

use super::controls::{Button, TextInput, inset_well, selection_row};
use super::{key_usage_label, kind_icon_slug, kind_label, render_entry_icon};
use crate::backend::{
    BackendMode, EntryFilterChip, EntrySort, ExpiryState, HealthFilter, classify_expiry,
};
use crate::state::{DesktopApp, DomainView, ImportModalKind, OpenDropdown, SecretViewMode};

fn expiry_suffix(expires_at: Option<&str>) -> &'static str {
    match classify_expiry(expires_at) {
        ExpiryState::Expired => " · Expired",
        ExpiryState::ExpiringSoon => " · Expiring soon",
        _ => "",
    }
}

fn pane_shell(k: &Kit, title: &str, entries: El, footer: El) -> El {
    let _ = title;
    col()
        .key("entry-list-pane")
        .w(340.0)
        .h_full()
        .fill(k.c.bg_base)
        .child(footer)
        .child(el_divider(k))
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

fn el_divider(k: &Kit) -> El {
    rune::el().w_full().h(1.0).fill(k.c.border_muted)
}

pub(crate) fn build_entry_list(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    match s.domain_view {
        DomainView::Certs => build_cert_list(s, k, overlays),
        DomainView::Keys => build_key_list(s, k, overlays),
        DomainView::Secrets => build_secret_list(s, k, overlays),
    }
}

fn view_menu(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let certs_on = s.cert_key_ui_enabled;
    let trigger = Button::new("View")
        .variant(ButtonVariant::Outline)
        .on_press(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::ViewMenu {
                OpenDropdown::None
            } else {
                OpenDropdown::ViewMenu
            };
        })
        .build(k)
        .key("view-menu-btn");
    Menu::new("view-menu")
        .label("View")
        .trigger(trigger)
        .open(s.open_dropdown == OpenDropdown::ViewMenu)
        .min_width(200.0)
        .placement(Placement::BottomStart)
        .on_close(|s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::ViewMenu {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .item(
            MenuItem::new("Secrets")
                .key("domain-secrets")
                .checked(s.domain_view == DomainView::Secrets)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.set_domain_view(DomainView::Secrets);
                }),
        )
        .item(
            MenuItem::new("Certs")
                .key("domain-certs")
                .checked(s.domain_view == DomainView::Certs)
                .disabled(!certs_on)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.set_domain_view(DomainView::Certs);
                }),
        )
        .item(
            MenuItem::new("Keys")
                .key("domain-keys")
                .checked(s.domain_view == DomainView::Keys)
                .disabled(!certs_on)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.set_domain_view(DomainView::Keys);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Show Certs and Keys")
                .key("cert-key-ui-toggle")
                .checked(certs_on)
                .on_select(|s: &mut DesktopApp| {
                    let next = !s.cert_key_ui_enabled;
                    s.set_cert_key_ui_enabled(next);
                    s.open_dropdown = OpenDropdown::None;
                }),
        )
        .separator()
        .item(
            MenuItem::new("Tree")
                .key("view-mode-tree")
                .checked(s.secret_view_mode == SecretViewMode::Tree)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.set_secret_view_mode(SecretViewMode::Tree);
                }),
        )
        .item(
            MenuItem::new("Flat K/V")
                .key("secret-view-mode-switcher")
                .checked(s.secret_view_mode == SecretViewMode::FlatKv)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.set_secret_view_mode(SecretViewMode::FlatKv);
                }),
        )
        .build(k, overlays)
}

fn directory_breadcrumb(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let vault = s
        .backend
        .selected_vault()
        .map(|v| v.name.clone())
        .unwrap_or_else(|| "Local vault".to_owned());
    let query = s.backend.search_query().trim();
    // A sticky all-vaults flag with an empty query is not a search. The
    // breadcrumb stays the selected directory (RootOnly = the vault name).
    let query_active = !query.is_empty();
    let label = if query_active && s.backend.search_all_vaults() {
        "Search results across all vaults".to_owned()
    } else if query_active {
        format!("Search results across {vault}")
    } else if s.secret_view_mode == SecretViewMode::FlatKv {
        vault
    } else if let Some(gid) = s.backend.selected_group_id() {
        let prefix = s.backend.group_display_path(gid);
        if prefix.is_empty() {
            vault
        } else {
            format!("{vault} / {prefix}")
        }
    } else {
        vault
    };
    text(label.clone())
        .key("list-breadcrumb")
        .role("navigation")
        .label(label)
        .font(k.ty.ui_medium)
        .color(c.text_base)
        .grow(1.0)
        .shrink()
        .min_w(0.0)
        .truncate()
}

struct ListHeaderAction {
    new_label: &'static str,
    new_key: &'static str,
    import_key: &'static str,
    on_new: fn(&mut DesktopApp),
}

fn list_header(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    title: &str,
    action: ListHeaderAction,
) -> El {
    let c = &k.c;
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
                .child(view_menu(s, k, overlays))
                .child(
                    text(title.to_owned())
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .grow(1.0)
                        .truncate(),
                )
                .child(
                    Button::new("Import…")
                        .variant(ButtonVariant::Outline)
                        .disabled(!s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| {
                            s.open_import_modal(ImportModalKind::CertificateOrPfx);
                        })
                        .build(k)
                        .key(action.import_key),
                )
                .child(
                    Button::new(action.new_label)
                        .variant(ButtonVariant::Contrast)
                        .disabled(s.backend.selected_vault_id().is_none())
                        .on_press(action.on_new)
                        .build(k)
                        .key(action.new_key),
                ),
        )
}

fn build_cert_list(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mut entries = col()
        .key("certs-list")
        .role("list")
        .label("Certificates")
        .w_full();
    for cert in &s.certs {
        let cert_id = cert.id;
        let selected = s.selected_cert_id == Some(cert_id);
        let expiry = expiry_suffix(cert.expires_at.as_deref().or(Some(cert.not_after.as_str())));
        entries = entries.child(cert_row(s, k, cert, selected, expiry));
    }
    if s.certs.is_empty() {
        entries = entries.child(
            text(if s.backend.selected_vault_id().is_some() {
                "No certificates in this vault."
            } else {
                "Unlock a vault to see certificates."
            })
            .font(k.ty.ui)
            .color(c.text_muted)
            .padding(12.0)
            .wrap()
            .w_full(),
        );
    }
    let header = list_header(
        s,
        k,
        overlays,
        "Certificates",
        ListHeaderAction {
            new_label: "New",
            new_key: "new-cert-btn",
            import_key: "list-import-cert-btn",
            on_new: |s: &mut DesktopApp| {
                s.selected_cert_id = None;
                s.cert_key_name_edit.replace_text("");
                s.cert_key_desc_edit.replace_text("");
                s.cert_leaf_pem_edit.replace_text("");
                s.switch_pane(crate::state::RightPaneView::Detail);
            },
        },
    );
    let footer = col().w_full().child(header).child(
        row().w_full().px(12.0).py(4.0).child(
            text(format!("{} certificates", s.certs.len()))
                .key("cert-match-count")
                .role("status")
                .font(k.ty.small.mono())
                .color(c.text_muted),
        ),
    );
    pane_shell(k, "Certificates", entries, footer)
}

fn cert_row(
    s: &DesktopApp,
    k: &Kit,
    cert: &CertSummaryDto,
    selected: bool,
    expiry: &'static str,
) -> El {
    let c = &k.c;
    let cert_id = cert.id;
    selection_row(row(), k, selected)
        .key(format!("entry-{cert_id}"))
        .role("button")
        .label(format!("{} ({})", cert.name, cert.subject))
        .help(cert.subject.as_str())
        .checked(selected)
        .focusable(true)
        .w_full()
        .min_h(64.0)
        .px(10.0)
        .py(9.0)
        .gap(10.0)
        .center_y()
        .on_press(move |s: &mut DesktopApp| s.select_cert(cert_id))
        .child(render_entry_icon(s, None, "cert", 16.0, c.text_muted).a11y_hidden())
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(cert.name.as_str())
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .truncate()
                        .help_when_truncated(cert.name.as_str())
                        .a11y_hidden(),
                )
                .child(
                    text(cert.subject.as_str())
                        .font(k.ty.small)
                        .color(c.text_muted)
                        .truncate()
                        .help_when_truncated(cert.subject.as_str())
                        .a11y_hidden(),
                )
                .child(
                    text(format!("SHA-256 {}{expiry}", cert.fingerprint))
                        .font(k.ty.small.mono())
                        .color(if expiry.is_empty() {
                            c.text_muted
                        } else {
                            c.warning.fg
                        })
                        .truncate()
                        .help_when_truncated(cert.fingerprint.as_str())
                        .a11y_hidden(),
                ),
        )
}

fn build_key_list(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mut entries = col().key("keys-list").role("list").label("Keys").w_full();
    for key in &s.keys {
        let key_id = key.id;
        let selected = s.selected_key_id == Some(key_id);
        entries = entries.child(key_row(s, k, key, selected));
    }
    if s.keys.is_empty() {
        entries = entries.child(
            text(if s.backend.selected_vault_id().is_some() {
                "No keys in this vault."
            } else {
                "Unlock a vault to see keys."
            })
            .font(k.ty.ui)
            .color(c.text_muted)
            .padding(12.0)
            .wrap()
            .w_full(),
        );
    }
    let header = list_header(
        s,
        k,
        overlays,
        "Keys",
        ListHeaderAction {
            new_label: "New",
            new_key: "new-key-btn",
            import_key: "list-import-key-btn",
            on_new: |s: &mut DesktopApp| {
                s.selected_key_id = None;
                s.cert_key_name_edit.replace_text("");
                s.cert_key_desc_edit.replace_text("");
                s.open_keygen_modal(false);
            },
        },
    );
    let footer = col().w_full().child(header).child(
        row().w_full().px(12.0).py(4.0).child(
            text(format!("{} keys", s.keys.len()))
                .key("key-match-count")
                .role("status")
                .font(k.ty.small.mono())
                .color(c.text_muted),
        ),
    );
    pane_shell(k, "Keys", entries, footer)
}

fn key_row(s: &DesktopApp, k: &Kit, key: &KeySummaryDto, selected: bool) -> El {
    let c = &k.c;
    let key_id = key.id;
    let kind_text = match key.key_kind {
        Some(kk) => crate::state::key_kind_label(kk).to_owned(),
        None => key.algorithm.clone(),
    };
    let revoked = key.revoked_at.is_some();
    let revoked_suffix = if revoked { " · Revoked" } else { "" };
    selection_row(row(), k, selected)
        .key(format!("entry-{key_id}"))
        .role("button")
        .label(format!("{} ({})", key.name, kind_text))
        .checked(selected)
        .focusable(true)
        .w_full()
        .min_h(64.0)
        .px(10.0)
        .py(9.0)
        .gap(10.0)
        .center_y()
        .on_press(move |s: &mut DesktopApp| s.select_key(key_id))
        .child(render_entry_icon(s, None, "key", 16.0, c.text_muted).a11y_hidden())
        .child(
            col()
                .grow(1.0)
                .shrink()
                .min_w(0.0)
                .gap(3.0)
                .child(
                    text(key.name.as_str())
                        .font(k.ty.ui_medium)
                        .color(c.text_base)
                        .truncate()
                        .help_when_truncated(key.name.as_str())
                        .a11y_hidden(),
                )
                .child(
                    text(format!(
                        "{} · {}",
                        key_usage_label(key.key_usage),
                        kind_text
                    ))
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .truncate()
                    .a11y_hidden(),
                )
                .child(
                    text(format!("SHA-256 {}{revoked_suffix}", key.fingerprint))
                        .font(k.ty.small.mono())
                        .color(if revoked { c.danger.fg } else { c.text_muted })
                        .truncate()
                        .help_when_truncated(key.fingerprint.as_str())
                        .a11y_hidden(),
                ),
        )
}

fn build_secret_list(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mut well = inset_well(k);
    well.c.bg_button_neutral = k.c.surface_base;
    let mut search_row = row().w_full().gap(6.0).center_y().child(
        TextInput::new(&s.search_edit)
            .label("Search entry metadata")
            .placeholder("Search entries…  Ctrl+K")
            .leading_icon(&glyphs::SEARCH)
            .width(None)
            .on_edit(|s: &mut DesktopApp| &mut s.search_edit)
            .on_change(|s: &mut DesktopApp, _| s.refresh_secrets_from_search())
            .build(&well)
            .key("search-box")
            .grow(1.0)
            .shrink()
            .min_w(0.0),
    );
    if s.backend.mode() == BackendMode::Remote {
        search_row = search_row.child(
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
    }
    let search = search_row;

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
        .appearance(SelectAppearance::Field)
        .width(132.0)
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
        .build(&well, overlays);
    let sort_labels = EntrySort::ALL.map(EntrySort::label);
    let sorting = Select::new("sort-entries", &sort_labels)
        .label("Sort entries")
        .current(Some(s.backend.entry_sort().label()))
        .appearance(SelectAppearance::Field)
        .width(96.0)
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
        .build(&well, overlays);
    let mut facets = col().w_full().gap(6.0).child(kinds);
    if !s.backend.vault_tags().is_empty() {
        let tags = s.backend.vault_tags().to_vec();
        let current = s.backend.tag_filter();
        let mut labels = vec!["All tags".to_owned()];
        labels.extend(tags.iter().map(|t| format!("Tag: {}", t.as_pair())));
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
                .build(&well, overlays),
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
        let title = secret.leaf_key.as_str();
        let expiry = expiry_suffix(secret.expires_at.as_deref());
        let subtitle = if s.backend.search_all_vaults() {
            let slug = s
                .backend
                .vaults()
                .iter()
                .find(|v| v.id == vault)
                .map_or("", |v| v.slug.as_str());
            format!("{slug} / {}", secret.key)
        } else {
            secret.key.clone()
        };
        entries = entries.child(
            selection_row(row(), k, selected)
                .key(format!("entry-{id}"))
                .role("button")
                .label(format!("{title} ({})", secret.key))
                .help(secret.key.as_str())
                .checked(selected)
                .focusable(true)
                .w_full()
                .min_h(64.0)
                .px(10.0)
                .py(9.0)
                .gap(10.0)
                .center_y()
                .on_press(move |s: &mut DesktopApp| s.select_secret(id))
                .child(
                    render_entry_icon(
                        s,
                        s.backend.secret_icon_id(id),
                        kind_icon_slug(&secret.secret_type),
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
                            text(subtitle)
                                .font(k.ty.small.mono())
                                .color(c.text_muted)
                                .truncate()
                                .a11y_hidden(),
                        )
                        .child(
                            text(format!(
                                "{} · v{}{expiry}",
                                kind_label(&secret.secret_type),
                                secret.row_version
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
    let new_type = s
        .backend
        .filter_chip()
        .as_secret_type()
        .unwrap_or("login")
        .to_owned();
    // Dedicated second row for the match count (and Clear) beneath
    // health + sorting, so neither squeezes inside the pane's inner width.
    let mut meta = row().w_full().gap(4.0).center_y().child(
        text(format!(
            "{} of {}",
            s.backend.secrets().len(),
            s.backend.all_vault_secrets().len()
        ))
        .key("match-count")
        .role("status")
        .font(k.ty.small.mono())
        .color(c.text_muted)
        .truncate()
        .grow(1.0),
    );
    if s.backend.has_entry_filters() {
        meta = meta.child(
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
    let count = col()
        .w_full()
        .gap(4.0)
        .child(
            row()
                .w_full()
                .gap(4.0)
                .center_y()
                .child(health)
                .child(sorting),
        )
        .child(meta);
    let header = col()
        .w_full()
        .padding(12.0)
        .gap(6.0)
        .fill(c.layer_01)
        .child(
            row()
                .w_full()
                .center_y()
                .gap(6.0)
                .child(directory_breadcrumb(s, k))
                .child(view_menu(s, k, overlays))
                .child(
                    Button::new("Import…")
                        .variant(ButtonVariant::Outline)
                        .disabled(!s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| {
                            s.open_import_modal(ImportModalKind::CertificateOrPfx);
                        })
                        .build(k)
                        .key("list-import-btn"),
                )
                .child(
                    Button::new("New")
                        .variant(ButtonVariant::Contrast)
                        .disabled(s.backend.selected_vault_id().is_none())
                        .on_press(move |s: &mut DesktopApp| s.open_create_editor(&new_type))
                        .build(k)
                        .key("new-entry-btn"),
                ),
        )
        .child(search)
        .child(facets)
        .child(count);
    pane_shell(k, "Entries", entries, header)
}
