//! Left navigation sidebar: top-level domains (Secrets / Certs / Keys with the
//! opt-in toggle), the Remote vault switcher (Local is single-vault and shows
//! only the active `.vgdb`), Tree/Flat addressing mode, the group tree, and
//! tag filters.

use super::controls::{Button, selection_row};
use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{ButtonVariant, Checkbox, ControlSize, Divider, Kit, SegmentedControl, glyphs};
use vaelguard_core::api::GroupDto;
use vaelguard_core::{Id, MAX_FOLDER_DEPTH};

use crate::backend::{BackendMode, GroupScope};
use crate::state::{
    ActiveModal, DesktopApp, DomainView, GroupModalState, RightPaneView, SecretViewMode,
};
use crate::ui::render_entry_icon;

fn sorted_children(groups: &[GroupDto], parent_id: Option<Id>) -> Vec<&GroupDto> {
    let mut children: Vec<&GroupDto> = groups.iter().filter(|g| g.parent_id == parent_id).collect();
    children.sort_by_key(|g| (g.sort_order, g.id));
    children
}

fn append_group_tree_rows(
    s: &DesktopApp,
    k: &Kit,
    groups: &[GroupDto],
    parent_id: Option<Id>,
    depth: usize,
    out: &mut Vec<El>,
) {
    let c = &k.c;
    let indent = ((depth.saturating_sub(1)) as f32) * 12.0;
    let can_manage = s.backend.is_active_ready();
    for g in sorted_children(groups, parent_id) {
        let gid = g.id;
        let active = s.backend.group_scope() == GroupScope::Group(gid);
        let ink = if active { c.text_base } else { c.text_muted };
        let icon_ref = s
            .backend
            .group_icon_id(gid)
            .or(g.icon_id.as_deref().filter(|ic| !ic.is_empty()));
        let at_max_depth = depth >= MAX_FOLDER_DEPTH;

        let mut row_el = selection_row(
            row()
                .key(format!("group-{gid}"))
                .role("button")
                .label(g.name.as_str())
                .checked(active)
                .focusable(true)
                .w_full()
                .h(32.0)
                .pl(8.0 + indent)
                .pr(4.0)
                .gap(6.0)
                .center_y(),
            k,
            active,
        )
        .on_press(move |s: &mut DesktopApp| {
            s.select_group_scope(GroupScope::Group(gid));
        })
        .child(render_entry_icon(s, icon_ref, "folder", 13.0, ink).a11y_hidden())
        .child(
            text(g.name.as_str())
                .font(k.ty.small_medium)
                .color(ink)
                .grow(1.0)
                .truncate()
                .a11y_hidden(),
        );

        if active {
            let group_name = g.name.clone();
            let group_parent = g.parent_id;
            let group_slug = g.slug.clone();
            let group_icon = icon_ref.unwrap_or("folder").to_owned();
            row_el = row_el
                .child(
                    Button::new("+")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(at_max_depth || !can_manage)
                        .on_press(move |s: &mut DesktopApp| {
                            s.group_modal = GroupModalState {
                                parent_id: Some(gid),
                                ..GroupModalState::default()
                            };
                            s.active_modal = ActiveModal::GroupCreate {
                                parent_id: Some(gid),
                            };
                        })
                        .build(k)
                        .key(format!("group-add-sub-{gid}")),
                )
                .child(
                    Button::new("Edit")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(!can_manage)
                        .on_press(move |s: &mut DesktopApp| {
                            s.group_modal = GroupModalState {
                                parent_id: group_parent,
                                name_edit: rune::TextEdit::new(group_name.as_str()),
                                slug_edit: rune::TextEdit::new(group_slug.as_str()),
                                icon_id: group_icon.clone(),
                                error: None,
                            };
                            s.active_modal = ActiveModal::GroupRenameMove { group_id: gid };
                        })
                        .build(k)
                        .key(format!("group-edit-{gid}")),
                );
        }
        out.push(row_el);

        if depth < MAX_FOLDER_DEPTH {
            append_group_tree_rows(s, k, groups, Some(gid), depth + 1, out);
        }
    }
}

fn nav_row(
    s: &DesktopApp,
    k: &Kit,
    key: &str,
    label: &str,
    active: bool,
    on_press: fn(&mut DesktopApp),
) -> El {
    let c = &k.c;
    let _ = s;
    selection_row(
        row()
            .key(key.to_owned())
            .role("button")
            .label(label.to_owned())
            .checked(active)
            .focusable(true)
            .w_full()
            .h(32.0)
            .px(8.0)
            .center_y(),
        k,
        active,
    )
    .on_press(on_press)
    .child(
        text(label.to_owned())
            .font(k.ty.small_medium)
            .color(if active { c.text_base } else { c.text_muted })
            .a11y_hidden(),
    )
}

pub(crate) fn build_sidebar(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let is_remote = s.backend.mode() == BackendMode::Remote;
    let domain_idx = match s.domain_view {
        DomainView::Secrets => 0,
        DomainView::Certs => 1,
        DomainView::Keys => 2,
    };
    let domain_labels: &[&str] = if s.cert_key_ui_enabled {
        &["Secrets", "Certs", "Keys"]
    } else {
        &["Secrets"]
    };

    let mut side = col()
        .key("sidebar")
        .role("navigation")
        .label("Vault navigation")
        .w(248.0)
        .h_full()
        .padding(10.0)
        .gap(10.0)
        .fill(c.bg_deep)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            SegmentedControl::new(domain_labels, Some(domain_idx))
                .label("Top-level domain")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    let view = match idx {
                        1 => DomainView::Certs,
                        2 => DomainView::Keys,
                        _ => DomainView::Secrets,
                    };
                    s.set_domain_view(view);
                })
                .build(k)
                .key("domain-switcher"),
        )
        .child(
            Checkbox::new(s.cert_key_ui_enabled)
                .label("Show Certs and Keys")
                .on_toggle(|s: &mut DesktopApp| {
                    let next = !s.cert_key_ui_enabled;
                    s.set_cert_key_ui_enabled(next);
                })
                .build(k)
                .key("cert-key-ui-toggle"),
        )
        .child(Divider::horizontal().build(k));

    // Vault section: switcher/create only in Remote multi-vault mode.
    if is_remote {
        let mut vaults_col = col()
            .key("vault-list")
            .role("list")
            .label("Vaults")
            .w_full()
            .gap(3.0);
        if s.backend.vaults().is_empty() {
            vaults_col = vaults_col.child(
                text("No vaults. Connect to the server to list vaults.")
                    .font(k.ty.small)
                    .color(c.text_faint)
                    .px(6.0)
                    .py(4.0)
                    .wrap()
                    .w_full(),
            );
        } else {
            for v in s.backend.vaults() {
                let vid = v.id;
                let active = s.backend.selected_vault_id() == Some(vid);
                let ink = if active { c.text_base } else { c.text_muted };
                vaults_col = vaults_col.child(
                    selection_row(
                        row()
                            .key(format!("vault-{}", v.slug))
                            .role("button")
                            .label(v.name.as_str())
                            .checked(active)
                            .focusable(true)
                            .w_full()
                            .h(32.0)
                            .px(8.0)
                            .gap(6.0)
                            .center_y(),
                        k,
                        active,
                    )
                    .on_press(move |s: &mut DesktopApp| s.select_vault(vid))
                    .child(
                        text(v.name.as_str())
                            .font(k.ty.ui_medium)
                            .color(ink)
                            .grow(1.0)
                            .truncate()
                            .a11y_hidden(),
                    ),
                );
            }
        }
        side = side
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(6.0)
                    .child(
                        text("Vaults")
                            .font(k.ty.small_medium)
                            .color(c.text_faint)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("New Vault")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Mini)
                            .disabled(!s.backend.is_remote_connected())
                            .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::NewVault))
                            .build(k)
                            .key("new-vault-btn"),
                    ),
            )
            .child(vaults_col)
            .child(Divider::horizontal().build(k));
    } else {
        let vault_name = s
            .backend
            .selected_vault()
            .map(|v| v.name.as_str())
            .unwrap_or("Local vault");
        let db_path = s
            .backend
            .local_db_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        side = side
            .child(
                col()
                    .key("local-vault-summary")
                    .w_full()
                    .gap(2.0)
                    .child(text("Vault").font(k.ty.small_medium).color(c.text_faint))
                    .child(
                        text(vault_name.to_owned())
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .truncate()
                            .a11y_hidden(),
                    ),
            )
            .child(
                text(db_path)
                    .key("local-db-path")
                    .font(k.ty.small.mono())
                    .color(c.text_faint)
                    .truncate()
                    .a11y_hidden(),
            )
            .child(Divider::horizontal().build(k));
    }

    if s.domain_view == DomainView::Secrets {
        let mode_idx = match s.secret_view_mode {
            SecretViewMode::Tree => 0,
            SecretViewMode::FlatKv => 1,
        };
        side = side.child(
            col()
                .w_full()
                .gap(6.0)
                .child(
                    text("Addressing")
                        .font(k.ty.small_medium)
                        .color(c.text_faint),
                )
                .child(
                    SegmentedControl::new(&["Tree", "Flat K/V"], Some(mode_idx))
                        .label("Secret addressing mode")
                        .fit()
                        .on_pick(|s: &mut DesktopApp, idx, _| {
                            s.set_secret_view_mode(if idx == 1 {
                                SecretViewMode::FlatKv
                            } else {
                                SecretViewMode::Tree
                            });
                        })
                        .build(k)
                        .key("secret-view-mode-switcher"),
                ),
        );

        // Groups tree (Tree addressing filters by group; Flat K/V keeps it as navigation aid).
        let scope = s.backend.group_scope();
        let mut group_rows: Vec<El> = Vec::new();
        group_rows.push(nav_row(
            s,
            k,
            "group-all",
            "All Items",
            scope == GroupScope::All,
            |s: &mut DesktopApp| {
                s.select_group_scope(GroupScope::All);
            },
        ));
        group_rows.push(nav_row(
            s,
            k,
            "group-root",
            "Root (No Group)",
            scope == GroupScope::RootOnly,
            |s: &mut DesktopApp| {
                s.select_group_scope(GroupScope::RootOnly);
            },
        ));
        append_group_tree_rows(s, k, s.backend.groups(), None, 1, &mut group_rows);
        let selected_group_id = s.backend.selected_group_id();
        let selected_depth = selected_group_id.map_or(0, |gid| s.backend.group_depth(gid));
        let can_add_group = s.backend.is_active_ready()
            && s.backend.selected_vault_id().is_some()
            && selected_depth < MAX_FOLDER_DEPTH;

        side = side
            .child(
                row()
                    .w_full()
                    .center_y()
                    .gap(4.0)
                    .child(
                        text("Groups")
                            .font(k.ty.small_medium)
                            .color(c.text_faint)
                            .grow(1.0),
                    )
                    .child(
                        Button::new(if selected_group_id.is_some() {
                            "+ Subgroup"
                        } else {
                            "+ Group"
                        })
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(!can_add_group)
                        .on_press(|s: &mut DesktopApp| {
                            let pid = s.backend.selected_group_id();
                            s.group_modal = GroupModalState {
                                parent_id: pid,
                                ..GroupModalState::default()
                            };
                            s.active_modal = ActiveModal::GroupCreate { parent_id: pid };
                        })
                        .build(k)
                        .key("sidebar-add-group-btn"),
                    )
                    .child(
                        Button::new("Manage")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| {
                                s.switch_pane(RightPaneView::GroupsAndIcons)
                            })
                            .build(k)
                            .key("manage-groups-btn"),
                    ),
            )
            .child(
                col()
                    .key("group-tree")
                    .role("tree")
                    .label("Groups")
                    .w_full()
                    .gap(2.0)
                    .children(group_rows),
            )
            .child(Divider::horizontal().build(k));

        // Tag filters.
        let mut tags_col = col()
            .key("tag-chips")
            .role("list")
            .label("Tag filters")
            .w_full()
            .gap(4.0);
        if s.backend.vault_tags().is_empty() {
            tags_col = tags_col.child(text("No tags").font(k.ty.small).color(c.text_faint).px(6.0));
        } else {
            for tag in s.backend.vault_tags() {
                let chip_label = tag.as_pair();
                let active = s.backend.tag_filter() == Some(tag);
                let tag_owned = tag.clone();
                tags_col = tags_col.child(
                    selection_row(
                        row()
                            .key(format!("tag-chip-{chip_label}"))
                            .role("button")
                            .label(chip_label.clone())
                            .checked(active)
                            .focusable(true)
                            .w_full()
                            .h(32.0)
                            .px(8.0)
                            .gap(6.0)
                            .center_y(),
                        k,
                        active,
                    )
                    .on_press(move |s: &mut DesktopApp| {
                        if active {
                            s.select_tag_filter(None);
                        } else {
                            s.select_tag_filter(Some(tag_owned.clone()));
                        }
                    })
                    .child(
                        render_entry_icon(s, Some("tag"), "tag", 12.0, c.text_muted).a11y_hidden(),
                    )
                    .child(
                        text(chip_label)
                            .font(k.ty.small.mono())
                            .color(if active { c.text_base } else { c.text_muted })
                            .truncate()
                            .a11y_hidden(),
                    ),
                );
            }
        }
        side = side
            .child(text("Tags").font(k.ty.small_medium).color(c.text_faint))
            .child(tags_col)
            .child(Divider::horizontal().build(k));
    }

    if s.domain_view == DomainView::Secrets {
        let new_type = s
            .backend
            .filter_chip()
            .as_secret_type()
            .unwrap_or("login")
            .to_owned();
        side = side.child(
            Button::new("New Entry")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .disabled(s.backend.selected_vault_id().is_none())
                .on_press(move |s: &mut DesktopApp| s.open_create_editor(&new_type))
                .build(k)
                .key("sidebar-new-entry-btn"),
        );
    }

    if !is_remote {
        side = side.child(
            Button::new("Local Unlock & Slots")
                .icon(&glyphs::LOCK)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                .build(k)
                .key("local-slots-btn"),
        );
    }

    side
}
