//! Left navigation sidebar: `.vgdb` profiles, Vaults, hierarchical Groups (`All Items`,
//! `Root (No Group)`, nested tree up to `MAX_FOLDER_DEPTH = 8`), KV tag filter chips,
//! and quick `+ New Entry` / `Local Auth & Slots` actions.

use super::controls::{Button, selection_row};
use rune::{El, ScrollSpec, col, row, text};
use rune_kit::{ButtonVariant, ControlSize, Divider, Kit, glyphs};
use vaelguard_core::api::FolderDto;
use vaelguard_core::{Id, MAX_FOLDER_DEPTH, VaultSecretKind};

use crate::backend::FolderScope;
use crate::state::{ActiveModal, DesktopApp, GroupModalState, RightPaneView};
use crate::ui::render_entry_icon;

fn append_group_tree_rows(
    s: &DesktopApp,
    k: &Kit,
    folders: &[FolderDto],
    parent_id: Option<Id>,
    depth: usize,
    out: &mut Vec<El>,
) {
    let c = &k.c;
    let indent = ((depth.saturating_sub(1)) as f32) * 12.0;
    for f in folders.iter().filter(|f| f.parent_id == parent_id) {
        let fid = f.id;
        let active = matches!(s.backend.folder_scope(), FolderScope::Folder(id) if id == fid);
        let fill = if active { c.layer_03 } else { c.bg_base };
        let ink = if active { c.text_base } else { c.text_muted };
        let label_name = f.name.as_deref().unwrap_or("Group");
        let icon_ref = s
            .backend
            .folder_icon_id(fid)
            .or(f.icon.as_deref().filter(|ic| !ic.is_empty()));

        let mut row_el = selection_row(
            row()
                .key(format!("group-{fid}"))
                .role("button")
                .label(label_name)
                .checked(active)
                .focusable(true)
                .w_full()
                .h(32.0)
                .pl(8.0 + indent)
                .pr(4.0)
                .gap(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(fill)
                .hover(c.hover)
                .focus_ring(2.0, 1.0, c.border_focus),
            k,
            active,
        )
        .on_press(move |s: &mut DesktopApp| {
            s.select_folder_scope(FolderScope::Folder(fid));
        })
        .child(render_entry_icon(s, icon_ref, "folder", 13.0, ink).a11y_hidden())
        .child(
            text(label_name)
                .font(k.ty.small_medium)
                .color(ink)
                .grow(1.0)
                .truncate()
                .a11y_hidden(),
        );

        if active {
            let folder_name = label_name.to_owned();
            let folder_parent = f.parent_id;
            let folder_notes = f.notes.clone().unwrap_or_default();
            let folder_icon = icon_ref.unwrap_or("folder").to_owned();
            let at_max_depth = depth >= MAX_FOLDER_DEPTH;
            let can_manage_groups = s.backend.has_direct_local_client();
            row_el = row_el
                .child(
                    Button::new("+")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(at_max_depth || !can_manage_groups)
                        .on_press(move |s: &mut DesktopApp| {
                            s.group_modal = GroupModalState {
                                parent_id: Some(fid),
                                ..GroupModalState::default()
                            };
                            s.active_modal = ActiveModal::GroupCreate {
                                parent_id: Some(fid),
                            };
                        })
                        .build(k)
                        .key(format!("group-add-sub-{fid}")),
                )
                .child(
                    Button::new("Edit")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(!can_manage_groups)
                        .on_press(move |s: &mut DesktopApp| {
                            s.group_modal = GroupModalState {
                                parent_id: folder_parent,
                                name_edit: rune::TextEdit::new(folder_name.as_str()),
                                notes_edit: rune::TextEdit::new(folder_notes.as_str()),
                                icon_id: folder_icon.clone(),
                                error: None,
                            };
                            s.active_modal = ActiveModal::GroupRenameMove { folder_id: fid };
                        })
                        .build(k)
                        .key(format!("group-edit-{fid}")),
                );
        }

        out.push(row_el);

        if depth < MAX_FOLDER_DEPTH {
            append_group_tree_rows(s, k, folders, Some(fid), depth + 1, out);
        }
    }
}

pub(crate) fn build_sidebar(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;

    // 1. Multi-.vgdb switcher
    let mut db_col = col()
        .key("db-switcher")
        .role("list")
        .label("Attached .vgdb databases")
        .w_full()
        .gap(3.0);
    if s.backend.db_profiles().is_empty() {
        db_col = db_col.child(
            text("No attached .vgdb profiles")
                .font(k.ty.small)
                .color(c.text_faint)
                .px(6.0),
        );
    } else {
        for alias in s.backend.db_profiles().keys() {
            let alias_owned = alias.clone();
            let active = s.backend.active_db_alias() == Some(alias.as_str());
            let fill = if active { c.layer_03 } else { c.bg_base };
            let ink = if active { c.text_base } else { c.text_muted };
            db_col = db_col.child(
                selection_row(
                    row()
                        .key(format!("db-profile-{alias}"))
                        .role("button")
                        .label(alias.as_str())
                        .checked(active)
                        .focusable(true)
                        .w_full()
                        .h(32.0)
                        .px(8.0)
                        .gap(6.0)
                        .center_y()
                        .radius(k.radius.sm)
                        .fill(fill)
                        .hover(c.hover)
                        .focus_ring(2.0, 1.0, c.border_focus),
                    k,
                    active,
                )
                .on_press(move |s: &mut DesktopApp| s.switch_db_profile(&alias_owned))
                .child(render_entry_icon(s, Some("db"), "db", 13.0, ink).a11y_hidden())
                .child(
                    text(alias.as_str())
                        .font(k.ty.small_medium)
                        .color(ink)
                        .grow(1.0)
                        .truncate()
                        .a11y_hidden(),
                ),
            );
        }
    }

    // 2. Vaults list
    let mut vaults_col = col()
        .key("vault-list")
        .role("list")
        .label("Vaults")
        .w_full()
        .gap(3.0);
    if s.backend.vaults().is_empty() {
        vaults_col = vaults_col.child(
            text(if s.backend.is_active_ready() {
                "No vaults yet"
            } else {
                "Unlock or connect to list vaults"
            })
            .font(k.ty.small)
            .color(c.text_faint)
            .px(6.0)
            .py(4.0),
        );
    } else {
        for v in s.backend.vaults() {
            let vid = v.id;
            let active = s.backend.selected_vault_id() == Some(vid);
            let fill = if active { c.layer_03 } else { c.bg_base };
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
                        .center_y()
                        .radius(k.radius.sm)
                        .fill(fill)
                        .hover(c.hover)
                        .focus_ring(2.0, 1.0, c.border_focus),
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

    // 3. Hierarchical Groups (`All Items`, `Root (No Group)`, nested tree)
    let mut group_rows = Vec::new();
    let all_active = s.backend.folder_scope() == FolderScope::All;
    let root_only_active = s.backend.folder_scope() == FolderScope::RootOnly;
    group_rows.push(
        selection_row(
            row()
                .key("group-all")
                .role("button")
                .label("All Items")
                .checked(all_active)
                .focusable(true)
                .w_full()
                .h(32.0)
                .px(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(if all_active { c.layer_03 } else { c.bg_base })
                .hover(c.hover)
                .focus_ring(2.0, 1.0, c.border_focus),
            k,
            all_active,
        )
        .on_press(|s: &mut DesktopApp| s.select_folder_scope(FolderScope::All))
        .child(
            text("All Items")
                .font(k.ty.small_medium)
                .color(if all_active {
                    c.text_base
                } else {
                    c.text_muted
                })
                .a11y_hidden(),
        ),
    );
    group_rows.push(
        selection_row(
            row()
                .key("group-root")
                .role("button")
                .label("Root (No Group)")
                .checked(root_only_active)
                .focusable(true)
                .w_full()
                .h(32.0)
                .px(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(if root_only_active {
                    c.layer_03
                } else {
                    c.bg_base
                })
                .hover(c.hover)
                .focus_ring(2.0, 1.0, c.border_focus),
            k,
            root_only_active,
        )
        .on_press(|s: &mut DesktopApp| s.select_folder_scope(FolderScope::RootOnly))
        .child(
            text("Root (No Group)")
                .font(k.ty.small_medium)
                .color(if root_only_active {
                    c.text_base
                } else {
                    c.text_muted
                })
                .a11y_hidden(),
        ),
    );
    append_group_tree_rows(s, k, s.backend.folders(), None, 1, &mut group_rows);
    let groups_col = col()
        .key("group-tree")
        .role("tree")
        .label("Hierarchical Groups")
        .w_full()
        .gap(2.0)
        .children(group_rows);

    let selected_folder_id = s.backend.selected_folder_id();
    let selected_depth = selected_folder_id
        .map(|fid| s.backend.folder_depth(fid))
        .unwrap_or(0);
    let can_add_group = s.backend.has_direct_local_client()
        && s.backend.selected_vault_id().is_some()
        && selected_depth < MAX_FOLDER_DEPTH;

    // 4. KV Tag filter chips
    let mut tags_col = col()
        .key("tag-chips")
        .role("list")
        .label("KV Tag filters")
        .w_full()
        .gap(4.0);
    if s.backend.vault_tags().is_empty() {
        tags_col = tags_col.child(text("No tags").font(k.ty.small).color(c.text_faint).px(6.0));
    } else {
        for (tk, tv) in s.backend.vault_tags() {
            let chip_label = match tv {
                Some(v) if !v.is_empty() => format!("{tk}={v}"),
                _ => tk.clone(),
            };
            let active = s
                .backend
                .tag_filter()
                .is_some_and(|(ak, av)| ak == tk && av == tv);
            let tk_clone = tk.clone();
            let tv_clone = tv.clone();
            tags_col = tags_col.child(
                selection_row(
                    row()
                        .key(format!("tag-chip-{chip_label}"))
                        .role("button")
                        .label(chip_label.as_str())
                        .checked(active)
                        .focusable(true)
                        .w_full()
                        .h(32.0)
                        .px(8.0)
                        .gap(6.0)
                        .center_y()
                        .radius(k.radius.sm)
                        .fill(if active { c.layer_03 } else { c.bg_base })
                        .hover(c.hover)
                        .focus_ring(2.0, 1.0, c.border_focus),
                    k,
                    active,
                )
                .on_press(move |s: &mut DesktopApp| {
                    if active {
                        s.select_tag_filter(None);
                    } else {
                        s.select_tag_filter(Some((tk_clone.clone(), tv_clone.clone())));
                    }
                })
                .child(render_entry_icon(s, Some("tag"), "tag", 12.0, c.text_muted).a11y_hidden())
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

    col()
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
            row()
                .w_full()
                .center_y()
                .gap(4.0)
                .child(
                    text("Databases")
                        .font(k.ty.small_medium)
                        .color(c.text_faint)
                        .grow(1.0),
                )
                .child(
                    Button::new("Manage")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                        .build(k)
                        .key("manage-dbs-btn"),
                ),
        )
        .child(db_col)
        .child(Divider::horizontal().build(k))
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
                    Button::new("+ New")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Mini)
                        .disabled(!s.backend.is_active_ready())
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::NewVault))
                        .build(k)
                        .key("new-vault-btn"),
                ),
        )
        .child(vaults_col)
        .child(Divider::horizontal().build(k))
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
                    Button::new(if selected_folder_id.is_some() {
                        "+ Sub"
                    } else {
                        "+ Group"
                    })
                    .variant(ButtonVariant::Outline)
                    .control_size(ControlSize::Mini)
                    .disabled(!can_add_group)
                    .on_press(|s: &mut DesktopApp| {
                        let pid = s.backend.selected_folder_id();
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
                            s.switch_pane(RightPaneView::GroupsAndIcons);
                        })
                        .build(k)
                        .key("manage-groups-btn"),
                ),
        )
        .child(groups_col)
        .child(Divider::horizontal().build(k))
        .child(text("Tags").font(k.ty.small_medium).color(c.text_faint))
        .child(tags_col)
        .child(Divider::horizontal().build(k))
        .child(
            Button::new("+ New Entry")
                .variant(ButtonVariant::Contrast)
                .control_size(ControlSize::Small)
                .disabled(s.backend.selected_vault_id().is_none())
                .on_press(|s: &mut DesktopApp| s.open_create_editor(VaultSecretKind::Secret))
                .build(k)
                .key("sidebar-new-entry-btn"),
        )
        .child(
            Button::new("Local Auth & Slots")
                .icon(&glyphs::LOCK)
                .variant(ButtonVariant::Outline)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                .build(k)
                .key("local-slots-btn"),
        )
}
