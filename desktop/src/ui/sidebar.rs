//! Left file-explorer tree. The root node is the active vault. Groups nest
//! under it. Vault switching, view options, and tag filters live in the header
//! and list toolbar.

use super::controls::{Button, selection_row};
use rune::{El, Key, KeyEvent, ScrollSpec, Tx, col, row, text};
use rune_kit::{ButtonVariant, ControlSize, Kit, Menu, MenuItem, Placement, glyphs};
use vaelguard_core::api::GroupDto;
use vaelguard_core::{Id, MAX_FOLDER_DEPTH};

use crate::backend::GroupScope;
use crate::state::{ActiveModal, DesktopApp, GroupModalState, OpenDropdown};
use crate::ui::render_entry_icon;

fn sorted_children(groups: &[GroupDto], parent_id: Option<Id>) -> Vec<&GroupDto> {
    let mut children: Vec<&GroupDto> = groups.iter().filter(|g| g.parent_id == parent_id).collect();
    children.sort_by_key(|g| (g.sort_order, g.id));
    children
}

fn group_actions_menu(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    gid: Id,
    group: &GroupDto,
    icon_ref: Option<&str>,
) -> El {
    let can_manage = s.backend.is_active_ready();
    let at_max_depth = s.backend.group_depth(gid) >= MAX_FOLDER_DEPTH;
    let open = s.open_dropdown == OpenDropdown::GroupMenu(gid);
    let group_name = group.name.clone();
    let group_parent = group.parent_id;
    let group_slug = group.slug.clone();
    let group_icon = icon_ref.unwrap_or("folder").to_owned();
    let row_version = group.row_version;
    let trigger = Button::new("…")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Large)
        .on_press(move |s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::GroupMenu(gid) {
                OpenDropdown::None
            } else {
                OpenDropdown::GroupMenu(gid)
            };
        })
        .build(k)
        .key(format!("group-menu-{gid}"))
        .label(format!("Actions for {}", group.name));
    Menu::new(format!("group-menu-pop-{gid}"))
        .label(format!("{} actions", group.name))
        .trigger(trigger)
        .open(open)
        .min_width(180.0)
        .placement(Placement::BottomEnd)
        .on_close(move |s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::GroupMenu(gid) {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .item(
            MenuItem::new("New Subgroup…")
                .key(format!("group-add-sub-{gid}"))
                .disabled(at_max_depth || !can_manage)
                .on_select(move |s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.group_modal = GroupModalState {
                        parent_id: Some(gid),
                        ..GroupModalState::default()
                    };
                    s.active_modal = ActiveModal::GroupCreate {
                        parent_id: Some(gid),
                    };
                }),
        )
        .item(
            MenuItem::new("Edit Group…")
                .key(format!("group-edit-{gid}"))
                .disabled(!can_manage)
                .on_select(move |s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.group_modal = GroupModalState {
                        parent_id: group_parent,
                        name_edit: rune::TextEdit::new(group_name.as_str()),
                        slug_edit: rune::TextEdit::new(group_slug.as_str()),
                        icon_id: group_icon.clone(),
                        error: None,
                    };
                    s.active_modal = ActiveModal::GroupRenameMove { group_id: gid };
                }),
        )
        .item(
            MenuItem::new("Delete Group…")
                .key(format!("group-delete-{gid}"))
                .danger(true)
                .disabled(!can_manage)
                .on_select(move |s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    let label = s.backend.group_display_path(gid);
                    s.active_modal = ActiveModal::ConfirmDestructive(
                        crate::state::DestructiveAction::TrashGroup {
                            group_id: gid,
                            expected_row_version: row_version,
                            label,
                        },
                    );
                }),
        )
        .build(k, overlays)
}

fn folder_tree_keys(groups: &[GroupDto]) -> Vec<String> {
    let mut keys = vec!["group-root".to_owned()];
    fn walk(groups: &[GroupDto], parent_id: Option<Id>, keys: &mut Vec<String>) {
        for g in sorted_children(groups, parent_id) {
            keys.push(format!("group-{}", g.id));
            walk(groups, Some(g.id), keys);
        }
    }
    walk(groups, None, &mut keys);
    keys
}

/// ArrowUp/ArrowDown move focus and selection among tree items. Action buttons
/// stay out of that sequence. Rune delivers the key to this handler while a
/// descendant tree item is focused (`El::on_key`).
fn on_folder_tree_key(s: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if s.open_dropdown != OpenDropdown::None {
        return false;
    }
    if ev.mods.ctrl || ev.mods.alt || ev.mods.logo || ev.mods.shift {
        return false;
    }
    let dir = match ev.key {
        Key::Down => 1isize,
        Key::Up => -1isize,
        _ => return false,
    };
    let Some(focused) = tx.focused() else {
        return false;
    };
    let keys = folder_tree_keys(s.backend.groups());
    let Some(idx) = keys.iter().position(|key| key == focused) else {
        return false;
    };
    let next = idx as isize + dir;
    if next < 0 || next >= keys.len() as isize {
        return true;
    }
    let key = keys[next as usize].clone();
    tx.focus(key.clone(), true);
    if key == "group-root" {
        s.select_group_scope(GroupScope::RootOnly);
    } else if let Some(raw) = key.strip_prefix("group-")
        && let Ok(id) = raw.parse()
    {
        s.select_group_scope(GroupScope::Group(id));
    }
    true
}

fn group_tree_node(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
    groups: &[GroupDto],
    g: &GroupDto,
    depth: usize,
) -> El {
    let c = &k.c;
    let gid = g.id;
    let indent = (depth as f32) * 14.0;
    let active = s.backend.group_scope() == GroupScope::Group(gid);
    let ink = if active { c.text_base } else { c.text_muted };
    let icon_ref = s
        .backend
        .group_icon_id(gid)
        .or(g.icon_id.as_deref().filter(|ic| !ic.is_empty()));
    let item = selection_row(
        row()
            .key(format!("group-{gid}"))
            .role("treeitem")
            .label(g.name.as_str())
            .checked(active)
            .focus_selected(active)
            .focusable(true)
            .grow(1.0)
            .shrink()
            .min_w(0.0)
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
    // The treeitem and the actions trigger are siblings, never nested.
    let header = row()
        .key(format!("group-row-{gid}"))
        .w_full()
        .h(32.0)
        .gap(2.0)
        .center_y()
        .child(item)
        .child(group_actions_menu(s, k, overlays, gid, g, icon_ref));
    let mut node = col()
        .key(format!("group-node-{gid}"))
        .w_full()
        .child(header);
    if depth < MAX_FOLDER_DEPTH {
        let children = sorted_children(groups, Some(gid));
        if !children.is_empty() {
            let mut nested = col()
                .key(format!("group-children-{gid}"))
                .role("group")
                .label(format!("{} subgroups", g.name))
                .w_full()
                .gap(2.0);
            for child in children {
                nested = nested.child(group_tree_node(s, k, overlays, groups, child, depth + 1));
            }
            node = node.child(nested);
        }
    }
    node
}

fn vault_root_row(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let active = s.backend.group_scope() == GroupScope::RootOnly;
    let name = s
        .backend
        .selected_vault()
        .map(|v| v.name.clone())
        .unwrap_or_else(|| "Local vault".to_owned());
    let root_count = s
        .backend
        .all_vault_secrets()
        .iter()
        .filter(|item| item.group_id.is_none())
        .count();
    let ink = if active { c.text_base } else { c.text_muted };
    let can_add = s.backend.is_active_ready() && s.backend.selected_vault_id().is_some();
    let open = s.open_dropdown == OpenDropdown::VaultRootMenu;
    let trigger = Button::new("…")
        .variant(ButtonVariant::GhostMuted)
        .control_size(ControlSize::Large)
        .on_press(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::VaultRootMenu {
                OpenDropdown::None
            } else {
                OpenDropdown::VaultRootMenu
            };
        })
        .build(k)
        .key("group-menu-root")
        .label(format!("Actions for {name}"));
    let menu = Menu::new("group-menu-root-pop")
        .label("Vault root actions")
        .trigger(trigger)
        .open(open)
        .min_width(180.0)
        .placement(Placement::BottomEnd)
        .on_close(|s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::VaultRootMenu {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .item(
            MenuItem::new("New Group…")
                .key("sidebar-add-group-btn")
                .disabled(!can_add)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.group_modal = GroupModalState::default();
                    s.active_modal = ActiveModal::GroupCreate { parent_id: None };
                }),
        )
        .build(k, overlays);

    let item = selection_row(
        row()
            .key("group-root")
            .role("treeitem")
            .label(name.clone())
            .help(format!("{root_count} at vault root"))
            .checked(active)
            .focus_selected(active)
            .focusable(true)
            .grow(1.0)
            .shrink()
            .min_w(0.0)
            .h(32.0)
            .px(8.0)
            .gap(6.0)
            .center_y(),
        k,
        active,
    )
    .on_press(|s: &mut DesktopApp| s.select_group_scope(GroupScope::RootOnly))
    .child(rune::icon(&glyphs::FOLDER, 13.0).color(ink).a11y_hidden())
    .child(
        text(name)
            .font(k.ty.small_medium)
            .color(ink)
            .grow(1.0)
            .truncate()
            .a11y_hidden(),
    )
    .child(
        text(root_count.to_string())
            .font(k.ty.small.mono())
            .color(c.text_faint)
            .a11y_hidden(),
    );
    let header = row()
        .key("group-root-row")
        .w_full()
        .h(32.0)
        .gap(2.0)
        .center_y()
        .child(item)
        .child(menu);
    let mut node = col().key("group-node-root").w_full().child(header);
    let groups = s.backend.groups();
    let children = sorted_children(groups, None);
    if !children.is_empty() {
        let mut nested = col()
            .key("group-children-root")
            .role("group")
            .label("Folders")
            .w_full()
            .gap(2.0);
        for child in children {
            nested = nested.child(group_tree_node(s, k, overlays, groups, child, 1));
        }
        node = node.child(nested);
    }
    node
}

pub(crate) fn build_sidebar(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    col()
        .key("sidebar")
        .role("navigation")
        .label("Vault")
        .w(248.0)
        .h_full()
        .padding(8.0)
        .gap(4.0)
        .fill(c.bg_deep)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            col()
                .key("group-tree")
                .role("tree")
                .label("Vault")
                .w_full()
                .gap(2.0)
                .on_key(on_folder_tree_key)
                .child(vault_root_row(s, k, overlays)),
        )
}
