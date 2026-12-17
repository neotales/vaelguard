//! Right-pane workspace tools & administration panels:
//! `NewVault`, `GroupsAndIcons`, `Generator`, `ImportExportMerge`, `AgentPolicies`,
//! `BackupAndSync`, `RemoteAdmin`, and `CustomTheme`.

use std::path::PathBuf;
use std::sync::Arc;

use crate::ui::controls::{Button, TextInput, inset_well};
use rune::{El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, Checkbox, ControlSize, Divider, Field, Kit,
    SegmentedControl, Select, SelectAppearance, glyphs,
};
use vaelguard_client::{AgeExportTarget, AgeImportIdentity, ClientError, MergeStrategy};
use vaelguard_core::{
    BUILTIN_ICONS, GrantEffect, Id, SecretBytes, SecretText, VaultIconKind, VaultKind,
};
use vaelguard_seal::{PassphraseGenConfig, PasswordGenConfig};

use crate::state::{ActiveModal, DesktopApp, DestructiveAction, OpenDropdown, RightPaneView};
use crate::theme::ThemePreset;
use crate::ui::{
    builtin_svg_icon, heading_style, litestream_yaml_is_safe, meta_row, render_entry_icon,
    secure_revealed_text,
};

pub(crate) fn build_new_vault_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let editing = s.editing_vault_id.is_some();
    let kind_labels = ["Personal", "Shared", "Service"];
    let mut body = col()
        .key("vault-management")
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
            text("Vaults")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );

    if s.backend.mode() != crate::backend::BackendMode::Remote {
        let name = s
            .backend
            .selected_vault()
            .map(|v| v.name.clone())
            .unwrap_or_else(|| "Local vault".to_owned());
        let path = s
            .backend
            .local_db_path()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        return body.child(
            col()
                .key("local-vault-summary")
                .w_full()
                .gap(4.0)
                .child(text(name).font(k.ty.ui_medium).color(c.text_base))
                .child(
                    text("This database holds one vault.")
                        .font(k.ty.small)
                        .color(c.text_muted)
                        .wrap()
                        .w_full(),
                )
                .child(
                    text(path)
                        .key("local-db-path")
                        .font(k.ty.small.mono())
                        .color(c.text_faint)
                        .truncate(),
                ),
        );
    }

    if s.backend.vaults().is_empty() {
        body = body.child(
            text("No vaults yet. Create one below.")
                .font(k.ty.ui)
                .color(c.text_muted)
                .wrap()
                .w_full(),
        );
    } else {
        let mut list = col()
            .key("vault-management-list")
            .role("list")
            .label("Vaults")
            .w_full()
            .gap(2.0);
        for v in s.backend.vaults() {
            let vid = v.id;
            let slug = v.slug.clone();
            let name = v.name.clone();
            let edit_slug = slug.clone();
            let edit_name = name.clone();
            let edit_desc = v.description.clone().unwrap_or_default();
            let row_version = v.row_version;
            let current = s.backend.selected_vault_id() == Some(vid);
            list = list.child(
                row()
                    .key(format!("vault-row-{}", v.slug))
                    .w_full()
                    .min_h(36.0)
                    .gap(8.0)
                    .center_y()
                    .py(4.0)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .min_w(0.0)
                            .gap(2.0)
                            .child(
                                text(name.clone())
                                    .font(k.ty.ui_medium)
                                    .color(c.text_base)
                                    .truncate(),
                            )
                            .child(
                                text(if current {
                                    format!("{slug} · open")
                                } else {
                                    slug.clone()
                                })
                                .font(k.ty.small.mono())
                                .color(c.text_muted)
                                .truncate(),
                            ),
                    )
                    .child(
                        Button::new("Open")
                            .variant(ButtonVariant::Outline)
                            .disabled(current)
                            .on_press(move |s: &mut DesktopApp| {
                                s.select_vault(vid);
                            })
                            .build(k)
                            .key(format!("vault-open-{slug}")),
                    )
                    .child(
                        Button::new("Edit")
                            .variant(ButtonVariant::Outline)
                            .on_press(move |s: &mut DesktopApp| {
                                s.begin_edit_vault(
                                    vid,
                                    &edit_slug,
                                    &edit_name,
                                    &edit_desc,
                                    row_version,
                                );
                            })
                            .build(k)
                            .key(format!("vault-edit-{slug}")),
                    )
                    .child(
                        Button::new("Delete")
                            .variant(ButtonVariant::Danger)
                            .on_press(move |s: &mut DesktopApp| s.request_delete_vault(vid))
                            .build(k)
                            .key(format!("vault-delete-{slug}")),
                    ),
            );
        }
        body = body.child(list);
    }

    body.child(Divider::horizontal().build(k))
        .child(
            text(if editing { "Edit vault" } else { "New vault" })
                .key("new-vault-panel")
                .role("heading")
                .level(3)
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            Field::new()
                .label("Slug")
                .control(
                    TextInput::new(&s.vault_slug_edit)
                        .label("Slug")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_slug_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Name")
                .control(
                    TextInput::new(&s.vault_name_edit)
                        .label("Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_name_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Description")
                .control(
                    TextInput::new(&s.vault_desc_edit)
                        .label("Description")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_desc_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(if editing {
            el()
        } else {
            SegmentedControl::new(&kind_labels, Some(s.vault_kind_index))
                .label("Kind")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| s.vault_kind_index = idx)
                .build(k)
        })
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new(if editing { "Save" } else { "Create Vault" })
                        .variant(ButtonVariant::Contrast)
                        .disabled(!s.backend.is_remote_connected())
                        .on_press(|s: &mut DesktopApp| {
                            if s.editing_vault_id.is_some() {
                                s.submit_vault_edit();
                            } else {
                                s.submit_new_vault();
                            }
                        })
                        .build(k)
                        .key(if editing {
                            "save-vault-btn"
                        } else {
                            "create-vault-btn"
                        }),
                )
                .child(
                    Button::new(if editing { "Cancel" } else { "Close" })
                        .variant(ButtonVariant::GhostMuted)
                        .on_press(|s: &mut DesktopApp| {
                            if s.editing_vault_id.is_some() {
                                s.cancel_vault_edit();
                            } else {
                                s.switch_pane(RightPaneView::Detail);
                            }
                        })
                        .build(k)
                        .key("vault-form-cancel-btn"),
                )
                .child(if editing && s.vault_edit_conflict {
                    Button::new("Reload")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| s.reload_editing_vault())
                        .build(k)
                        .key("vault-edit-reload-btn")
                } else {
                    el()
                }),
        )
}

pub(crate) fn build_groups_and_icons_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let selected_group_name = s
        .backend
        .selected_group_id()
        .map(|gid| s.backend.group_display_path(gid))
        .unwrap_or_else(|| "None (Root)".to_owned());

    let has_local = s.backend.is_active_ready() && s.backend.selected_vault_id().is_some();
    // Built-in icons can only be seeded on new groups; assigning one to an
    // existing group is refused by the backend, so disable the picker then.
    let modifying_existing_group = s.backend.selected_group_id().is_some();
    let mut builtin_grid = row().w_full().gap(6.0).flex_wrap();
    for slug_s in BUILTIN_ICONS {
        let active = s.group_selected_icon == slug_s;
        builtin_grid = builtin_grid.child(
            Button::new(slug_s)
                .icon(builtin_svg_icon(slug_s))
                .variant(if active {
                    ButtonVariant::Contrast
                } else {
                    ButtonVariant::Outline
                })
                .control_size(ControlSize::Small)
                .disabled(!has_local || modifying_existing_group)
                .on_press(move |s: &mut DesktopApp| s.set_selected_group_icon(slug_s))
                .build(k),
        );
    }

    let mut custom_grid = row().w_full().gap(8.0).flex_wrap();
    for ic in s
        .backend
        .icons()
        .iter()
        .filter(|i| i.kind == VaultIconKind::CustomPng)
    {
        let id_owned = ic.id.clone();
        let label: String = ic.id.chars().take(8).collect();
        custom_grid = custom_grid.child(
            row()
                .gap(6.0)
                .padding(6.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(render_entry_icon(
                    s,
                    Some(&ic.id),
                    "folder",
                    18.0,
                    c.text_base,
                ))
                .child(text(label).font(k.ty.small).color(c.text_base))
                .child(
                    Button::new("Use on Group")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .disabled(!has_local)
                        .on_press(move |s: &mut DesktopApp| s.set_selected_group_icon(&id_owned))
                        .build(k),
                ),
        );
    }

    let mut groups_list = col().w_full().gap(4.0).child(
        text("Groups (ordered by position)")
            .font(k.ty.ui_medium)
            .color(c.text_base),
    );
    {
        let mut sorted = s.backend.groups().to_vec();
        sorted.sort_by_key(|g| (g.sort_order, g.id));
        for g in &sorted {
            let gid = g.id;
            let depth = s.backend.group_depth(gid);
            let indent = (depth.saturating_sub(1) as f32) * 12.0;
            let gname = g.name.clone();
            let gparent = g.parent_id;
            let gslug = g.slug.clone();
            let gicon = g.icon_id.clone().unwrap_or_else(|| "folder".to_owned());
            groups_list = groups_list.child(
                row()
                    .w_full()
                    .gap(6.0)
                    .center_y()
                    .pl(indent)
                    .child(
                        text(gname.clone())
                            .font(k.ty.small_medium)
                            .color(c.text_base)
                            .grow(1.0)
                            .truncate()
                            .a11y_hidden(),
                    )
                    .child(
                        Button::new("Up")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .disabled(!has_local)
                            .on_press(move |s: &mut DesktopApp| s.reorder_group_action(gid, true))
                            .build(k)
                            .key(format!("group-move-up-{gid}")),
                    )
                    .child(
                        Button::new("Down")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .disabled(!has_local)
                            .on_press(move |s: &mut DesktopApp| s.reorder_group_action(gid, false))
                            .build(k)
                            .key(format!("group-move-down-{gid}")),
                    )
                    .child(
                        Button::new("Edit")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .disabled(!has_local)
                            .on_press(move |s: &mut DesktopApp| {
                                s.group_modal = crate::state::GroupModalState {
                                    parent_id: gparent,
                                    name_edit: rune::TextEdit::new(gname.as_str()),
                                    slug_edit: rune::TextEdit::new(gslug.as_str()),
                                    icon_id: gicon.clone(),
                                    error: None,
                                };
                                s.active_modal = ActiveModal::GroupRenameMove { group_id: gid };
                            })
                            .build(k)
                            .key(format!("group-edit-row-{gid}")),
                    ),
            );
        }
        if sorted.is_empty() {
            groups_list =
                groups_list.child(text("No groups yet.").font(k.ty.small).color(c.text_faint));
        }
    }

    let mut panel = col()
        .key("groups-icons-panel")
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
            text("Nested Groups & Custom Icons")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );
    if !has_local {
        panel = panel.child(
            text("Unlock a vault to manage groups and icons.")
                .font(k.ty.small)
                .color(c.text_muted),
        );
    }
    panel
        .child(meta_row(k, "Selected Group", &selected_group_name))
        .child(
            Field::new()
                .label("New Group Name (created under Selected Group)")
                .control(
                    TextInput::new(&s.group_name_edit)
                        .label("New Group Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_name_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .flex_wrap()
                .child(
                    Button::new("Create Group")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_local)
                        .on_press(|s: &mut DesktopApp| s.create_group())
                        .build(k)
                        .key("create-group-btn"),
                )
                .child(
                    Button::new("Move to Root")
                        .variant(ButtonVariant::Outline)
                        .disabled(!has_local || s.backend.selected_group_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.move_selected_group_to_root())
                        .build(k),
                )
                .child(
                    Button::new("Trash Group")
                        .variant(ButtonVariant::Danger)
                        .disabled(!has_local || s.backend.selected_group_id().is_none())
                        .on_press(|s: &mut DesktopApp| {
                            if let Some(folder_id) = s.backend.selected_group_id() {
                                let label = s.backend.group_display_path(folder_id);
                                let expected_row_version = s
                                    .backend
                                    .groups()
                                    .iter()
                                    .find(|f| f.id == folder_id)
                                    .map_or(0, |f| f.row_version);
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::TrashGroup {
                                        group_id: folder_id,
                                        expected_row_version,
                                        label,
                                    },
                                );
                            }
                        })
                        .build(k)
                        .key("trash-group-btn"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&s.group_rename_edit)
                        .label("Rename Selected Group")
                        .placeholder("New name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.group_rename_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Rename Group")
                        .variant(ButtonVariant::Outline)
                        .disabled(!has_local || s.backend.selected_group_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.rename_selected_group())
                        .build(k),
                ),
        )
        .child(Divider::horizontal().build(k))
        .child(groups_list)
        .child(Divider::horizontal().build(k))
        .child(
            text(if modifying_existing_group {
                "Built-in Icons (new groups only; import a custom icon for this group)"
            } else {
                "Built-in 16 Icon Selector"
            })
            .font(k.ty.ui_medium)
            .color(c.text_base),
        )
        .child(builtin_grid)
        .child(Divider::horizontal().build(k))
        .child(
            text("Import Custom PNG/JPEG Icon (normalized RGBA8 <= 128 KiB, <= 256x256)")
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
                    TextInput::new(&s.custom_icon_path_edit)
                        .label("PNG/JPEG Path")
                        .placeholder("/path/to/icon.png")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_icon_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Import Icon")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!has_local)
                        .on_press(|s: &mut DesktopApp| s.import_custom_icon())
                        .build(k)
                        .key("import-icon-btn"),
                ),
        )
        .child(custom_grid)
}

pub(crate) fn build_generator_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mode_idx = usize::from(s.gen_is_passphrase);
    let mut panel = col()
        .key("generator-panel")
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
            text("Password & passphrase generator")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(&["Password", "Diceware Passphrase"], Some(mode_idx))
                .label("Generator mode")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| s.gen_is_passphrase = idx == 1)
                .build(k),
        );

    if s.gen_is_passphrase {
        panel = panel
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Words: {}", s.gen_phrase_words))
                            .font(k.ty.ui_medium)
                            .color(c.text_base),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = s.gen_phrase_words.saturating_sub(1).max(4);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_phrase_words = (s.gen_phrase_words + 1).min(16);
                            })
                            .build(k),
                    ),
            )
            .child(
                SegmentedControl::new(&["-", "_", ".", "space"], Some(s.gen_phrase_sep_idx))
                    .label("Separator")
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| s.gen_phrase_sep_idx = idx)
                    .build(k),
            )
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .flex_wrap()
                    .child(
                        Checkbox::new(s.gen_phrase_capitalize)
                            .label("Capitalize")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_capitalize = !s.gen_phrase_capitalize;
                            })
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_phrase_include_number)
                            .label("Include Number")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_phrase_include_number = !s.gen_phrase_include_number;
                            })
                            .build(k),
                    ),
            );
    } else {
        panel = panel
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("Length: {}", s.gen_pw_length))
                            .font(k.ty.ui_medium)
                            .color(c.text_base),
                    )
                    .child(
                        Button::new("-")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = s.gen_pw_length.saturating_sub(4).max(8);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("+")
                            .variant(ButtonVariant::Outline)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| {
                                s.gen_pw_length = (s.gen_pw_length + 4).min(256);
                            })
                            .build(k),
                    ),
            )
            .child(
                row()
                    .w_full()
                    .gap(12.0)
                    .flex_wrap()
                    .child(
                        Checkbox::new(s.gen_pw_upper)
                            .label("Uppercase")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_upper = !s.gen_pw_upper)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_lower)
                            .label("Lowercase")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_lower = !s.gen_pw_lower)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_digits)
                            .label("Digits")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_digits = !s.gen_pw_digits)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_symbols)
                            .label("Symbols")
                            .on_toggle(|s: &mut DesktopApp| s.gen_pw_symbols = !s.gen_pw_symbols)
                            .build(k),
                    )
                    .child(
                        Checkbox::new(s.gen_pw_exclude_ambiguous)
                            .label("Exclude Ambiguous")
                            .on_toggle(|s: &mut DesktopApp| {
                                s.gen_pw_exclude_ambiguous = !s.gen_pw_exclude_ambiguous;
                            })
                            .build(k),
                    ),
            );
    }

    panel = panel.child(
        row()
            .gap(8.0)
            .child(
                Button::new("Generate")
                    .variant(ButtonVariant::Contrast)
                    .on_press(|s: &mut DesktopApp| s.generate_secret())
                    .build(k)
                    .key("generate-secret-btn"),
            )
            .child(
                Button::new("Clear")
                    .variant(ButtonVariant::GhostMuted)
                    .disabled(s.backend.generated_secret().is_none())
                    .on_press(|s: &mut DesktopApp| s.backend.clear_generated_secret())
                    .build(k),
            ),
    );

    if let Some(gen_sec) = s.backend.generated_secret() {
        panel = panel.child(
            col()
                .key("generated-secret-box")
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.sm)
                .fill(c.layer_02)
                .border(1.0, c.border_base)
                .child(secure_revealed_text(
                    gen_sec.value.as_str(),
                    "Generated secret",
                    k.ty.body.mono(),
                    c.text_base,
                ))
                .child(
                    text(s.backend.generated_entropy_label())
                        .font(k.ty.small)
                        .color(c.text_muted),
                )
                .child(
                    row()
                        .gap(8.0)
                        .child(
                            Button::new("Copy (30s)")
                                .icon(&glyphs::COPY)
                                .variant(ButtonVariant::Contrast)
                                .control_size(ControlSize::Small)
                                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                    if let Some(g) = s.backend.generated_secret() {
                                        let sec = g.value.clone();
                                        s.copy_secret_with_ttl(
                                            tx,
                                            &sec,
                                            "Generated secret copied (auto-clears in 30s).",
                                        );
                                    }
                                })
                                .build(k)
                                .key("copy-generated-btn"),
                        )
                        .child(
                            Button::new("Fill into Entry Form")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| s.fill_generated_into_entry_form())
                                .build(k)
                                .key("fill-generated-btn"),
                        ),
                ),
        );
    }

    let fips = s.backend.has_active_fips_session();
    panel = panel.child(Divider::horizontal().build(k)).child(
        text("Offline Breach Check (Sorted 40HEX:COUNT Hashlist)")
            .font(k.ty.ui_medium)
            .color(c.text_base),
    );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (SHA-1 HIBP breach check is disallowed)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("breach-fips-disabled-notice"),
        );
    }
    panel = panel.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.breach_hashlist_path_edit)
                    .label("Hashlist Path")
                    .placeholder("/path/to/pwned-sha1.txt")
                    .disabled(fips)
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.breach_hashlist_path_edit)
                    .build(k)
                    .grow(1.0)
                    .shrink(),
            )
            .child(
                Button::new("Check Offline")
                    .variant(ButtonVariant::Outline)
                    .disabled(fips)
                    .on_press(|s: &mut DesktopApp| s.check_breach_offline())
                    .build(k)
                    .key("check-breach-btn"),
            ),
    );

    if let Some(res) = s.backend.breach_result() {
        panel = panel.child(
            Badge::new(if res.compromised {
                format!("Compromised ({} matches)", res.count)
            } else {
                "Not found in this hashlist".to_owned()
            })
            .variant(if res.compromised {
                BadgeVariant::Accent
            } else {
                BadgeVariant::Neutral
            })
            .build(k)
            .key("breach-result-badge"),
        );
    }

    panel
}

fn merge_strategy_label(st: MergeStrategy) -> &'static str {
    match st {
        MergeStrategy::KeepBoth => "Keep both",
        MergeStrategy::PreferNewer => "Prefer newer",
        MergeStrategy::PreferLocal => "Prefer local",
        MergeStrategy::PreferIncoming => "Prefer incoming",
    }
}

pub(crate) fn build_import_export_merge_panel(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
) -> El {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let strategies = [
        "Keep both",
        "Prefer newer",
        "Prefer local",
        "Prefer incoming",
    ];

    let mut panel = col()
        .key("import-export-merge-panel")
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
            text("Import, export & merge")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );
    panel = panel
        .child(crate::ui::kdbx::transfer_panel(s, k))
        .child(Divider::horizontal().build(k));
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (age export/import uses non-FIPS primitives)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("age-fips-disabled-notice"),
        );
    }
    panel = panel
        .child(
            text("Export Active Vault to .age")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["X25519 (age1...)", "SSH Key", "Passphrase"],
                Some(s.age_export_mode_idx),
            )
            .label("Export encryption target")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                if !s.backend.has_active_fips_session() {
                    s.age_export_mode_idx = idx;
                }
            })
            .build(k)
            .disabled(fips),
        )
        .child(
            TextInput::new(&s.age_export_path_edit)
                .label("Output .age Path")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_path_edit)
                .build(k),
        )
        .child(if s.age_export_mode_idx == 2 {
            TextInput::new(&s.age_export_passphrase_edit)
                .label("Export Passphrase")
                .secure()
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_passphrase_edit)
                .build(k)
        } else {
            TextInput::new(&s.age_export_recipient_edit)
                .label("Recipient (age1... or ssh-ed25519 ...)")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_export_recipient_edit)
                .build(k)
        })
        .child(
            row()
                .gap(8.0)
                .center_y()
                .child(
                    Checkbox::new(s.age_export_armored)
                        .label("ASCII Armored")
                        .disabled(fips)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.age_export_armored = !s.age_export_armored;
                        })
                        .build(k),
                )
                .child(
                    Button::new("Export .age")
                        .variant(ButtonVariant::Contrast)
                        .disabled(fips || !s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| s.run_age_export())
                        .build(k)
                        .key("export-age-btn"),
                ),
        )
        .child(Divider::horizontal().build(k))
        .child(
            Field::new()
                .label("Merge Conflict Strategy")
                .control(
                    Select::new("merge-strategy-select", &strategies)
                        .label("Merge Strategy")
                        .current(Some(merge_strategy_label(s.merge_strategy)))
                        .appearance(SelectAppearance::Field)
                        .open(s.open_dropdown == OpenDropdown::MergeStrategy)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::MergeStrategy {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::MergeStrategy
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::MergeStrategy {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            s.merge_strategy = match val {
                                "Prefer newer" => MergeStrategy::PreferNewer,
                                "Prefer local" => MergeStrategy::PreferLocal,
                                "Prefer incoming" => MergeStrategy::PreferIncoming,
                                _ => MergeStrategy::KeepBoth,
                            };
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), overlays),
                )
                .build(k),
        )
        .child(
            text("Import .age Archive")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["X25519 Key", "SSH Identity File", "Passphrase"],
                Some(s.age_import_mode_idx),
            )
            .label("Import decryption identity")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| {
                if !s.backend.has_active_fips_session() {
                    s.age_import_mode_idx = idx;
                }
            })
            .build(k)
            .disabled(fips),
        )
        .child(
            row().w_full().gap(8.0).child(
                TextInput::new(&s.age_import_path_edit)
                    .label("Archive Path")
                    .disabled(fips)
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.age_import_path_edit)
                    .build(k)
                    .grow(1.0)
                    .shrink(),
            ),
        )
        .child(if s.age_import_mode_idx == 1 {
            TextInput::new(&s.age_import_ssh_path_edit)
                .label("SSH Identity Private Key Path")
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_import_ssh_path_edit)
                .build(k)
        } else {
            TextInput::new(&s.age_import_secret_edit)
                .label("Identity Secret / Passphrase")
                .secure()
                .disabled(fips)
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.age_import_secret_edit)
                .build(k)
        })
        .child(
            Button::new("Import .age Archive")
                .variant(ButtonVariant::Outline)
                .disabled(fips || !s.backend.has_direct_local_client())
                .on_press(|s: &mut DesktopApp| s.run_age_import())
                .build(k)
                .key("import-age-btn"),
        )
        .child(Divider::horizontal().build(k))
        .child(
            text("Merge Another .vgdb File")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row().w_full().gap(8.0).child(
                TextInput::new(&s.merge_vgdb_path_edit)
                    .label("Source .vgdb Path")
                    .width(None)
                    .on_edit(|s: &mut DesktopApp| &mut s.merge_vgdb_path_edit)
                    .build(k)
                    .grow(1.0)
                    .shrink(),
            ),
        )
        .child(
            TextInput::new(&s.merge_vgdb_passphrase_edit)
                .label("Source .vgdb Passphrase")
                .secure()
                .width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.merge_vgdb_passphrase_edit)
                .build(k),
        )
        .child(
            Button::new("Merge .vgdb")
                .variant(ButtonVariant::Contrast)
                .disabled(!s.backend.has_direct_local_client())
                .on_press(|s: &mut DesktopApp| s.run_vgdb_merge())
                .build(k)
                .key("merge-vgdb-btn"),
        );

    if let Some(rep) = s.backend.last_merge_report() {
        panel = panel.child(
            col()
                .key("merge-report-card")
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(text("Merge Report").font(k.ty.ui_medium).color(c.text_base))
                .child(meta_row(k, "Created", &rep.created.to_string()))
                .child(meta_row(k, "Updated", &rep.updated.to_string()))
                .child(meta_row(k, "Skipped", &rep.skipped.to_string()))
                .child(meta_row(k, "Conflicts", &rep.conflicts.len().to_string()))
                .child(meta_row(
                    k,
                    "Groups Created",
                    &rep.groups_created.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Icons Imported",
                    &rep.icons_imported.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Attachments Imported",
                    &rep.attachments_imported.to_string(),
                )),
        );
    }

    panel
}

pub(crate) fn build_agent_policies_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut panel = col()
        .key("agent-policies-panel")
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
            text("Agent Authorization Policies & vgc_* Tokens")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.policy_name_edit)
                        .label("Policy Name")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_name_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    SegmentedControl::new(
                        &["Allow", "Deny"],
                        Some(usize::from(s.policy_effect_is_deny)),
                    )
                    .label("Effect")
                    .fit()
                    .on_pick(|s: &mut DesktopApp, idx, _| s.policy_effect_is_deny = idx == 1)
                    .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.policy_path_pattern_edit)
                        .label("Path Pattern (*, **, prefix/**)")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_path_pattern_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.policy_tag_key_edit)
                        .label("KV Tag Key")
                        .width(Some(110.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_tag_key_edit)
                        .build(k),
                )
                .child(
                    TextInput::new(&s.policy_tag_value_edit)
                        .label("KV Tag Value")
                        .width(Some(110.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_tag_value_edit)
                        .build(k),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.policy_fields_edit)
                        .label("Allowed Fields (comma-separated)")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_fields_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.policy_commands_edit)
                        .label("Allowed Canonical Commands")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.policy_commands_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .flex_wrap()
                .child(
                    Checkbox::new(s.policy_can_use)
                        .label("UseSecret")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_use = !s.policy_can_use)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_read_meta)
                        .label("ReadMeta")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_can_read_meta = !s.policy_can_read_meta;
                        })
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_reveal)
                        .label("ReadSecret")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_reveal = !s.policy_can_reveal)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_can_write)
                        .label("Write")
                        .on_toggle(|s: &mut DesktopApp| s.policy_can_write = !s.policy_can_write)
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_scope_selected_group)
                        .label("Scope to Selected Group")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_scope_selected_group = !s.policy_scope_selected_group;
                        })
                        .build(k),
                )
                .child(
                    Checkbox::new(s.policy_include_subgroups)
                        .label("Include Subgroups")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_include_subgroups = !s.policy_include_subgroups;
                        })
                        .build(k)
                        .key("policy-include-subfolders-chk"),
                )
                .child(
                    Checkbox::new(s.policy_scope_selected_secret)
                        .label("Scope to Selected Entry")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_scope_selected_secret = !s.policy_scope_selected_secret;
                        })
                        .build(k),
                ),
        )
        .child(
            Button::new("Create Agent Policy")
                .variant(ButtonVariant::Contrast)
                .disabled(!s.backend.is_local_unlocked())
                .on_press(|s: &mut DesktopApp| s.submit_agent_policy())
                .build(k)
                .key("create-policy-btn"),
        );

    if !s.backend.agent_policies().is_empty() {
        let mut pol_box = col()
            .w_full()
            .padding(10.0)
            .gap(6.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Vault Agent Policies")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        for p in s.backend.agent_policies() {
            let pid = p.id;
            let prv = p.row_version;
            let policy_label = p.name.clone();
            let checked = s.selected_policy_ids.contains(&pid);
            let caps = format!(
                "{}{}{}{}",
                if p.can_use { "U" } else { "-" },
                if p.can_read_meta { "M" } else { "-" },
                if p.can_reveal { "R" } else { "-" },
                if p.can_write { "W" } else { "-" },
            );
            pol_box = pol_box.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        Checkbox::new(checked)
                            .label(&p.name)
                            .disabled(p.revoked_at.is_some())
                            .on_toggle(move |s: &mut DesktopApp| s.toggle_policy_selection(pid))
                            .build(k),
                    )
                    .child(
                        Badge::new(if p.effect == GrantEffect::Deny {
                            "Deny"
                        } else {
                            "Allow"
                        })
                        .variant(BadgeVariant::Subtle)
                        .build(k),
                    )
                    .child(Badge::new(caps).variant(BadgeVariant::Neutral).build(k))
                    .child(el().grow(1.0).a11y_hidden())
                    .child(if p.revoked_at.is_some() {
                        Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                    } else {
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::RevokeAgentPolicy {
                                        policy_id: pid,
                                        expected_row_version: prv,
                                        label: policy_label.clone(),
                                    },
                                );
                            })
                            .build(k)
                    }),
            );
        }
        panel = panel.child(pol_box);
    }

    panel = panel
        .child(Divider::horizontal().build(k))
        .child(
            text("Mint Show-Once vgc_* Agent Token")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.agent_token_label_edit)
                        .label("Token Label")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.agent_token_label_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.agent_token_max_uses_edit)
                        .label("Max Uses (opt)")
                        .width(Some(120.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.agent_token_max_uses_edit)
                        .build(k),
                )
                .child(
                    Button::new("Mint vgc_* Token")
                        .variant(ButtonVariant::Contrast)
                        .disabled(!s.backend.is_local_unlocked())
                        .on_press(|s: &mut DesktopApp| s.mint_agent_token())
                        .build(k)
                        .key("mint-agent-token-btn"),
                ),
        );

    if let Some(issued) = s.backend.last_issued_agent_token() {
        panel = panel.child(
            row()
                .key("issued-agent-token-box")
                .w_full()
                .padding(8.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.sm)
                .fill(c.warning.bg)
                .border(1.0, c.warning.border)
                .child(
                    col()
                        .grow(1.0)
                        .shrink()
                        .gap(2.0)
                        .child(
                            text("New vgc_* agent token (shown once):")
                                .font(k.ty.small_medium)
                                .color(c.warning.fg),
                        )
                        .child(secure_revealed_text(
                            issued.raw_token.as_str(),
                            "Newly issued vgc_* agent token",
                            k.ty.small.mono(),
                            c.warning.fg,
                        )),
                )
                .child(
                    Button::new("Copy Token")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            if let Some(tok) = s.backend.last_issued_agent_token() {
                                let sec = tok.raw_token.clone();
                                s.copy_secret_with_ttl(
                                    tx,
                                    &sec,
                                    "Agent token copied to clipboard (30s).",
                                );
                            }
                        })
                        .build(k)
                        .key("copy-agent-token-btn"),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.backend.clear_issued_agent_token())
                        .build(k)
                        .key("dismiss-agent-token-btn"),
                ),
        );
    }

    for tok in s.backend.agent_tokens() {
        let tid = tok.id;
        let trv = tok.row_version;
        let token_label = tok.label.clone();
        panel = panel.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(format!(
                        "{} ({}..., uses: {})",
                        tok.label, tok.token_prefix, tok.used_count
                    ))
                    .font(k.ty.small)
                    .color(c.text_base)
                    .grow(1.0),
                )
                .child(if tok.revoked_at.is_some() {
                    Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                } else {
                    Button::new("Revoke")
                        .variant(ButtonVariant::Danger)
                        .control_size(ControlSize::Mini)
                        .on_press(move |s: &mut DesktopApp| {
                            s.active_modal = ActiveModal::ConfirmDestructive(
                                DestructiveAction::RevokeAgentToken {
                                    token_id: tid,
                                    expected_row_version: trv,
                                    label: token_label.clone(),
                                },
                            );
                        })
                        .build(k)
                }),
        );
    }

    panel
}

/// Human-readable lease expiry (RFC3339) for an SSH agent remote session.
fn format_lease_expiry(unix_secs: u64) -> String {
    let Ok(secs) = i64::try_from(unix_secs) else {
        return "unknown".to_owned();
    };
    vaelguard_core::Timestamp::from_unix_timestamp(secs)
        .ok()
        .and_then(|ts| vaelguard_core::format_rfc3339_micros(ts).ok())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn build_ssh_agent_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col()
        .key("ssh-agent-section")
        .w_full()
        .gap(8.0)
        .child(text("SSH Agent").font(k.ty.ui_medium).color(c.text_base));
    match &s.ssh_agent_status {
        Some(st) => {
            section = section
                .child(meta_row(
                    k,
                    "Socket Path",
                    &st.socket_path.display().to_string(),
                ))
                .child(meta_row(
                    k,
                    "Listener",
                    if st.enabled { "Enabled" } else { "Disabled" },
                ))
                .child(meta_row(
                    k,
                    "Local Identities",
                    &st.local_identities.to_string(),
                ));
            for sess in &st.remote_sessions {
                let vid = sess.vault_id;
                section = section.child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text(format!(
                                "Remote vault {} · lease expires {}",
                                sess.vault_id,
                                format_lease_expiry(sess.expires_at_unix_secs)
                            ))
                            .font(k.ty.small.mono())
                            .color(c.text_muted)
                            .grow(1.0)
                            .truncate()
                            .a11y_hidden(),
                        )
                        .child(
                            Button::new("Detach")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Mini)
                                .on_press(move |s: &mut DesktopApp| {
                                    s.ssh_agent_detach_action(Some(vid))
                                })
                                .build(k)
                                .key(format!("ssh-agent-detach-{vid}")),
                        ),
                );
            }
        }
        None => {
            section = section.child(
                text("Connect the shared daemon to view SSH agent status.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        }
    }
    section = section.child(
        row()
            .gap(8.0)
            .flex_wrap()
            .child(
                Button::new("Refresh Status")
                    .variant(ButtonVariant::Outline)
                    .disabled(!s.backend.is_daemon_connected())
                    .on_press(|s: &mut DesktopApp| s.refresh_ssh_agent_action())
                    .build(k)
                    .key("ssh-agent-refresh-btn"),
            )
            .child(
                Button::new("List SSH Identities")
                    .variant(ButtonVariant::Outline)
                    .disabled(!s.backend.is_active_ready())
                    .on_press(|s: &mut DesktopApp| s.list_ssh_identities_action())
                    .build(k)
                    .key("ssh-agent-list-identities-btn"),
            ),
    );
    for ident in s.backend.ssh_secret_identities() {
        let line = ident.public_key_line.clone();
        let copy_line = line.clone();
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
                            text(ident.key.as_str())
                                .font(k.ty.small_medium)
                                .color(c.text_base)
                                .truncate()
                                .a11y_hidden(),
                        )
                        .child(
                            text(format!("{} {}", ident.algorithm, ident.comment))
                                .font(k.ty.small)
                                .color(c.text_muted)
                                .truncate()
                                .a11y_hidden(),
                        )
                        .child(
                            text(line)
                                .font(k.ty.small.mono())
                                .color(c.text_muted)
                                .truncate()
                                .a11y_hidden(),
                        ),
                )
                .child(
                    Button::new("Copy Public Key")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Mini)
                        .on_press_tx(move |s: &mut DesktopApp, tx: &mut Tx| {
                            s.copy_non_secret_with_ttl(
                                tx,
                                &copy_line,
                                "SSH public key copied (30s).",
                            );
                        })
                        .build(k)
                        .key(format!("ssh-agent-copy-pubkey-{}", ident.secret_id)),
                ),
        );
    }
    section = section.child(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .flex_wrap()
            .child(
                TextInput::new(&s.ssh_agent_lease_ttl_edit)
                    .label("Lease TTL (seconds, 0 to 86400)")
                    .placeholder("3600")
                    .width(Some(200.0))
                    .on_edit(|s: &mut DesktopApp| &mut s.ssh_agent_lease_ttl_edit)
                    .build(k)
                    .key("ssh-agent-lease-ttl-input"),
            )
            .child(
                Button::new("Set Local Lease")
                    .variant(ButtonVariant::Outline)
                    .disabled(!s.backend.is_daemon_connected())
                    .on_press(|s: &mut DesktopApp| s.ssh_agent_set_lease_action())
                    .build(k)
                    .key("ssh-agent-set-lease-btn"),
            ),
    );
    if s.backend.mode() == crate::backend::BackendMode::Remote {
        let attachable = s
            .backend
            .selected_vault()
            .is_some_and(|v| v.encryption_mode == vaelguard_core::EncryptionMode::ServerSealed);
        section = section.child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .flex_wrap()
                .child(
                    TextInput::new(&s.ssh_agent_api_key_edit)
                        .label("Remote API Key (optional)")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.ssh_agent_api_key_edit)
                        .build(k)
                        .key("ssh-agent-api-key-input")
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Attach Remote Vault")
                        .variant(ButtonVariant::Outline)
                        .disabled(!attachable || !s.backend.is_daemon_connected())
                        .on_press(|s: &mut DesktopApp| s.ssh_agent_attach_action())
                        .build(k)
                        .key("ssh-agent-attach-remote-btn"),
                )
                .child(
                    Button::new("Detach All Remote")
                        .variant(ButtonVariant::GhostMuted)
                        .disabled(!s.backend.is_daemon_connected())
                        .on_press(|s: &mut DesktopApp| s.ssh_agent_detach_action(None))
                        .build(k)
                        .key("ssh-agent-detach-all-btn"),
                ),
        );
        if !attachable {
            section = section.child(
                text("Attach requires a remote Server-encrypted vault.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        }
    }
    section
}

pub(crate) fn build_backup_sync_panel(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let vgdb1_active = s.backend.has_active_vgdb1_container()
        || s.backend.detected_container().is_some_and(|p| p.is_vgdb1);
    let litestream_disabled = fips || vgdb1_active;
    let remote_labels: Vec<String> = s
        .backend
        .remote_vaults()
        .iter()
        .map(|v| format!("{} ({})", v.name, v.slug))
        .collect();
    let remote_refs: Vec<&str> = remote_labels.iter().map(String::as_str).collect();
    let current_remote = s
        .selected_sync_remote_vault_id
        .and_then(|id| s.backend.remote_vaults().iter().find(|v| v.id == id))
        .or_else(|| s.backend.remote_vaults().first())
        .map(|v| format!("{} ({})", v.name, v.slug));

    let mut panel = col()
        .key("backup-sync-panel")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .padding(18.0)
        .gap(14.0)
        .scroll(ScrollSpec {
            stick_bottom: false,
        })
        .child(
            text("Local Backup, Litestream & Cloud Sync")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );

    if s.backend.is_legacy_plaintext_open() {
        panel = panel.child(
            row()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .center_y()
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Legacy Plaintext SQLite open — upgrade to encrypted VGDB1")
                        .font(k.ty.small)
                        .color(c.text_base)
                        .grow(1.0),
                )
                .child(
                    Button::new("Seal / Upgrade Legacy DB to VGDB1...")
                        .variant(ButtonVariant::Contrast)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::LocalUnlock))
                        .build(k)
                        .key("goto-seal-legacy-btn"),
                ),
        );
    }

    panel = panel
        .child(
            Field::new()
                .label(if vgdb1_active {
                    "Encrypted VGDB1 Backup Path"
                } else {
                    "Backup Database Path"
                })
                .control(
                    TextInput::new(&s.backup_dest_edit)
                        .label("Backup Destination")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.backup_dest_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Button::new(if vgdb1_active {
                "Backup (Encrypted VGDB1)"
            } else {
                "Backup Database"
            })
            .variant(ButtonVariant::Contrast)
            .disabled(!s.backend.has_direct_local_client())
            .on_press(|s: &mut DesktopApp| s.run_backup())
            .build(k)
            .key("run-backup-btn"),
        )
        .child(Divider::horizontal().build(k))
        .child(
            Field::new()
                .label("Litestream Replica URL")
                .control(
                    TextInput::new(&s.litestream_url_edit)
                        .label("Litestream Replica URL")
                        .disabled(litestream_disabled)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.litestream_url_edit)
                        .build(k)
                        .key("litestream-url-edit"),
                )
                .build(k),
        );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (Litestream requires plaintext WAL)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("litestream-fips-disabled-notice"),
        );
    } else if vgdb1_active {
        panel = panel.child(
            text("Disabled for VGDB1 encrypted containers (Litestream requires plaintext SQLite WAL)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("litestream-vgdb1-disabled-notice"),
        );
    }
    panel = panel.child(
        Button::new("Generate Litestream YAML")
            .variant(ButtonVariant::Outline)
            .disabled(litestream_disabled || s.backend.local_db_path().is_none())
            .on_press(|s: &mut DesktopApp| s.run_litestream_gen())
            .build(k)
            .key("gen-litestream-btn"),
    );

    if let Some(yaml) = s
        .backend
        .last_litestream_yaml()
        .filter(|y| litestream_yaml_is_safe(y))
    {
        panel = panel.child(
            col()
                .key("litestream-yaml-preview")
                .w_full()
                .padding(10.0)
                .radius(k.radius.sm)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text(yaml.to_owned())
                        .font(k.ty.small.mono())
                        .color(c.text_base)
                        .wrap(),
                ),
        );
    }

    panel = panel
        .child(Divider::horizontal().build(k))
        .child(
            text("Cloud Sync (Local <-> Remote)")
                .font(k.ty.ui_medium)
                .color(c.text_base),
        )
        .child(
            Field::new()
                .label("Target Remote Vault")
                .control(
                    Select::new("sync-remote-vault-select", &remote_refs)
                        .label("Target Remote Vault")
                        .current(current_remote.as_deref())
                        .placeholder("Connect remote server first")
                        .appearance(SelectAppearance::Field)
                        .open(s.open_dropdown == OpenDropdown::SyncRemoteVault)
                        .on_toggle(|s: &mut DesktopApp| {
                            s.open_dropdown = if s.open_dropdown == OpenDropdown::SyncRemoteVault {
                                OpenDropdown::None
                            } else {
                                OpenDropdown::SyncRemoteVault
                            };
                        })
                        .on_close(|s: &mut DesktopApp| {
                            if s.open_dropdown == OpenDropdown::SyncRemoteVault {
                                s.open_dropdown = OpenDropdown::None;
                            }
                        })
                        .on_choose(|s: &mut DesktopApp, val: &str, _| {
                            if let Some(v) = s
                                .backend
                                .remote_vaults()
                                .iter()
                                .find(|v| format!("{} ({})", v.name, v.slug) == val)
                            {
                                s.selected_sync_remote_vault_id = Some(v.id);
                            }
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(&inset_well(k), overlays),
                )
                .build(k),
        )
        .child(
            Button::new("Sync Active Local Vault")
                .variant(ButtonVariant::Contrast)
                .disabled(
                    fips || !s.backend.has_direct_local_client()
                        || !s.backend.is_remote_connected(),
                )
                .on_press(|s: &mut DesktopApp| s.run_cloud_sync())
                .build(k)
                .key("run-sync-btn"),
        );
    if fips {
        panel = panel.child(
            text("Disabled in FIPS mode (remote non-FIPS sync is disallowed)")
                .font(k.ty.small)
                .color(c.text_muted)
                .key("sync-fips-disabled-notice"),
        );
    }

    panel = panel
        .child(Divider::horizontal().build(k))
        .child(build_ssh_agent_section(s, k));

    if let Some(report) = s.backend.last_sync_report() {
        panel = panel.child(
            col()
                .w_full()
                .padding(10.0)
                .gap(4.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(meta_row(k, "Pulled", &report.pulled.to_string()))
                .child(meta_row(k, "Pushed", &report.pushed.to_string()))
                .child(meta_row(
                    k,
                    "Conflicts",
                    &report.conflicts.len().to_string(),
                ))
                .child(meta_row(
                    k,
                    "Pushed Seq",
                    &report.last_pushed_seq.to_string(),
                ))
                .child(meta_row(
                    k,
                    "Pulled Seq",
                    &report.last_pulled_seq.to_string(),
                )),
        );
    }

    panel
}

pub(crate) fn build_remote_admin_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let auth_idx = usize::from(s.remote_auth_use_api_key);
    let mut panel = col()
        .key("remote-admin-panel")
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
            text("Remote vaelguard-server")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(
            Field::new()
                .label("Server Base URL")
                .control(
                    TextInput::new(&s.remote_url_edit)
                        .label("Server Base URL")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_url_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            SegmentedControl::new(&["Email + Password", "API Key"], Some(auth_idx))
                .label("Remote auth channel")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.remote_auth_use_api_key = idx == 1;
                    s.remote_auth_secret_edit.replace_text("");
                })
                .build(k),
        );

    if !s.remote_auth_use_api_key {
        panel = panel.child(
            Field::new()
                .label("Account Email")
                .control(
                    TextInput::new(&s.remote_email_edit)
                        .label("Email")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_email_edit)
                        .build(k),
                )
                .build(k),
        );
    }

    panel = panel
        .child(
            Field::new()
                .label(if s.remote_auth_use_api_key {
                    "Bearer API Key"
                } else {
                    "Password"
                })
                .control(
                    TextInput::new(&s.remote_auth_secret_edit)
                        .label("Remote Secret")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.remote_auth_secret_edit)
                        .build(k)
                        .key("remote-secret-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Connect Remote")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.connect_remote())
                        .build(k)
                        .key("connect-remote-btn"),
                )
                .child(
                    Button::new("Disconnect")
                        .variant(ButtonVariant::GhostMuted)
                        .disabled(!s.backend.is_remote_connected())
                        .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                            s.disconnect_remote(Some(tx));
                        })
                        .build(k)
                        .key("disconnect-remote-btn"),
                ),
        );

    if let Some(mode) = s.backend.remote_auth_mode() {
        panel = panel.child(meta_row(k, "Server authentication", &mode.mode));
    }
    if let Some(status) = s.backend.remote_status() {
        panel = panel
            .child(Divider::horizontal().build(k))
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text("Server Lock Control")
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Badge::new(if status.locked { "Locked" } else { "Unlocked" })
                            .variant(if status.locked {
                                BadgeVariant::Neutral
                            } else {
                                BadgeVariant::Accent
                            })
                            .build(k),
                    ),
            )
            .child(
                SegmentedControl::new(
                    &["Passphrase", "64-Hex KEK"],
                    Some(usize::from(s.remote_unlock_is_hex)),
                )
                .label("Unlock secret format")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| {
                    s.remote_unlock_is_hex = idx == 1;
                    s.remote_unlock_secret_edit.replace_text("");
                })
                .build(k)
                .key("unlock-mode-toggle"),
            )
            .child(
                Field::new()
                    .label(if s.remote_unlock_is_hex {
                        "64-Hex Server KEK"
                    } else {
                        "Argon2id Unlock Passphrase"
                    })
                    .control(
                        TextInput::new(&s.remote_unlock_secret_edit)
                            .label("Unlock Secret")
                            .secure()
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.remote_unlock_secret_edit)
                            .build(k),
                    )
                    .build(k),
            )
            .child(
                row()
                    .gap(8.0)
                    .child(
                        Button::new("Unlock")
                            .variant(ButtonVariant::Contrast)
                            .on_press(|s: &mut DesktopApp| s.unlock_remote())
                            .build(k)
                            .key("unlock-remote-btn"),
                    )
                    .child(
                        Button::new("Lock")
                            .variant(ButtonVariant::Danger)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.lock_remote(Some(tx)))
                            .build(k)
                            .key("lock-remote-btn"),
                    ),
            )
            .child(Divider::horizontal().build(k))
            .child(text("API Keys").font(k.ty.ui_medium).color(c.text_base))
            .child(
                row()
                    .gap(8.0)
                    .center_y()
                    .child(
                        TextInput::new(&s.api_key_name_edit)
                            .label("API Key Name")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.api_key_name_edit)
                            .build(k)
                            .grow(1.0)
                            .shrink(),
                    )
                    .child(
                        Button::new("Create API Key")
                            .variant(ButtonVariant::Outline)
                            .on_press(|s: &mut DesktopApp| s.create_api_key())
                            .build(k)
                            .key("create-api-key-btn"),
                    ),
            );

        if let Some(created) = s.backend.last_created_api_key() {
            panel = panel.child(
                row()
                    .w_full()
                    .padding(8.0)
                    .gap(8.0)
                    .center_y()
                    .radius(k.radius.sm)
                    .fill(c.warning.bg)
                    .border(1.0, c.warning.border)
                    .child(
                        col()
                            .grow(1.0)
                            .shrink()
                            .gap(2.0)
                            .child(
                                text("New API key (shown once):")
                                    .font(k.ty.small_medium)
                                    .color(c.warning.fg),
                            )
                            .child(secure_revealed_text(
                                created.secret_key.as_str(),
                                "Newly issued API key",
                                k.ty.small.mono(),
                                c.warning.fg,
                            )),
                    )
                    .child(
                        Button::new("Copy Key")
                            .variant(ButtonVariant::Contrast)
                            .control_size(ControlSize::Small)
                            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                s.copy_created_api_key(tx);
                            })
                            .build(k),
                    )
                    .child(
                        Button::new("Clear")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut DesktopApp| s.backend.clear_created_api_key())
                            .build(k),
                    ),
            );
        }

        for key in s.backend.api_keys() {
            let kid = key.id;
            let api_key_label = key.name.clone();
            panel = panel.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} ({}...)", key.name, key.prefix))
                            .font(k.ty.small)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(if key.revoked_at.is_some() {
                        Badge::new("Revoked").variant(BadgeVariant::Subtle).build(k)
                    } else {
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut DesktopApp| {
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::RevokeApiKey {
                                        key_id: kid,
                                        label: api_key_label.clone(),
                                    },
                                );
                            })
                            .build(k)
                    }),
            );
        }

        panel = panel
            .child(Divider::horizontal().build(k))
            .child(meta_row(
                k,
                "Roles",
                &s.backend
                    .roles()
                    .iter()
                    .map(|r| r.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            ))
            .child(meta_row(
                k,
                "Members",
                &s.backend
                    .members()
                    .iter()
                    .map(|m| {
                        format!(
                            "{} [{} · {}]",
                            m.principal_id,
                            m.role.as_str(),
                            m.state.as_str()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; "),
            ));
    }

    let audit_entries: &[crate::backend::AuditSummary] = if s.backend.audit().is_empty() {
        s.backend.remote_audit()
    } else {
        s.backend.audit()
    };
    if !audit_entries.is_empty() || s.backend.is_remote_connected() {
        let mut audit_col = col()
            .w_full()
            .padding(10.0)
            .gap(4.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text("Audit Log")
                            .font(k.ty.ui_medium)
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("Refresh Audit")
                            .variant(ButtonVariant::GhostMuted)
                            .control_size(ControlSize::Mini)
                            .on_press(|s: &mut DesktopApp| s.refresh_audit_action())
                            .build(k)
                            .key("refresh-audit-btn"),
                    ),
            );
        for entry in audit_entries.iter().take(10) {
            audit_col = audit_col.child(meta_row(
                k,
                &format!("#{} {}", entry.chain_seq, entry.action),
                &format!("{} @ {}", entry.outcome.as_str(), entry.created_at),
            ));
        }
        panel = panel.child(audit_col);
    }

    panel
}

pub(crate) fn build_custom_theme_panel(s: &DesktopApp, k: &Kit) -> El {
    let appearance_idx = usize::from(s.custom_theme_dark);
    col()
        .key("custom-theme-panel")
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
            text("Custom JSON Theme Loader")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(k.c.text_base),
        )
        .child(
            SegmentedControl::new(
                &["Light Appearance", "Dark Appearance"],
                Some(appearance_idx),
            )
            .label("Custom theme appearance")
            .fit()
            .on_pick(|s: &mut DesktopApp, idx, _| s.custom_theme_dark = idx == 1)
            .build(k),
        )
        .child(
            Field::new()
                .label("Theme JSON (bg, text, accent required)")
                .control(
                    TextInput::new(&s.custom_theme_json_edit)
                        .label("Theme JSON")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_theme_json_edit)
                        .build(k)
                        .key("custom-theme-json-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Apply Custom Theme")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.apply_custom_theme())
                        .build(k)
                        .key("apply-custom-theme-btn"),
                )
                .child(
                    Button::new("Reset to Dark")
                        .variant(ButtonVariant::Outline)
                        .on_press(|s: &mut DesktopApp| s.theme.set_preset(ThemePreset::Dark))
                        .build(k),
                ),
        )
}

impl DesktopApp {
    pub(crate) fn begin_edit_vault(
        &mut self,
        vault_id: Id,
        slug: &str,
        name: &str,
        desc: &str,
        row_version: u64,
    ) {
        self.editing_vault_id = Some(vault_id);
        self.editing_vault_row_version = Some(row_version);
        self.vault_edit_conflict = false;
        self.vault_slug_edit.replace_text(slug);
        self.vault_name_edit.replace_text(name);
        self.vault_desc_edit.replace_text(desc);
        self.pane = RightPaneView::NewVault;
    }

    pub(crate) fn cancel_vault_edit(&mut self) {
        self.editing_vault_id = None;
        self.editing_vault_row_version = None;
        self.vault_edit_conflict = false;
        self.vault_slug_edit.replace_text("");
        self.vault_name_edit.replace_text("");
        self.vault_desc_edit.replace_text("");
    }

    /// Replace the vault draft with the current server record and capture its version.
    pub(crate) fn reload_editing_vault(&mut self) {
        let Some(vault_id) = self.editing_vault_id else {
            return;
        };
        let before = self.backend.selected_vault_id();
        let rt = Arc::clone(&self.tokio_rt);
        if let Err(e) = rt.block_on(self.backend.refresh_active()) {
            self.vault_edit_conflict = true;
            self.set_error(e);
            return;
        }
        self.sync_domain_state();
        if before.is_some() && self.backend.selected_vault_id() != before {
            self.set_info("Active vault changed; edit cancelled.");
            return;
        }
        let Some(vault) = self
            .backend
            .vaults()
            .iter()
            .find(|v| v.id == vault_id)
            .cloned()
        else {
            self.vault_edit_conflict = true;
            self.set_error("That vault is no longer available.");
            return;
        };
        self.editing_vault_row_version = Some(vault.row_version);
        self.vault_slug_edit.replace_text(&vault.slug);
        self.vault_name_edit.replace_text(&vault.name);
        self.vault_desc_edit
            .replace_text(vault.description.as_deref().unwrap_or(""));
        self.vault_edit_conflict = false;
        self.set_info("Vault record reloaded.");
    }

    pub(crate) fn request_delete_vault(&mut self, vault_id: Id) {
        let Some(vault) = self.backend.vaults().iter().find(|v| v.id == vault_id) else {
            return;
        };
        let label = vault.name.clone();
        self.active_modal =
            ActiveModal::ConfirmDestructive(DestructiveAction::DeleteVault { vault_id, label });
    }

    pub(crate) fn submit_vault_edit(&mut self) {
        let Some(vault_id) = self.editing_vault_id else {
            return;
        };
        let Some(expected_row_version) = self.editing_vault_row_version else {
            self.vault_edit_conflict = true;
            self.set_error("Vault version is missing. Reload the vault and try again.");
            return;
        };
        let slug = self.vault_slug_edit.text.trim().to_owned();
        let name = self.vault_name_edit.text.trim().to_owned();
        if slug.is_empty() || name.is_empty() {
            self.set_error("Vault slug and name are required.");
            return;
        }
        let desc_raw = self.vault_desc_edit.text.trim().to_owned();
        let desc = (!desc_raw.is_empty()).then_some(desc_raw);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.update_vault(
            vault_id,
            &slug,
            &name,
            desc.as_deref(),
            expected_row_version,
        )) {
            Ok(v) => {
                self.cancel_vault_edit();
                self.sync_domain_state();
                self.set_info(format!("Vault '{}' updated.", v.name));
            }
            Err(e) => {
                // Keep the draft. Reload fetches a fresh row_version.
                self.vault_edit_conflict = true;
                if matches!(e, ClientError::Conflict) {
                    self.set_error("Vault was updated elsewhere. Your draft is unchanged.");
                } else {
                    self.set_error(e);
                }
            }
        }
    }

    pub(crate) fn submit_new_vault(&mut self) {
        let slug = self.vault_slug_edit.text.trim().to_owned();
        let name = self.vault_name_edit.text.trim().to_owned();
        let desc_raw = self.vault_desc_edit.text.trim().to_owned();
        let desc = (!desc_raw.is_empty()).then_some(desc_raw);
        let kind = match self.vault_kind_index {
            1 => VaultKind::Shared,
            2 => VaultKind::Service,
            _ => VaultKind::Personal,
        };
        let previous = self.backend.selected_vault_id();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .create_vault(&slug, &name, desc.as_deref(), kind),
        ) {
            Ok(v) => {
                if previous != Some(v.id) {
                    self.reset_interaction_context(None);
                }
                self.cancel_vault_edit();
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(format!("Vault '{}' ready.", v.name));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn create_group(&mut self) {
        let name = self.group_name_edit.text.trim().to_owned();
        if name.is_empty() {
            self.set_error("Group name is required.");
            return;
        }
        let parent_id = self.backend.selected_group_id();
        let icon = self.group_selected_icon.clone();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .create_group(parent_id, &name, None, Some(icon.as_str()), 0),
        ) {
            Ok(f) => self.set_info(format!("Group '{}' created.", f.name)),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn rename_selected_group(&mut self) {
        let Some(folder_id) = self.backend.selected_group_id() else {
            self.set_error("Select a group in the sidebar first.");
            return;
        };
        let Some(rv) = self
            .backend
            .groups()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let new_name = self.group_rename_edit.text.trim().to_owned();
        if new_name.is_empty() {
            self.set_error("New group name is required.");
            return;
        }
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.rename_group(folder_id, &new_name, rv)) {
            Ok(_) => self.set_info("Group renamed (paths cascaded)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn move_selected_group_to_root(&mut self) {
        let Some(folder_id) = self.backend.selected_group_id() else {
            self.set_error("Select a group first.");
            return;
        };
        let Some(rv) = self
            .backend
            .groups()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.move_group(folder_id, None, rv)) {
            Ok(()) => self.set_info("Group moved to root (paths cascaded)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_selected_group_icon(&mut self, icon_id: &str) {
        let Some(folder_id) = self.backend.selected_group_id() else {
            self.group_selected_icon = icon_id.to_owned();
            return;
        };
        let Some(rv) = self
            .backend
            .groups()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        self.group_selected_icon = icon_id.to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.set_group_icon(folder_id, Some(icon_id), rv)) {
            Ok(()) => self.set_info("Group icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn import_custom_icon(&mut self) {
        let path = PathBuf::from(self.custom_icon_path_edit.text.trim());
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.import_custom_icon_file(&path)) {
            Ok(ic) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!("Imported custom PNG icon '{}'.", ic.id));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn generate_secret(&mut self) {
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
        match res {
            Ok(_) => self.set_info("Password generated."),
            Err(e) => self.set_error(e),
        }
    }

    /// Check the active generated password or entry editor secret/login password against an
    /// offline sorted `40HEX:COUNT` SHA-1 breach hashlist.
    pub fn check_breach_offline(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "SHA-1 breach check is disallowed in FIPS mode",
            ));
            return;
        }
        let path = PathBuf::from(self.breach_hashlist_path_edit.text.trim());
        let pw_bytes = if let Some(g) = self.backend.generated_secret() {
            SecretBytes::from_slice(g.value.as_bytes())
        } else if !self.editor.value_edit.text.is_empty() {
            SecretBytes::from_slice(self.editor.value_edit.text.as_bytes())
        } else {
            self.set_error("Generate a password or enter one in the Entry editor first.");
            return;
        };
        match self.backend.check_password_breach_offline(&pw_bytes, &path) {
            Ok(r) if r.compromised => self.set_error(format!(
                "COMPROMISED: found {} time(s) in offline breach hashlist!",
                r.count
            )),
            Ok(_) => self.set_info("Offline breach check passed: 0 matches."),
            Err(e) => self.set_error(e),
        }
    }

    /// Populate the active editor draft's primary value with the generated
    /// secret without clearing other draft fields, or open a new draft.
    pub fn fill_generated_into_entry_form(&mut self) {
        let Some(generated) = self.backend.generated_secret() else {
            return;
        };
        let cloned = generated.value.clone();
        if matches!(
            self.pane,
            RightPaneView::NewEntry | RightPaneView::NewVersion
        ) {
            self.editor.value_edit.replace_text(cloned.as_str());
            self.set_info(
                "Filled generated secret into the active draft without clearing other fields.",
            );
            return;
        }
        self.open_create_editor("login");
        self.editor.value_edit.replace_text(cloned.as_str());
        self.set_info("Filled generated secret into masked entry field.");
    }

    pub(crate) fn run_age_export(&mut self) {
        let out_path = PathBuf::from(self.age_export_path_edit.text.trim());
        let recipient = self.age_export_recipient_edit.text.trim().to_owned();
        let pw = SecretText::new(self.age_export_passphrase_edit.text.as_str());
        self.age_export_passphrase_edit.replace_text("");
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "age export is disallowed in FIPS mode",
            ));
            return;
        }
        let target = match self.age_export_mode_idx {
            0 => AgeExportTarget::X25519Recipients(vec![recipient]),
            1 => AgeExportTarget::SshRecipients(vec![recipient]),
            _ => AgeExportTarget::Passphrase(pw),
        };
        let armored = self.age_export_armored;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.export_vault_age(&out_path, &target, armored)) {
            Ok(()) => self.set_info(format!("Exported vault to {}", out_path.display())),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_age_import(&mut self) {
        let archive_path = PathBuf::from(self.age_import_path_edit.text.trim());
        let secret = SecretText::new(self.age_import_secret_edit.text.as_str());
        let ssh_key_path = PathBuf::from(self.age_import_ssh_path_edit.text.trim());
        self.age_import_secret_edit.replace_text("");
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "age import is disallowed in FIPS mode",
            ));
            return;
        }

        let identity = match self.age_import_mode_idx {
            0 => AgeImportIdentity::X25519Identity(secret),
            1 => AgeImportIdentity::SshIdentityFile(ssh_key_path),
            _ => AgeImportIdentity::Passphrase(secret),
        };
        let strategy = self.merge_strategy;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .import_vault_age(&archive_path, &identity, strategy),
        ) {
            Ok(rep) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!(
                    "Imported .age: created {}, updated {}, skipped {}, conflicts {}.",
                    rep.created,
                    rep.updated,
                    rep.skipped,
                    rep.conflicts.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_vgdb_merge(&mut self) {
        let src_path = PathBuf::from(self.merge_vgdb_path_edit.text.trim());
        let pw = (!self.merge_vgdb_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.merge_vgdb_passphrase_edit.text.as_bytes()));
        self.merge_vgdb_passphrase_edit.replace_text("");

        let strategy = self.merge_strategy;
        let litestream = self.local_litestream_managed;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.merge_vgdb_file(
            &src_path,
            pw.as_ref(),
            None,
            None,
            strategy,
            litestream,
        )) {
            Ok(rep) => {
                self.sync_custom_icon_pixels();
                self.set_info(format!(
                    "Merged .vgdb: created {}, updated {}, skipped {}, conflicts {}.",
                    rep.created,
                    rep.updated,
                    rep.skipped,
                    rep.conflicts.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn submit_agent_policy(&mut self) {
        if self.backend.selected_vault_id().is_none() {
            self.set_error("Select a vault first.");
            return;
        }
        let name = self.policy_name_edit.text.trim().to_owned();
        let effect = if self.policy_effect_is_deny {
            GrantEffect::Deny
        } else {
            GrantEffect::Allow
        };
        let folder_id = if self.policy_scope_selected_group {
            self.backend.selected_group_id()
        } else {
            None
        };
        let secret_id = if self.policy_scope_selected_secret {
            self.backend.selected_detail().map(|d| d.secret.id)
        } else {
            None
        };
        let path_pattern = {
            let p = self.policy_path_pattern_edit.text.trim();
            (!p.is_empty()).then(|| p.to_owned())
        };
        let tag_key = {
            let k = self.policy_tag_key_edit.text.trim();
            (!k.is_empty()).then(|| k.to_owned())
        };
        let tag_value = {
            let v = self.policy_tag_value_edit.text.trim();
            (!v.is_empty()).then(|| v.to_owned())
        };
        let allowed_fields: Vec<String> = self
            .policy_fields_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let allowed_commands: Vec<String> = self
            .policy_commands_edit
            .text
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_or_update_agent_policy(
            &name,
            None,
            effect,
            folder_id,
            self.policy_include_subgroups,
            secret_id,
            path_pattern,
            tag_key,
            tag_value,
            allowed_fields,
            self.policy_can_use,
            self.policy_can_read_meta,
            self.policy_can_reveal,
            self.policy_can_write,
            allowed_commands,
        )) {
            Ok(()) => self.set_info(format!("Agent policy '{name}' saved.")),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_agent_policy(&mut self, policy_id: Id, expected_rv: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_agent_policy(policy_id, expected_rv)) {
            Ok(()) => {
                self.selected_policy_ids.retain(|id| *id != policy_id);
                self.set_info("Agent policy revoked.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn toggle_policy_selection(&mut self, policy_id: Id) {
        if let Some(pos) = self
            .selected_policy_ids
            .iter()
            .position(|id| *id == policy_id)
        {
            self.selected_policy_ids.remove(pos);
        } else {
            self.selected_policy_ids.push(policy_id);
        }
    }

    pub(crate) fn mint_agent_token(&mut self) {
        if self.backend.selected_vault_id().is_none() {
            self.set_error("Select a vault first.");
            return;
        }
        let label = self.agent_token_label_edit.text.trim().to_owned();
        let policy_ids = if self.selected_policy_ids.is_empty() {
            self.backend
                .agent_policies()
                .iter()
                .filter(|p| p.revoked_at.is_none())
                .map(|p| p.id)
                .collect::<Vec<_>>()
        } else {
            self.selected_policy_ids.clone()
        };
        let max_uses = {
            let raw = self.agent_token_max_uses_edit.text.trim();
            if raw.is_empty() {
                None
            } else {
                match raw.parse::<u64>() {
                    Ok(v) if v >= 1 => Some(v),
                    _ => {
                        self.set_error("Max uses must be a positive integer.");
                        return;
                    }
                }
            }
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .issue_agent_token(&label, &policy_ids, None, max_uses),
        ) {
            Ok(_) => self.set_info("Minted show-once vgc_* agent token."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_agent_token(&mut self, token_id: Id, expected_rv: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_agent_token(token_id, expected_rv)) {
            Ok(()) => self.set_info("Agent token revoked."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_backup(&mut self) {
        let dest = PathBuf::from(self.backup_dest_edit.text.trim());
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.backup_to(&dest)) {
            Ok(()) => self.set_info(if self.backend.has_active_vgdb1_container() {
                format!("Encrypted VGDB1 backup written to {}", dest.display())
            } else {
                format!("Backup database written to {}", dest.display())
            }),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_litestream_gen(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "Litestream WAL replication is disallowed in FIPS mode",
            ));
            return;
        }
        if self.backend.has_active_vgdb1_container() {
            self.set_error(ClientError::InvalidInput(
                "litestream is incompatible with VGDB1 encrypted containers",
            ));
            return;
        }
        let url = self.litestream_url_edit.text.trim().to_owned();
        match self.backend.generate_litestream_config(&url) {
            Ok(_) => self.set_info("Litestream YAML configuration generated."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_cloud_sync(&mut self) {
        if self.backend.has_active_fips_session() {
            self.set_error(ClientError::FipsDisallowed(
                "remote non-FIPS sync is disallowed in FIPS mode",
            ));
            return;
        }
        if self.backend.selected_vault_id().is_none() {
            self.set_error("Select a local vault first.");
            return;
        }
        let Some(remote_id) = self
            .selected_sync_remote_vault_id
            .or_else(|| self.backend.remote_vaults().first().map(|v| v.id))
        else {
            self.set_error("Connect to a remote server and select a target remote vault.");
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.sync_vault_with_remote(remote_id)) {
            Ok(report) => self.set_info(format!(
                "Sync complete: pulled {}, pushed {}, conflicts {}.",
                report.pulled,
                report.pushed,
                report.conflicts.len()
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn connect_remote(&mut self) {
        let url = self.remote_url_edit.text.trim().to_owned();
        let email = self.remote_email_edit.text.trim().to_owned();
        let secret = SecretText::new(self.remote_auth_secret_edit.text.as_str());
        let use_key = self.remote_auth_use_api_key;
        self.remote_auth_secret_edit.replace_text("");

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if use_key {
                self.backend.connect_remote_api_key(&url, secret).await
            } else {
                self.backend
                    .connect_remote_password(&url, &email, &secret)
                    .await
            }
        });
        match res {
            Ok(()) => {
                self.sync_domain_state();
                self.set_info("Connected to remote vaelguard-server.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn unlock_remote(&mut self) {
        let secret = SecretText::new(self.remote_unlock_secret_edit.text.as_str());
        let is_hex = self.remote_unlock_is_hex;
        self.remote_unlock_secret_edit.replace_text("");

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if is_hex {
                self.backend.unlock_remote_hex(secret, None).await
            } else {
                self.backend.unlock_remote_passphrase(secret, None).await
            }
        });
        match res {
            Ok(status) => {
                self.sync_domain_state();
                self.set_info(format!(
                    "Server status: {}",
                    if status.locked { "Locked" } else { "Unlocked" }
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn lock_remote(&mut self, tx: Option<&mut Tx>) {
        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(self.backend.lock_remote());
        self.wipe_session_and_caches(tx);
        match res {
            Ok(_) => {
                if self.backend.mode() == crate::backend::BackendMode::Remote {
                    self.pane = RightPaneView::RemoteAdmin;
                }
                self.set_info("Remote server locked.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn create_api_key(&mut self) {
        let name = self.api_key_name_edit.text.trim().to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_remote_api_key(
            &name,
            vec!["vault:read".to_owned(), "vault:write".to_owned()],
            None,
        )) {
            Ok(_) => self.set_info("API key created (copy it now; shown once)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_api_key(&mut self, key_id: Id) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_remote_api_key(key_id)) {
            Ok(()) => self.set_info("API key revoked."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn copy_created_api_key(&mut self, tx: &mut Tx) {
        let Some(created) = self
            .backend
            .last_created_api_key()
            .map(|c| c.secret_key.clone())
        else {
            return;
        };
        self.copy_secret_with_ttl(
            tx,
            &created,
            "New API key copied to clipboard (auto-clears in 30s).",
        );
    }

    pub(crate) fn refresh_audit_action(&mut self) {
        let rt = Arc::clone(&self.tokio_rt);
        rt.block_on(self.backend.refresh_audit_only());
        self.set_info("Audit log refreshed.");
    }

    pub(crate) fn reorder_group_action(&mut self, group_id: Id, up: bool) {
        let Some(group) = self
            .backend
            .groups()
            .iter()
            .find(|g| g.id == group_id)
            .cloned()
        else {
            return;
        };
        let parent_id = group.parent_id;
        let mut sorted_pairs: Vec<(i64, Id)> = self
            .backend
            .groups()
            .iter()
            .filter(|g| g.parent_id == parent_id)
            .map(|g| (g.sort_order, g.id))
            .collect();
        sorted_pairs.sort();
        let mut siblings: Vec<Id> = sorted_pairs.into_iter().map(|(_, id)| id).collect();
        let Some(pos) = siblings.iter().position(|id| *id == group_id) else {
            return;
        };
        let other = if up {
            if pos == 0 {
                return;
            }
            pos - 1
        } else {
            if pos + 1 >= siblings.len() {
                return;
            }
            pos + 1
        };
        siblings.swap(pos, other);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.reorder_groups(parent_id, &siblings)) {
            Ok(()) => self.set_info("Group order updated."),
            Err(e) => self.set_error(e),
        }
    }

    fn parse_ssh_ttl(&mut self) -> Option<u64> {
        let raw = self.ssh_agent_lease_ttl_edit.text.trim();
        match raw.parse::<u64>() {
            Ok(v) if v <= 86_400 => Some(v),
            _ => {
                self.set_error("SSH agent lease TTL must be an integer from 0 to 86400 seconds.");
                None
            }
        }
    }

    pub(crate) fn refresh_ssh_agent_action(&mut self) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.refresh_ssh_agent_status()) {
            Ok(_) => {
                self.sync_domain_state();
                self.set_info("SSH agent status refreshed.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn list_ssh_identities_action(&mut self) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.list_ssh_secret_identities()) {
            Ok(list) => self.set_info(format!("Listed {} SSH identities.", list.len())),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn ssh_agent_set_lease_action(&mut self) {
        let Some(ttl) = self.parse_ssh_ttl() else {
            return;
        };
        let db_path = self.backend.local_db_path().map(PathBuf::from);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.ssh_agent_set_lease(db_path, ttl)) {
            Ok(()) => {
                self.sync_domain_state();
                if ttl == 0 {
                    self.set_info("Local SSH agent lease revoked.");
                } else {
                    self.set_info(format!("Local SSH agent lease set to {ttl}s."));
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn ssh_agent_attach_action(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a remote vault first.");
            return;
        };
        if !self
            .backend
            .selected_vault()
            .is_some_and(|v| v.encryption_mode == vaelguard_core::EncryptionMode::ServerSealed)
        {
            self.set_error("SSH agent attach requires a Server-encrypted vault.");
            return;
        }
        let Some(ttl) = self.parse_ssh_ttl() else {
            return;
        };
        let base_url = self.remote_url_edit.text.trim().to_owned();
        if base_url.is_empty() {
            self.set_error("Remote server URL is required.");
            return;
        }
        let api_key = (!self.ssh_agent_api_key_edit.text.trim().is_empty())
            .then(|| SecretText::new(self.ssh_agent_api_key_edit.text.as_str()));
        self.ssh_agent_api_key_edit.replace_text("");
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .ssh_agent_attach_remote(&base_url, vault_id, api_key, ttl),
        ) {
            Ok(()) => {
                self.sync_domain_state();
                self.set_info("Remote vault attached to SSH agent.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn ssh_agent_detach_action(&mut self, vault_id: Option<Id>) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.ssh_agent_detach_remote(vault_id)) {
            Ok(()) => {
                self.sync_domain_state();
                self.set_info("Remote vault detached from SSH agent.");
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn apply_custom_theme(&mut self) {
        let raw = self.custom_theme_json_edit.text.clone();
        match self.theme.apply_json(&raw, self.custom_theme_dark) {
            Ok(()) => self.set_info(format!(
                "Applied custom theme '{}'.",
                self.theme.active_label()
            )),
            Err(e) => self.set_error(e),
        }
    }
}
