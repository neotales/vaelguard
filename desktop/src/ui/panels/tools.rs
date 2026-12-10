//! Right-pane workspace tools & administration panels:
//! `NewVault`, `GroupsAndIcons`, `Generator`, `ImportExportMerge`, `AgentPolicies`,
//! `BackupAndSync`, `RemoteAdmin`, and `CustomTheme`.

use std::path::PathBuf;
use std::sync::Arc;

use crate::ui::controls::{Button, TextInput};
use rune::{El, ScrollSpec, Tx, col, el, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, Checkbox, ControlSize, Divider, Field, Kit,
    SegmentedControl, Select, SelectAppearance, glyphs,
};
use vaelguard_client::{AgeExportTarget, AgeImportIdentity, ClientError, MergeStrategy};
use vaelguard_core::{
    BUILTIN_ICONS, GrantEffect, Id, SecretBytes, SecretText, VaultIconKind, VaultKind,
    VaultSecretKind,
};
use vaelguard_seal::{PassphraseGenConfig, PasswordGenConfig};

use crate::state::{ActiveModal, DesktopApp, DestructiveAction, OpenDropdown, RightPaneView};
use crate::theme::ThemePreset;
use crate::ui::{
    builtin_svg_icon, heading_style, litestream_yaml_is_safe, meta_row, render_entry_icon,
    secure_revealed_text,
};

pub(crate) fn build_new_vault_panel(s: &DesktopApp, k: &Kit) -> El {
    let kind_labels = ["Personal", "Shared", "Service"];
    col()
        .key("new-vault-panel")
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
            text("Create Vault")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(k.c.text_base),
        )
        .child(
            Field::new()
                .label("Vault Slug")
                .control(
                    TextInput::new(&s.vault_slug_edit)
                        .label("Vault Slug")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.vault_slug_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label("Display Name")
                .control(
                    TextInput::new(&s.vault_name_edit)
                        .label("Display Name")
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
        .child(
            SegmentedControl::new(&kind_labels, Some(s.vault_kind_index))
                .label("Vault Kind")
                .fit()
                .on_pick(|s: &mut DesktopApp, idx, _| s.vault_kind_index = idx)
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .child(
                    Button::new("Create Vault")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.submit_new_vault())
                        .build(k)
                        .key("create-vault-btn"),
                )
                .child(
                    Button::new("Cancel")
                        .variant(ButtonVariant::GhostMuted)
                        .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::Detail))
                        .build(k),
                ),
        )
}

pub(crate) fn build_groups_and_icons_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let selected_group_name = s
        .backend
        .selected_folder_id()
        .map(|gid| s.backend.folder_display_path(gid))
        .unwrap_or_else(|| "None (Root)".to_owned());

    let has_local = s.backend.has_direct_local_client();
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
                .disabled(!has_local)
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
        let label = ic
            .slug
            .as_ref()
            .map_or_else(|| ic.id[..8].to_owned(), |sl| sl.as_str().to_owned());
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
            text("Group & custom icon mutations require direct local unlock (disabled in Remote / Daemon mode).")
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
                        .disabled(!has_local || s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.move_selected_group_to_root())
                        .build(k),
                )
                .child(
                    Button::new("Trash Group")
                        .variant(ButtonVariant::Danger)
                        .disabled(!has_local || s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| {
                            if let (Some(vault_id), Some(folder_id)) = (
                                s.backend.selected_vault_id(),
                                s.backend.selected_folder_id(),
                            ) {
                                let label = s.backend.folder_display_path(folder_id);
                                let expected_row_version = s
                                    .backend
                                    .folders()
                                    .iter()
                                    .find(|f| f.id == folder_id)
                                    .map_or(0, |f| f.row_version);
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::TrashGroup {
                                        vault_id,
                                        folder_id,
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
                        .disabled(!has_local || s.backend.selected_folder_id().is_none())
                        .on_press(|s: &mut DesktopApp| s.rename_selected_group())
                        .build(k),
                ),
        )
        .child(Divider::horizontal().build(k))
        .child(
            text("Built-in 16 Icon Selector")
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
                    TextInput::new(&s.custom_icon_slug_edit)
                        .label("Slug (optional)")
                        .placeholder("slug (optional)")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.custom_icon_slug_edit)
                        .build(k)
                        .key("custom-icon-slug-input"),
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
        MergeStrategy::KeepBoth => "KeepBoth",
        MergeStrategy::PreferNewer => "PreferNewer",
        MergeStrategy::PreferLocal => "PreferLocal",
        MergeStrategy::PreferIncoming => "PreferIncoming",
    }
}

pub(crate) fn build_import_export_merge_panel(
    s: &DesktopApp,
    k: &Kit,
    overlays: &mut Vec<El>,
) -> El {
    let c = &k.c;
    let fips = s.backend.has_active_fips_session();
    let strategies = ["KeepBoth", "PreferNewer", "PreferLocal", "PreferIncoming"];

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
                if !s.backend.is_fips_mode() {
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
                                "PreferNewer" => MergeStrategy::PreferNewer,
                                "PreferLocal" => MergeStrategy::PreferLocal,
                                "PreferIncoming" => MergeStrategy::PreferIncoming,
                                _ => MergeStrategy::KeepBoth,
                            };
                            s.open_dropdown = OpenDropdown::None;
                        })
                        .build(k, overlays),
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
                if !s.backend.is_fips_mode() {
                    s.age_import_mode_idx = idx;
                }
            })
            .build(k)
            .disabled(fips),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.age_import_path_edit)
                        .label("Archive Path")
                        .disabled(fips)
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.age_import_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.age_import_vault_slug_edit)
                        .label("Target Vault Slug")
                        .disabled(fips)
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.age_import_vault_slug_edit)
                        .build(k),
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
            row()
                .w_full()
                .gap(8.0)
                .child(
                    TextInput::new(&s.merge_vgdb_path_edit)
                        .label("Source .vgdb Path")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.merge_vgdb_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    TextInput::new(&s.merge_vault_slug_edit)
                        .label("Vault Slug")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.merge_vault_slug_edit)
                        .build(k),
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
                    &rep.folders_created.to_string(),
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
                    Checkbox::new(s.policy_include_subfolders)
                        .label("Include Subfolders")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.policy_include_subfolders = !s.policy_include_subfolders;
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
                            .on_press(move |s: &mut DesktopApp| s.revoke_agent_policy(pid, prv))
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
                        .on_press(move |s: &mut DesktopApp| s.revoke_agent_token(tid, trv))
                        .build(k)
                }),
        );
    }

    panel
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
                    "1-File VACUUM INTO Backup Path"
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
                "Backup (VACUUM INTO)"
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
                        .build(k, overlays),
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
                            .on_press(move |s: &mut DesktopApp| s.revoke_api_key(kid))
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
                    .map(|m| format!("{} [{}]", m.email, m.roles.join(",")))
                    .collect::<Vec<_>>()
                    .join("; "),
            ));
    }

    if !s.backend.remote_audit().is_empty() {
        let mut audit_col = col()
            .w_full()
            .padding(10.0)
            .gap(4.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(text("Audit Log").font(k.ty.ui_medium).color(c.text_base));
        for entry in s.backend.remote_audit().iter().take(10) {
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
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .create_vault(&slug, &name, desc.as_deref(), kind),
        ) {
            Ok(v) => {
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(format!("Vault '{}' ready.", v.name));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn create_group(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let name = self.group_name_edit.text.trim().to_owned();
        let notes = self.group_notes_edit.text.trim().to_owned();
        let parent_id = self.backend.selected_folder_id();
        let icon = self.group_selected_icon.clone();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.create_group(
            vault_id,
            parent_id,
            &name,
            Some(&icon),
            (!notes.is_empty()).then_some(notes.as_str()),
        )) {
            Ok(f) => self.set_info(format!(
                "Group '{}' created.",
                f.name.as_deref().unwrap_or("group")
            )),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn rename_selected_group(&mut self) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.set_error("Select a group in the sidebar first.");
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let new_name = self.group_rename_edit.text.trim().to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .rename_group(vault_id, folder_id, &new_name, rv),
        ) {
            Ok(_) => self.set_info("Group renamed (paths cascaded)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn move_selected_group_to_root(&mut self) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.set_error("Select a group first.");
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.move_group(vault_id, folder_id, None, rv)) {
            Ok(()) => self.set_info("Group moved to root (paths cascaded)."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn set_selected_group_icon(&mut self, icon_id: &str) {
        let (Some(vault_id), Some(folder_id)) = (
            self.backend.selected_vault_id(),
            self.backend.selected_folder_id(),
        ) else {
            self.group_selected_icon = icon_id.to_owned();
            return;
        };
        let Some(rv) = self
            .backend
            .folders()
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.row_version)
        else {
            return;
        };
        self.group_selected_icon = icon_id.to_owned();
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .set_group_icon(vault_id, folder_id, Some(icon_id), rv),
        ) {
            Ok(()) => self.set_info("Group icon updated."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn import_custom_icon(&mut self) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let path = PathBuf::from(self.custom_icon_path_edit.text.trim());
        let slug_raw = self.custom_icon_slug_edit.text.trim().to_owned();
        let slug = (!slug_raw.is_empty()).then_some(slug_raw);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .import_custom_icon_file(vault_id, slug.as_deref(), &path),
        ) {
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
        } else if !self.editor.secret_value_edit.text.is_empty() {
            SecretBytes::from_slice(self.editor.secret_value_edit.text.as_bytes())
        } else if !self.editor.login_password_edit.text.is_empty() {
            SecretBytes::from_slice(self.editor.login_password_edit.text.as_bytes())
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

    /// Populate the active `Secret`/`Login` editor draft with the current generated secret
    /// without clearing other draft fields, or open a new `Secret` draft if not editing.
    pub fn fill_generated_into_entry_form(&mut self) {
        let Some(generated) = self.backend.generated_secret() else {
            return;
        };
        let cloned = generated.value.clone();
        if matches!(
            self.pane,
            RightPaneView::NewEntry | RightPaneView::NewVersion
        ) {
            match self.editor.kind {
                VaultSecretKind::Login => {
                    self.editor
                        .login_password_edit
                        .replace_text(cloned.as_str());
                    self.set_info(
                        "Filled generated password into active Login draft without clearing other fields.",
                    );
                    return;
                }
                VaultSecretKind::Secret => {
                    if self.editor.secret_is_kv {
                        if let Some(first) = self.editor.secret_kv_fields.first_mut() {
                            first.value.replace_text(cloned.as_str());
                        } else {
                            self.editor.secret_is_kv = false;
                            self.editor.secret_value_edit.replace_text(cloned.as_str());
                        }
                    } else {
                        self.editor.secret_value_edit.replace_text(cloned.as_str());
                    }
                    self.set_info(
                        "Filled generated secret into active Secret draft without clearing other fields.",
                    );
                    return;
                }
                _ if !self.editor.is_dirty() => {}
                _ => {
                    self.set_error(
                        "Save or discard your active non-Secret/Login draft before creating a new Secret.",
                    );
                    return;
                }
            }
        }
        self.open_create_editor(VaultSecretKind::Secret);
        self.editor.secret_value_edit.replace_text(cloned.as_str());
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
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };

        let target = match self.age_export_mode_idx {
            0 => AgeExportTarget::X25519Recipients(vec![recipient]),
            1 => AgeExportTarget::SshRecipients(vec![recipient]),
            _ => AgeExportTarget::Passphrase(pw),
        };
        let armored = self.age_export_armored;
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .export_vault_age(vault_id, &out_path, &target, armored),
        ) {
            Ok(()) => self.set_info(format!("Exported vault to {}", out_path.display())),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn run_age_import(&mut self) {
        let archive_path = PathBuf::from(self.age_import_path_edit.text.trim());
        let vault_slug = self.age_import_vault_slug_edit.text.trim().to_owned();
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
        match rt.block_on(self.backend.import_vault_age(
            &vault_slug,
            &archive_path,
            &identity,
            strategy,
        )) {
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
        let vault_slug = self.merge_vault_slug_edit.text.trim().to_owned();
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
            &vault_slug,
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
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let name = self.policy_name_edit.text.trim().to_owned();
        let effect = if self.policy_effect_is_deny {
            GrantEffect::Deny
        } else {
            GrantEffect::Allow
        };
        let folder_id = if self.policy_scope_selected_group {
            self.backend.selected_folder_id()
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
            vault_id,
            &name,
            None,
            effect,
            folder_id,
            self.policy_include_subfolders,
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
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .revoke_agent_policy(vault_id, policy_id, expected_rv),
        ) {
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
        let Some(vault_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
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
        match rt.block_on(self.backend.issue_agent_token(
            vault_id,
            &label,
            &policy_ids,
            None,
            max_uses,
        )) {
            Ok(_) => self.set_info("Minted show-once vgc_* agent token."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_agent_token(&mut self, token_id: Id, expected_rv: u64) {
        let Some(vault_id) = self.backend.selected_vault_id() else {
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(
            self.backend
                .revoke_agent_token(vault_id, token_id, expected_rv),
        ) {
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
                format!("VACUUM INTO backup written to {}", dest.display())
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
        let Some(local_id) = self.backend.selected_vault_id() else {
            self.set_error("Select a local vault first.");
            return;
        };
        let Some(remote_id) = self
            .selected_sync_remote_vault_id
            .or_else(|| self.backend.remote_vaults().first().map(|v| v.id))
        else {
            self.set_error("Connect to a remote server and select a target remote vault.");
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.sync_vault_with_remote(local_id, remote_id)) {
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
            Ok(()) => self.set_info("Connected to remote vaelguard-server."),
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
            Ok(status) => self.set_info(format!(
                "Server status: {}",
                if status.locked { "Locked" } else { "Unlocked" }
            )),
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
