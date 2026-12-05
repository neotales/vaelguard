//! Slim top header bar (`vaelguard`, mode switch, status/DB/FIPS badges, compact Tools menu,
//! Theme selector, and Lock/Unlock).

use rune::{El, TextStyle, Tx, el, row, text};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Kit, Menu, MenuItem, Placement,
    SegmentedControl, Select, SelectAppearance, glyphs,
};

use crate::backend::BackendMode;
use crate::state::{DesktopApp, ImportModalKind, OpenDropdown, RightPaneView};
use crate::theme::ThemePreset;
use crate::ui::heading_style;

pub(crate) fn build_header(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    let mode_idx = match s.backend.mode() {
        BackendMode::Local => 0,
        BackendMode::Remote => 1,
    };

    let (status_label, status_variant) = match s.backend.mode() {
        BackendMode::Local => {
            if s.backend.is_daemon_unlocked() {
                ("Daemon Unlocked", BadgeVariant::Accent)
            } else if s.backend.is_local_unlocked() {
                ("Local Unlocked", BadgeVariant::Accent)
            } else {
                ("Local Locked", BadgeVariant::Neutral)
            }
        }
        BackendMode::Remote => match s.backend.remote_status() {
            Some(st) if st.locked => ("Remote Locked", BadgeVariant::Neutral),
            Some(_) => ("Remote Unlocked", BadgeVariant::Accent),
            None => ("Disconnected", BadgeVariant::Subtle),
        },
    };

    let mode_switch = SegmentedControl::new(&["Local", "Remote"], Some(mode_idx))
        .label("Backend mode")
        .fit()
        .as_tabs()
        .on_pick(|s: &mut DesktopApp, idx, _| {
            s.switch_mode(if idx == 0 {
                BackendMode::Local
            } else {
                BackendMode::Remote
            });
        })
        .build(k)
        .key("mode-switcher");

    let tools_trigger = Button::new("Tools")
        .icon(&glyphs::CHEVRON_DOWN)
        .variant(ButtonVariant::Outline)
        .control_size(ControlSize::Small)
        .on_press(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::ToolsMenu {
                OpenDropdown::None
            } else {
                OpenDropdown::ToolsMenu
            };
        })
        .build(k)
        .key("tools-menu-btn");

    let tools_menu = Menu::new("tools-menu")
        .label("Workspace tools")
        .trigger(tools_trigger)
        .open(s.open_dropdown == OpenDropdown::ToolsMenu)
        .min_width(220.0)
        .placement(Placement::BottomEnd)
        .on_close(|s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::ToolsMenu {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .item(
            MenuItem::new("Password Generator")
                .key("generator-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::Generator);
                }),
        )
        .item(
            MenuItem::new("Generate Key…")
                .key("header-keygen-btn")
                .disabled(!s.backend.is_active_ready())
                .on_select(|s: &mut DesktopApp| {
                    s.open_keygen_modal(false);
                }),
        )
        .item(
            MenuItem::new("Import Key / Cert / PFX…")
                .key("header-import-btn")
                .disabled(!s.backend.has_direct_local_client())
                .on_select(|s: &mut DesktopApp| {
                    s.open_import_modal(ImportModalKind::CertificateOrPfx);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Groups & Custom Icons")
                .key("groups-icons-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::GroupsAndIcons);
                }),
        )
        .item(
            MenuItem::new("age & .vgdb Merge")
                .key("import-export-merge-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::ImportExportMerge);
                }),
        )
        .item(
            MenuItem::new("Agent Policies & Tokens")
                .key("agent-policies-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::AgentPolicies);
                }),
        )
        .item(
            MenuItem::new("Backup & Cloud Sync")
                .key("backup-sync-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::BackupAndSync);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Remote Server & Admin")
                .key("remote-admin-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::RemoteAdmin);
                }),
        )
        .item(
            MenuItem::new("Custom Theme JSON")
                .key("custom-theme-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::CustomTheme);
                }),
        )
        .build(k, overlays);

    let theme_select = Select::new("theme-selector", &ThemePreset::LABELS)
        .label("Theme preset")
        .current(Some(s.theme.active_label()))
        .appearance(SelectAppearance::Field)
        .width(142.0)
        .open(s.open_dropdown == OpenDropdown::ThemeSelect)
        .on_toggle(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::ThemeSelect {
                OpenDropdown::None
            } else {
                OpenDropdown::ThemeSelect
            };
        })
        .on_close(|s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::ThemeSelect {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .on_choose(|s: &mut DesktopApp, val: &str, _| {
            if let Some(preset) = ThemePreset::from_label(val) {
                s.theme.set_preset(preset);
            }
            s.open_dropdown = OpenDropdown::None;
        })
        .build(k, overlays);

    let can_lock = s.backend.is_local_unlocked()
        || s.backend.is_remote_connected()
        || s.backend.revealed().is_some()
        || s.backend.generated_secret().is_some()
        || s.backend.totp_code().is_some()
        || s.backend.hotp_code().is_some()
        || s.backend.last_issued_agent_token().is_some();

    let lock_btn = if can_lock {
        Button::new("Lock")
            .icon(&glyphs::LOCK)
            .variant(ButtonVariant::Danger)
            .control_size(ControlSize::Small)
            .shortcut("ctrl+l")
            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.lock_all(tx))
            .build(k)
            .key("lock-toggle-btn")
    } else {
        Button::new("Unlock")
            .icon(&glyphs::LOCK)
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Small)
            .on_press(|s: &mut DesktopApp| {
                let target = match s.backend.mode() {
                    BackendMode::Local => RightPaneView::LocalUnlock,
                    BackendMode::Remote => RightPaneView::RemoteAdmin,
                };
                s.switch_pane(target);
            })
            .build(k)
            .key("lock-toggle-btn")
    };

    let mut bar = row()
        .key("header-bar")
        .role("toolbar")
        .label("Vaelguard Toolbar")
        .w_full()
        .h(50.0)
        .px(14.0)
        .gap(8.0)
        .center_y()
        .fill(c.bg_base)
        .child(
            text("vaelguard")
                .key("app-title")
                .role("heading")
                .level(1)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(mode_switch)
        .child(
            Badge::new(status_label)
                .variant(status_variant)
                .build(k)
                .key("status-badge"),
        );

    if let Some(vault) = s.backend.selected_vault() {
        let vault_label = format!("Vault: {}", vault.name);
        bar = bar.child(
            row()
                .key("active-vault-badge")
                .role("status")
                .label(vault_label.clone())
                .center()
                .gap(4.0)
                .h(16.0)
                .px(4.0)
                .radius(2.0)
                .fill(c.layer_03)
                .max_w(180.0)
                .shrink()
                .child(
                    text(vault_label)
                        .font(TextStyle {
                            line_height: 11.0,
                            ..k.ty.small_medium
                        })
                        .color(c.text_muted)
                        .truncate()
                        .shrink()
                        .min_w(0.0)
                        .a11y_hidden(),
                ),
        );
    }
    if let Some(ref busy) = s.bg_busy_label {
        bar = bar.child(
            Badge::new(busy.as_str())
                .variant(BadgeVariant::Accent)
                .build(k)
                .key("bg-busy-badge"),
        );
    }
    if s.backend.is_vgdb1_container() {
        bar = bar.child(
            Badge::new("VGDB1")
                .variant(BadgeVariant::Neutral)
                .build(k)
                .key("vgdb1-badge"),
        );
    }
    if s.backend.has_active_fips_session() {
        bar = bar.child(
            Badge::new("FIPS")
                .variant(BadgeVariant::Accent)
                .build(k)
                .key("fips-badge"),
        );
    } else if s.backend.is_legacy_plaintext_open() {
        bar = bar.child(
            Badge::new("Legacy SQLite")
                .variant(BadgeVariant::Subtle)
                .build(k)
                .key("legacy-sqlite-badge"),
        );
    }

    bar.child(el().grow(1.0).a11y_hidden())
        .child(tools_menu)
        .child(theme_select)
        .child(lock_btn)
}
