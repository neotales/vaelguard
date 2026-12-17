//! Slim top header bar (`vaelguard`, mode switch, status/DB/FIPS badges, compact Tools menu,
//! Theme selector, and Lock/Unlock).

use super::controls::{Button, inset_well};
use rune::{El, Tx, el, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, ControlSize, Kit, Menu, MenuItem, Placement,
    SegmentedControl, Select, SelectAppearance, glyphs,
};

use crate::backend::BackendMode;
use crate::state::{ActiveModal, DesktopApp, ImportModalKind, OpenDropdown, RightPaneView};
use crate::theme::ThemePreset;
use crate::ui::heading_style;

/// Start of a Unicode tag-character run. Invisible to text and assistive tech,
/// so the option string can carry a stable index without changing the spoken name.
const VAULT_INDEX_MARK: char = '\u{E0001}';
const VAULT_INDEX_CANCEL: char = '\u{E007F}';

fn vault_choice_label(name: &str, slug: &str, ambiguous: bool) -> String {
    if ambiguous {
        format!("{name} ({slug})")
    } else {
        name.to_owned()
    }
}

/// Option identity is the stable index, not the display label. Select reports
/// the option string, so the index rides in default-ignorable tag characters.
fn vault_choice_token(idx: usize, label: &str) -> String {
    let mut out = label.to_owned();
    out.push(VAULT_INDEX_MARK);
    for b in idx.to_string().bytes() {
        if let Some(tag) = char::from_u32(0xE0000 + u32::from(b)) {
            out.push(tag);
        }
    }
    out.push(VAULT_INDEX_CANCEL);
    out
}

fn vault_choice_index(value: &str) -> Option<usize> {
    let start = value.rfind(VAULT_INDEX_MARK)?;
    let tags = value[start + VAULT_INDEX_MARK.len_utf8()..].chars();
    let mut digits = String::new();
    for ch in tags {
        if ch == VAULT_INDEX_CANCEL {
            break;
        }
        let ascii = u32::from(ch).checked_sub(0xE0000)?;
        if !(0x30..=0x39).contains(&ascii) {
            return None;
        }
        digits.push(char::from_u32(ascii)?);
    }
    digits.parse().ok()
}

fn vault_control(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let c = &k.c;
    if s.backend.mode() != BackendMode::Remote {
        let vault_label = s
            .backend
            .selected_vault()
            .map(|v| v.name.clone())
            .unwrap_or_else(|| "Local vault".to_owned());
        return row()
            .key("active-vault-badge")
            .role("status")
            .label(vault_label.clone())
            // Never put the local database path in AccessKit help.
            .help("Local vault")
            .center_y()
            .px(6.0)
            .max_w(180.0)
            .shrink()
            .child(
                text(vault_label)
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .truncate()
                    .shrink()
                    .min_w(0.0)
                    .a11y_hidden(),
            );
    }

    let vaults = s.backend.vaults();
    let names: Vec<&str> = vaults.iter().map(|v| v.name.as_str()).collect();
    // Parallel to the option list. Dispatch is by index, never by label text,
    // so two vaults with the same name cannot collapse onto the first match.
    let choices: Vec<vaelguard_core::Id> = vaults.iter().map(|v| v.id).collect();
    let labels: Vec<String> = vaults
        .iter()
        .enumerate()
        .map(|(idx, v)| {
            let ambiguous = names.iter().filter(|n| **n == v.name.as_str()).count() > 1;
            vault_choice_token(idx, &vault_choice_label(&v.name, &v.slug, ambiguous))
        })
        .collect();
    let refs: Vec<&str> = labels.iter().map(String::as_str).collect();
    let current = s.backend.selected_vault().and_then(|active| {
        choices
            .iter()
            .position(|id| *id == active.id)
            .map(|idx| labels[idx].clone())
    });
    let selector = Select::new("vault-selector", &refs)
        .label("Active vault")
        .placeholder("No vault")
        .current(current.as_deref())
        .appearance(SelectAppearance::Field)
        .width(168.0)
        .disabled(!s.backend.is_remote_connected() && s.backend.vaults().is_empty())
        .open(s.open_dropdown == OpenDropdown::VaultSelect)
        .on_toggle(|s: &mut DesktopApp| {
            s.open_dropdown = if s.open_dropdown == OpenDropdown::VaultSelect {
                OpenDropdown::None
            } else {
                OpenDropdown::VaultSelect
            };
        })
        .on_close(|s: &mut DesktopApp| {
            if s.open_dropdown == OpenDropdown::VaultSelect {
                s.open_dropdown = OpenDropdown::None;
            }
        })
        .on_choose(move |s: &mut DesktopApp, value: &str, _| {
            s.open_dropdown = OpenDropdown::None;
            let Some(idx) = vault_choice_index(value) else {
                return;
            };
            if let Some(id) = choices.get(idx).copied() {
                s.select_vault(id);
            }
        })
        .build(&inset_well(k), overlays);

    // Manage Vaults is a sibling control, not a select option, so a vault
    // literally named "Manage Vaults…" stays reachable.
    row().center_y().gap(6.0).shrink().child(selector).child(
        Button::new("Manage")
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Large)
            .on_press(|s: &mut DesktopApp| s.switch_pane(RightPaneView::NewVault))
            .build(k)
            .key("manage-vaults-btn")
            .label("Manage Vaults"),
    )
}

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
        .control_size(ControlSize::Large)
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
        .item(
            MenuItem::new("Create Passkey Login…")
                .key("header-passkey-btn")
                .disabled(!s.backend.is_active_ready())
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.passkey_modal = crate::state::PasskeyModalState::default();
                    s.active_modal = ActiveModal::CreatePasskey;
                }),
        )
        .item(
            MenuItem::new("Redeem Share Link…")
                .key("header-redeem-share-btn")
                .disabled(s.backend.mode() != BackendMode::Remote || !s.backend.is_active_ready())
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.member_share_modal.wipe_secrets();
                    s.active_modal = ActiveModal::MemberShareRedeem;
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
            MenuItem::new("Import / Export (KeePass, age, .vgdb)")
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
            MenuItem::new("Backup, Sync & SSH Agent")
                .key("backup-sync-btn")
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::BackupAndSync);
                }),
        )
        .separator()
        .item(
            MenuItem::new("Local Unlock & Slots")
                .key("local-slots-btn")
                .disabled(s.backend.mode() != BackendMode::Local)
                .on_select(|s: &mut DesktopApp| {
                    s.open_dropdown = OpenDropdown::None;
                    s.switch_pane(RightPaneView::LocalUnlock);
                }),
        )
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
        .build(&inset_well(k), overlays);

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
            .variant(ButtonVariant::Outline)
            .control_size(ControlSize::Large)
            .shortcut("ctrl+l")
            .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| s.lock_all(tx))
            .build(k)
            .key("lock-toggle-btn")
    } else {
        Button::new("Unlock")
            .icon(&glyphs::LOCK)
            .variant(ButtonVariant::Contrast)
            .control_size(ControlSize::Large)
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
        .fill(c.layer_01)
        .child(
            text("vaelguard")
                .key("app-title")
                .role("heading")
                .level(1)
                .font(heading_style())
                .color(c.text_base),
        )
        .child(mode_switch);
    let _ = status_variant;
    if status_label.ends_with("Locked") || status_label == "Disconnected" {
        bar = bar.child(
            Badge::new(status_label)
                .variant(BadgeVariant::Neutral)
                .build(k)
                .key("status-badge"),
        );
    }

    bar = bar.child(vault_control(s, k, overlays));
    if let Some(ref busy) = s.bg_busy_label {
        bar = bar.child(
            Badge::new(busy.as_str())
                .variant(BadgeVariant::Accent)
                .build(k)
                .key("bg-busy-badge"),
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
