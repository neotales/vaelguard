//! Local-first multi-`.vgdb`, shared `vaelguard-daemon`, and multi-factor unlock/init panel.

use std::path::PathBuf;
use std::sync::Arc;

use crate::ui::controls::{Button, TextInput};
use rune::{El, ScrollSpec, Tx, col, row, text};
use rune_kit::{
    Badge, BadgeVariant, ButtonVariant, Checkbox, ControlSize, Field, Kit, SegmentedControl,
};
use vaelguard_client::{
    ClientError, InitVgdbOptions, LocalVaultClient, ProviderUnlockInputs, VgdbContainerMode,
    unlock_with_required_providers_with_options,
};
use vaelguard_core::{Id, SecretBytes};
use vaelguard_seal::{LocalFactorInput, LocalPasswordParams};

use crate::state::{
    ActiveModal, BgTaskCompletion, BgTaskOutcome, DesktopApp, DestructiveAction, PendingEditorNav,
    RightPaneView,
};
use crate::ui::{heading_style, parse_hex_32};

fn build_db_profiles_section(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let mut section = col().key("db-profiles-list").w_full().gap(4.0);
    for (alias, profile) in s.backend.db_profiles() {
        let active = s.backend.active_db_alias() == Some(alias.as_str());
        let alias_owned = alias.clone();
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
                            text(alias.as_str())
                                .font(k.ty.small_medium)
                                .color(c.text_base)
                                .truncate()
                                .a11y_hidden(),
                        )
                        .child(
                            text(profile.path.display().to_string())
                                .font(k.ty.small.mono())
                                .color(c.text_muted)
                                .truncate()
                                .a11y_hidden(),
                        ),
                )
                .child(
                    Button::new(if active { "Active" } else { "Switch" })
                        .variant(if active {
                            ButtonVariant::Contrast
                        } else {
                            ButtonVariant::Outline
                        })
                        .control_size(ControlSize::Small)
                        .disabled(active)
                        .on_press(move |s: &mut DesktopApp| s.switch_db_profile(&alias_owned))
                        .build(k)
                        .key(format!("switch-db-profile-{alias}")),
                ),
        );
    }
    section
}

pub(crate) fn build_local_unlock_panel(s: &DesktopApp, k: &Kit) -> El {
    let c = &k.c;
    let yk_slot_idx = usize::from(s.local_yubikey_slot == 2);
    let fips_strict = s.local_fips_mode || s.local_require_fips_unlock || s.backend.is_fips_mode();
    let container_label = s.backend.detected_container().map(|probe| {
        if probe.fips_mode {
            "Detected Container: VGDB1 (FIPS)"
        } else if probe.is_vgdb1 {
            "Detected Container: VGDB1"
        } else {
            "Detected Container: Legacy Plaintext SQLite"
        }
    });

    let mut panel = col()
        .key("local-unlock-panel")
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
            text("Local Vault Unlock")
                .role("heading")
                .level(2)
                .font(heading_style())
                .color(c.text_base),
        );

    if let Some(lbl) = container_label {
        panel = panel.child(
            Badge::new(lbl)
                .variant(
                    if s.backend.detected_container().is_some_and(|p| p.fips_mode) {
                        BadgeVariant::Accent
                    } else {
                        BadgeVariant::Neutral
                    },
                )
                .build(k)
                .key("detected-container-badge"),
        );
    }

    panel = panel
        .child(
            col()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            text("Shared Local Daemon (vaelguard-daemon)")
                                .font(k.ty.ui_medium)
                                .color(c.text_base)
                                .grow(1.0),
                        )
                        .child(
                            Badge::new(if s.backend.is_daemon_connected() {
                                "Connected"
                            } else {
                                "Direct Mode"
                            })
                            .variant(if s.backend.is_daemon_connected() {
                                BadgeVariant::Accent
                            } else {
                                BadgeVariant::Neutral
                            })
                            .build(k),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .center_y()
                        .child(
                            Checkbox::new(s.backend.use_daemon())
                                .label("Use Shared Daemon")
                                .on_toggle(|s: &mut DesktopApp| {
                                    let next = !s.backend.use_daemon();
                                    s.backend.set_use_daemon(next);
                                })
                                .build(k)
                                .key("use-daemon-checkbox"),
                        )
                        .child(
                            TextInput::new(&s.daemon_runtime_dir_edit)
                                .label("Daemon Runtime Dir (optional)")
                                .placeholder("Default $XDG_RUNTIME_DIR/vaelguard")
                                .width(None)
                                .on_edit(|s: &mut DesktopApp| &mut s.daemon_runtime_dir_edit)
                                .build(k)
                                .grow(1.0)
                                .shrink(),
                        )
                        .child(
                            Button::new("Connect Daemon")
                                .variant(ButtonVariant::Outline)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut DesktopApp| s.connect_daemon())
                                .build(k)
                                .key("connect-daemon-btn"),
                        )
                        .child(
                            Button::new("Disconnect")
                                .variant(ButtonVariant::GhostMuted)
                                .control_size(ControlSize::Small)
                                .disabled(!s.backend.is_daemon_connected())
                                .on_press_tx(|s: &mut DesktopApp, tx: &mut Tx| {
                                    s.disconnect_daemon(Some(tx));
                                })
                                .build(k)
                                .key("disconnect-daemon-btn"),
                        ),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.db_alias_edit)
                        .label("Profile Alias")
                        .placeholder("personal")
                        .width(Some(140.0))
                        .on_edit(|s: &mut DesktopApp| &mut s.db_alias_edit)
                        .build(k),
                )
                .child(
                    TextInput::new(&s.local_db_path_edit)
                        .label(".vgdb Path")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_db_path_edit)
                        .build(k)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Attach Profile")
                        .variant(ButtonVariant::Outline)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut DesktopApp| s.attach_db_profile())
                        .build(k)
                        .key("attach-vgdb-btn"),
                ),
        )
        .child(build_db_profiles_section(s, k))
        .child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(
                    Checkbox::new(s.local_fips_mode)
                        .label("FIPS Mode (AES-256-CTR + HMAC-SHA256 / PBKDF2)")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.local_fips_mode = !s.local_fips_mode;
                            if s.local_fips_mode {
                                s.local_use_yubikey = false;
                                s.local_litestream_managed = false;
                            }
                        })
                        .build(k)
                        .key("fips-mode-checkbox"),
                )
                .child(
                    Checkbox::new(s.local_require_fips_unlock)
                        .label("Require FIPS-Strict Unlock")
                        .on_toggle(|s: &mut DesktopApp| {
                            s.local_require_fips_unlock = !s.local_require_fips_unlock;
                            if s.local_require_fips_unlock {
                                s.local_use_yubikey = false;
                            }
                        })
                        .build(k)
                        .key("require-fips-unlock-checkbox"),
                ),
        )
        .child(
            Field::new()
                .label("Unlock Slot Label")
                .control(
                    TextInput::new(&s.local_slot_label_edit)
                        .label("Unlock Slot Label")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_slot_label_edit)
                        .build(k),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label(if s.local_fips_mode {
                    "Master Passphrase (PBKDF2-HMAC-SHA256, >= 600,000)"
                } else {
                    "Master Passphrase (Argon2id)"
                })
                .control(
                    TextInput::new(&s.local_passphrase_edit)
                        .label("Master Passphrase")
                        .placeholder("At least 12 characters for init")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_passphrase_edit)
                        .build(k)
                        .key("local-passphrase-input"),
                )
                .build(k),
        )
        .child(
            Field::new()
                .label(if s.local_fips_mode {
                    "Optional Keyfile Path (SHA-256 in FIPS mode)"
                } else {
                    "Optional Keyfile Path (2FA AND-Factor)"
                })
                .control(
                    TextInput::new(&s.local_keyfile_path_edit)
                        .label("Optional Keyfile Path")
                        .placeholder("/path/to/keyfile.bin")
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_keyfile_path_edit)
                        .build(k),
                )
                .build(k),
        )
        .child({
            let mut hw_box = col()
                .w_full()
                .padding(10.0)
                .gap(8.0)
                .radius(k.radius.md)
                .fill(c.layer_01)
                .border(1.0, c.border_base)
                .child(
                    text("Hardware & OS Keyring Factors")
                        .font(k.ty.ui_medium)
                        .color(c.text_base),
                )
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            Checkbox::new(s.local_use_os_keyring)
                                .label("OS Keyring Factor")
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.local_use_os_keyring = !s.local_use_os_keyring;
                                })
                                .build(k)
                                .key("os-keyring-checkbox"),
                        )
                        .child(
                            Checkbox::new(s.local_cache_pw_keyring)
                                .label("Cache Password in Keyring (anti-collapse guarded)")
                                .on_toggle(|s: &mut DesktopApp| {
                                    s.local_cache_pw_keyring = !s.local_cache_pw_keyring;
                                })
                                .build(k)
                                .key("cache-pw-keyring-checkbox"),
                        ),
                )
                .child(
                    row()
                        .w_full()
                        .gap(12.0)
                        .center_y()
                        .flex_wrap()
                        .child(
                            Checkbox::new(s.local_use_yubikey && !fips_strict)
                                .label("YubiKey Challenge-Response")
                                .disabled(fips_strict)
                                .on_toggle(|s: &mut DesktopApp| {
                                    if !(s.local_fips_mode
                                        || s.local_require_fips_unlock
                                        || s.backend.is_fips_mode())
                                    {
                                        s.local_use_yubikey = !s.local_use_yubikey;
                                    }
                                })
                                .build(k)
                                .key("yubikey-checkbox"),
                        )
                        .child(
                            SegmentedControl::new(&["Slot 1", "Slot 2"], Some(yk_slot_idx))
                                .label("YubiKey slot")
                                .fit()
                                .on_pick(|s: &mut DesktopApp, idx, _| {
                                    if !(s.local_fips_mode
                                        || s.local_require_fips_unlock
                                        || s.backend.is_fips_mode())
                                    {
                                        s.local_yubikey_slot = if idx == 1 { 2 } else { 1 };
                                    }
                                })
                                .build(k)
                                .disabled(fips_strict)
                                .key("yubikey-slot-select"),
                        ),
                );
            if fips_strict {
                hw_box = hw_box.child(
                    text("YubiKey (HMAC-SHA1) disabled in FIPS mode")
                        .font(k.ty.small)
                        .color(c.text_muted)
                        .key("yubikey-fips-disabled-notice"),
                );
            }
            hw_box.child(
                row()
                    .w_full()
                    .gap(10.0)
                    .center_y()
                    .child(
                        Checkbox::new(s.local_use_fido2)
                            .label("FIDO2 PRF")
                            .on_toggle(|s: &mut DesktopApp| s.local_use_fido2 = !s.local_use_fido2)
                            .build(k)
                            .key("fido2-prf-checkbox"),
                    )
                    .child(
                        TextInput::new(&s.local_fido2_cred_hex_edit)
                            .label("FIDO2 Credential ID (optional hex)")
                            .width(None)
                            .on_edit(|s: &mut DesktopApp| &mut s.local_fido2_cred_hex_edit)
                            .build(k)
                            .grow(1.0)
                            .shrink(),
                    ),
            )
        })
        .child(
            Field::new()
                .label("Optional 32-Byte Recovery Key (64 Hex Chars)")
                .control(
                    TextInput::new(&s.local_recovery_hex_edit)
                        .label("Recovery Key Hex")
                        .placeholder("64 hex characters")
                        .secure()
                        .width(None)
                        .on_edit(|s: &mut DesktopApp| &mut s.local_recovery_hex_edit)
                        .build(k)
                        .key("local-recovery-input"),
                )
                .build(k),
        )
        .child(
            row()
                .gap(8.0)
                .flex_wrap()
                .child(
                    Button::new("Unlock Local Vault")
                        .variant(ButtonVariant::Contrast)
                        .disabled(s.bg_busy_label.is_some())
                        .on_press(|s: &mut DesktopApp| s.init_or_unlock_local(false))
                        .build(k)
                        .key("unlock-local-btn"),
                )
                .child(
                    Button::new("Initialize .vgdb (default vault)")
                        .variant(ButtonVariant::Outline)
                        .disabled(s.bg_busy_label.is_some())
                        .on_press(|s: &mut DesktopApp| s.init_or_unlock_local(true))
                        .build(k)
                        .key("init-local-btn"),
                )
                .child(
                    Button::new("Add Recovery Slot")
                        .variant(ButtonVariant::Outline)
                        .disabled(!s.backend.has_direct_local_client())
                        .on_press(|s: &mut DesktopApp| s.add_recovery_slot())
                        .build(k)
                        .key("add-recovery-btn"),
                ),
        );

    if s.backend.is_legacy_plaintext_open() {
        let mut upgrade_card = col()
            .key("legacy-upgrade-card")
            .w_full()
            .padding(12.0)
            .gap(8.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Legacy Plaintext SQLite Database Open — Upgrade to VGDB1")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            )
            .child(
                text("Enter your unlock factor(s) above and seal this database into a whole-file encrypted VGDB1 container.")
                    .font(k.ty.small)
                    .color(c.text_muted),
            );
        if s.local_use_os_keyring || s.local_use_fido2 || s.local_use_yubikey {
            let hw_msg = if s.upgrade_to_fips && s.local_use_yubikey {
                "YubiKey (HMAC-SHA1) cannot be used with Upgrade to FIPS; uncheck YubiKey or upgrade without FIPS."
            } else {
                "Note: Legacy DB sealing uses passphrase, keyfile, or 64-hex recovery key factors above (OS Keyring / FIDO2 / YubiKey checkboxes are not forwarded to seal)."
            };
            upgrade_card = upgrade_card.child(
                text(hw_msg)
                    .font(k.ty.small)
                    .color(c.text_muted)
                    .key("legacy-upgrade-hw-notice"),
            );
        }
        upgrade_card = upgrade_card.child(
            row()
                .gap(12.0)
                .center_y()
                .child(
                    Checkbox::new(s.upgrade_to_fips)
                        .label("Upgrade to FIPS (AES-256-CTR + HMAC-SHA256 / PBKDF2)")
                        .on_toggle(|s: &mut DesktopApp| s.upgrade_to_fips = !s.upgrade_to_fips)
                        .build(k)
                        .key("upgrade-to-fips-checkbox"),
                )
                .child(
                    Button::new("Seal / Upgrade Legacy DB to VGDB1")
                        .variant(ButtonVariant::Contrast)
                        .on_press(|s: &mut DesktopApp| s.seal_legacy_vgdb())
                        .build(k)
                        .key("seal-legacy-vgdb-btn"),
                ),
        );
        panel = panel.child(upgrade_card);
    }

    if !s.backend.unlock_slots().is_empty() {
        let mut slots_box = col()
            .w_full()
            .padding(12.0)
            .gap(6.0)
            .radius(k.radius.md)
            .fill(c.layer_01)
            .border(1.0, c.border_base)
            .child(
                text("Configured Unlock Slots")
                    .font(k.ty.ui_medium)
                    .color(c.text_base),
            );
        for slot in s.backend.unlock_slots() {
            let sid = slot.id;
            let srv = slot.row_version;
            let slot_label = slot.slot_label.clone();
            slots_box = slots_box.child(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} ({})", slot.slot_label, slot.status.as_str()))
                            .font(k.ty.small.mono())
                            .color(c.text_base)
                            .grow(1.0),
                    )
                    .child(
                        Button::new("Revoke")
                            .variant(ButtonVariant::Danger)
                            .control_size(ControlSize::Mini)
                            .on_press(move |s: &mut DesktopApp| {
                                s.active_modal = ActiveModal::ConfirmDestructive(
                                    DestructiveAction::RevokeUnlockSlot {
                                        slot_id: sid,
                                        expected_row_version: srv,
                                        label: slot_label.clone(),
                                    },
                                );
                            })
                            .build(k),
                    ),
            );
        }
        panel = panel.child(slots_box);
    }

    panel
}

impl DesktopApp {
    pub(crate) fn attach_db_profile(&mut self) {
        let alias = self.db_alias_edit.text.trim().to_owned();
        let path = PathBuf::from(self.local_db_path_edit.text.trim());
        let litestream = self.local_litestream_managed;
        match self
            .backend
            .attach_vgdb(&alias, &path, Some("default"), litestream)
        {
            Ok(()) => {
                self.sync_domain_state();
                self.set_info(format!("Attached .vgdb profile '{alias}'."));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn switch_db_profile(&mut self, alias: &str) {
        if self.is_editor_dirty() {
            self.pending_editor_nav = Some(PendingEditorNav::SwitchDbProfile(alias.to_owned()));
            return;
        }
        self.wipe_session_and_caches(None);
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.switch_vgdb_profile(alias)) {
            Ok(path) => {
                self.local_db_path_edit
                    .replace_text(path.display().to_string());
                self.enforce_fips_ui_defaults();
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                if self.backend.is_local_unlocked() {
                    self.pane = RightPaneView::Detail;
                    self.set_info(format!("Switched to active daemon .vgdb '{alias}'."));
                } else {
                    self.pane = RightPaneView::LocalUnlock;
                    self.set_info(format!(
                        "Selected .vgdb '{alias}'; enter factors to unlock."
                    ));
                }
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn connect_daemon(&mut self) {
        self.clear_secret_inputs();
        let dir_str = self.daemon_runtime_dir_edit.text.trim().to_owned();
        let dir = (!dir_str.is_empty()).then(|| PathBuf::from(&dir_str));
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.connect_daemon(dir.as_deref())) {
            Ok(ping) => {
                self.enforce_fips_ui_defaults();
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                if self.backend.is_local_unlocked() {
                    self.pane = RightPaneView::Detail;
                }
                self.set_info(format!(
                    "Connected to vaelguard-daemon ({} unlocked DB(s)).",
                    ping.unlocked_dbs.len()
                ));
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn init_or_unlock_local(&mut self, create_new: bool) {
        if self.bg_busy_label.is_some() {
            return;
        }
        let db_path = PathBuf::from(self.local_db_path_edit.text.trim());
        if db_path.as_os_str().is_empty() {
            self.set_error("SQLite/.vgdb database path is required.");
            return;
        }
        let alias = self.db_alias_edit.text.trim().to_owned();
        let slot_label = self.local_slot_label_edit.text.trim().to_owned();
        let passphrase = (!self.local_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.local_passphrase_edit.text.as_bytes()));
        let keyfile_trimmed = self.local_keyfile_path_edit.text.trim().to_owned();
        let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(&keyfile_trimmed));
        let recovery_key = parse_hex_32(self.local_recovery_hex_edit.text.trim());
        if !self.local_recovery_hex_edit.text.trim().is_empty() && recovery_key.is_none() {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        }
        let use_os_keyring = self.local_use_os_keyring;
        let cache_pw_keyring = self.local_cache_pw_keyring;
        let use_yubikey = self.local_use_yubikey;
        let yubikey_slot = self.local_yubikey_slot;
        let use_fido2 = self.local_use_fido2;
        let fido2_cred_trimmed = self.local_fido2_cred_hex_edit.text.trim().to_owned();
        let fido2_cred_id = if fido2_cred_trimmed.is_empty() {
            None
        } else {
            let Some(bytes) = vaelguard_client::providers::decode_hex_bytes(&fido2_cred_trimmed)
            else {
                self.set_error("FIDO2 credential ID must be valid even-length hex.");
                return;
            };
            Some(bytes)
        };
        let litestream = self.local_litestream_managed;
        let create_fips = self.local_fips_mode;
        let require_fips_unlock = self.local_require_fips_unlock || self.local_fips_mode;
        self.clear_non_editor_secret_inputs();

        if create_new && create_fips && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }
        if !create_new && require_fips_unlock && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }

        let container = if create_fips {
            VgdbContainerMode::Vgdb1Fips
        } else if litestream {
            VgdbContainerMode::PlainSqlite
        } else {
            VgdbContainerMode::Vgdb1Default
        };

        if let Some(waker) = self.waker.clone()
            && !self.backend.use_daemon()
            && !use_os_keyring
            && !use_yubikey
            && !use_fido2
            && !cache_pw_keyring
            && !litestream
        {
            let (tx, rx) = tokio::sync::oneshot::channel();
            self.bg_task_rx = Some(rx);
            self.bg_busy_label = Some(
                if create_new {
                    "Initializing local .vgdb…"
                } else {
                    "Unlocking local .vgdb…"
                }
                .to_owned(),
            );
            let db_path_bg = db_path;
            let alias_opt = (!alias.is_empty()).then_some(alias);
            let slot_lbl_bg = if slot_label.is_empty() {
                "local-primary".to_owned()
            } else {
                slot_label
            };
            let context_gen = self.context_generation();
            let target_vault_id = self.backend.selected_vault_id();
            self.tokio_rt.spawn(async move {
                let mut factors: Vec<LocalFactorInput<'_>> = Vec::new();
                if let Some(ref pw) = passphrase
                    && !pw.is_empty()
                {
                    factors.push(LocalFactorInput::Password(pw));
                }
                if let Some(ref kp) = keyfile_path {
                    factors.push(LocalFactorInput::KeyFilePath(kp));
                }
                if let Some(ref rk) = recovery_key {
                    factors.push(LocalFactorInput::Recovery(rk));
                }
                let result = if factors.is_empty() {
                    Err(ClientError::InvalidInput(
                        "at least one unlock factor (passphrase, keyfile, or recovery key) is required",
                    ))
                } else if create_new {
                    LocalVaultClient::init_vgdb_with_options(
                        &db_path_bg,
                        &slot_lbl_bg,
                        &factors,
                        LocalPasswordParams::default(),
                        InitVgdbOptions {
                            container,
                            litestream_managed: litestream,
                            ..InitVgdbOptions::default()
                        },
                    )
                    .await
                } else {
                    let inputs = ProviderUnlockInputs {
                        password: passphrase.as_ref(),
                        keyfile_path: keyfile_path.as_deref(),
                        keyfile_bytes: None,
                        recovery: recovery_key.as_ref(),
                        yubikey: None,
                        fido2: None,
                        keyring: None,
                        fido2_credential_id_override: None,
                    };
                    unlock_with_required_providers_with_options(
                        &db_path_bg,
                        None,
                        &inputs,
                        &[],
                        litestream,
                        require_fips_unlock,
                    )
                    .await
                };
                let _ = tx.send(BgTaskCompletion {
                    context_gen,
                    target_vault_id,
                    outcome: BgTaskOutcome::LocalClient {
                        path: db_path_bg,
                        alias: alias_opt,
                        litestream_managed: litestream,
                        create_new,
                        result,
                    },
                });
                waker();
            });
            return;
        }

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(async {
            if create_new {
                self.backend
                    .init_vgdb_with_factors_and_options(
                        (!alias.is_empty()).then_some(alias.as_str()),
                        &db_path,
                        &slot_label,
                        passphrase.as_ref(),
                        keyfile_path.as_deref(),
                        recovery_key.as_ref(),
                        use_os_keyring,
                        cache_pw_keyring,
                        None,
                        LocalPasswordParams::default(),
                        litestream,
                        use_yubikey,
                        yubikey_slot,
                        use_fido2,
                        fido2_cred_id.as_deref(),
                        container,
                    )
                    .await
            } else {
                self.backend
                    .unlock_with_factors_and_options(
                        &db_path,
                        None,
                        passphrase.as_ref(),
                        keyfile_path.as_deref(),
                        recovery_key.as_ref(),
                        use_os_keyring,
                        use_yubikey,
                        yubikey_slot,
                        use_fido2,
                        fido2_cred_id.as_deref(),
                        litestream,
                        require_fips_unlock,
                    )
                    .await
            }
        });
        match res {
            Ok(()) => {
                self.enforce_fips_ui_defaults();
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(if create_new {
                    if self.backend.is_fips_mode() {
                        "FIPS VGDB1 vault initialized with 'default' vault and unlocked."
                    } else {
                        "Local .vgdb initialized with 'default' vault and unlocked."
                    }
                } else if self.backend.is_fips_mode() {
                    "FIPS VGDB1 vault unlocked."
                } else {
                    "Local .vgdb vault unlocked."
                });
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn seal_legacy_vgdb(&mut self) {
        let db_path = if !self.local_db_path_edit.text.trim().is_empty() {
            PathBuf::from(self.local_db_path_edit.text.trim())
        } else if let Some(p) = self.backend.local_db_path() {
            p.to_path_buf()
        } else {
            self.set_error("SQLite/.vgdb database path is required.");
            return;
        };
        let passphrase = (!self.local_passphrase_edit.text.is_empty())
            .then(|| SecretBytes::from_slice(self.local_passphrase_edit.text.as_bytes()));
        let keyfile_trimmed = self.local_keyfile_path_edit.text.trim().to_owned();
        let keyfile_path = (!keyfile_trimmed.is_empty()).then(|| PathBuf::from(&keyfile_trimmed));
        let recovery_key = parse_hex_32(self.local_recovery_hex_edit.text.trim());
        if !self.local_recovery_hex_edit.text.trim().is_empty() && recovery_key.is_none() {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        }
        let upgrade_fips = self.upgrade_to_fips;
        let has_hw_checked =
            self.local_use_os_keyring || self.local_use_fido2 || self.local_use_yubikey;
        let use_yubikey = self.local_use_yubikey;
        self.clear_non_editor_secret_inputs();

        if upgrade_fips && use_yubikey {
            self.set_error(ClientError::FipsDisallowed(
                "YubiKey HMAC-SHA1 factor is disallowed in FIPS mode",
            ));
            return;
        }
        if has_hw_checked
            && passphrase.is_none()
            && keyfile_path.is_none()
            && recovery_key.is_none()
        {
            self.set_error(
                "Legacy DB upgrade requires passphrase, keyfile, or 64-hex recovery key (OS Keyring / FIDO2 / YubiKey are not supported in this action).",
            );
            return;
        }

        let rt = Arc::clone(&self.tokio_rt);
        let res = rt.block_on(self.backend.seal_plaintext_vgdb_with_options(
            &db_path,
            None,
            passphrase.as_ref(),
            keyfile_path.as_deref(),
            recovery_key.as_ref(),
            upgrade_fips,
            None,
        ));
        match res {
            Ok(()) => {
                self.enforce_fips_ui_defaults();
                self.sync_domain_state();
                self.sync_custom_icon_pixels();
                self.pane = RightPaneView::Detail;
                self.set_info(if self.backend.is_fips_mode() {
                    "Legacy SQLite database sealed into FIPS VGDB1 container."
                } else {
                    "Legacy SQLite database sealed into VGDB1 container."
                });
            }
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn add_recovery_slot(&mut self) {
        let label = self.local_slot_label_edit.text.trim().to_owned();
        let Some(recovery_key) = parse_hex_32(self.local_recovery_hex_edit.text.trim()) else {
            self.set_error("Recovery key must be 64 hex characters (32 bytes).");
            return;
        };
        self.local_recovery_hex_edit.replace_text("");
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.add_recovery_slot(
            if label.is_empty() {
                "recovery-key"
            } else {
                &label
            },
            &recovery_key,
            LocalPasswordParams::default(),
        )) {
            Ok(_) => self.set_info("Recovery unlock slot added."),
            Err(e) => self.set_error(e),
        }
    }

    pub(crate) fn revoke_unlock_slot(&mut self, slot_id: Id, expected_rv: u64) {
        let rt = Arc::clone(&self.tokio_rt);
        match rt.block_on(self.backend.revoke_unlock_slot(slot_id, expected_rv)) {
            Ok(()) => self.set_info("Unlock slot revoked."),
            Err(e) => self.set_error(e),
        }
    }
}
