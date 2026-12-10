//! KeePass transfer controls. A shared path is explicit for each operation.
use super::controls::{Button, TextInput};
use crate::state::DesktopApp;
use rune::{El, col, row, text};
use rune_kit::{ButtonVariant, Field, Kit};
use std::{path::PathBuf, sync::Arc};
use vaelguard_core::SecretBytes;

pub(crate) fn transfer_panel(s: &DesktopApp, k: &Kit) -> El {
    let blocked = s.backend.has_active_fips_session()
        || !s.backend.has_direct_local_client()
        || s.backend.is_remote_mode()
        || s.backend.selected_vault_id().is_none();
    col().key("kdbx-transfer").w_full().gap(10.0)
        .child(text("KeePass (.kdbx)").font(k.ty.ui_medium).color(k.c.text_base))
        .child(text(if s.backend.has_active_fips_session() {
            "KeePass transfer is unavailable in FIPS sessions."
        } else {
            "Transfers current entries only: KeePass history is not imported and vault versions are not exported. Import adds entries; export includes all entries regardless of filters. Keys, certificates, and passkeys require native backup."
        }).font(k.ty.small).color(k.c.text_muted).wrap().w_full())
        .child(Field::new().label("KDBX file path (export requires a new file)").control(
            TextInput::new(&s.kdbx_path_edit).label("KDBX file path")
                .placeholder("/path/to/vault.kdbx").width(None)
                .on_edit(|s: &mut DesktopApp| &mut s.kdbx_path_edit)
                .build(k).key("kdbx-path")).build(k))
        .child(Field::new().label("KeePass passphrase").control(
            TextInput::new(&s.kdbx_passphrase_edit).label("KeePass passphrase").secure()
                .width(None).disabled(blocked)
                .on_edit(|s: &mut DesktopApp| &mut s.kdbx_passphrase_edit)
                .build(k).key("kdbx-passphrase")).build(k))
        .child(Field::new().label("Keyfile path (optional)").control(
            TextInput::new(&s.kdbx_keyfile_edit).label("KeePass keyfile path")
                .width(None).on_edit(|s: &mut DesktopApp| &mut s.kdbx_keyfile_edit)
                .build(k).key("kdbx-keyfile")).build(k))
        .child(row().w_full().gap(8.0).flex_wrap()
            .child(Button::new("Import KDBX").variant(ButtonVariant::Outline).disabled(blocked)
                .on_press(|s: &mut DesktopApp| s.run_kdbx_transfer(false)).build(k).key("import-kdbx"))
            .child(Button::new("Export KDBX").variant(ButtonVariant::Outline).disabled(blocked)
                .on_press(|s: &mut DesktopApp| s.run_kdbx_transfer(true)).build(k).key("export-kdbx")))
}

impl DesktopApp {
    pub(crate) fn run_kdbx_transfer(&mut self, export: bool) {
        let password = SecretBytes::from_slice(self.kdbx_passphrase_edit.text.as_bytes());
        self.kdbx_passphrase_edit.replace_text("");
        let path = PathBuf::from(self.kdbx_path_edit.text.trim());
        let keyfile = (!self.kdbx_keyfile_edit.text.trim().is_empty())
            .then(|| PathBuf::from(self.kdbx_keyfile_edit.text.trim()));
        let Some(vault) = self.backend.selected_vault_id() else {
            self.set_error("Select a vault first.");
            return;
        };
        let rt = Arc::clone(&self.tokio_rt);
        let result = rt.block_on(async {
            if export {
                self.backend
                    .export_kdbx(vault, &path, password, keyfile.as_deref())
                    .await?;
                Ok("KeePass export saved.".to_owned())
            } else {
                let count = self
                    .backend
                    .import_kdbx(vault, &path, password, keyfile.as_deref())
                    .await?;
                Ok::<_, vaelguard_client::ClientError>(format!("Imported {count} KeePass entries."))
            }
        });
        match result {
            Ok(message) => self.set_info(message),
            Err(error) => self.set_error(error),
        }
    }
}
