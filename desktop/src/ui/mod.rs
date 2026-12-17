//! Modular native Rune UI hierarchy for `vaelguard-desktop`.
//!
//! Renders a clean 3-pane layout under a slim top header bar (`header`, `sidebar`, `list`,
//! `detail`/`editor`/`panels`) plus non-destructive [`rune_kit::Dialog`] modals (`modals`).
//!
//! Security & Rune hygiene (`INV-UI-01`):
//! - Zero bare `String` allocations on secret values; all revealed secrets, OTP codes, generated
//!   secrets, and show-once tokens render via `secure_revealed_text`.
//! - Opening modals never clears or resets `EntryEditorState`.
//! - Validation errors preserve all inputs in `EntryEditorState` and display inline errors.
//! - `lock()`, `Drop`, and mode switch wipe all transient secret state and clipboard handles.

mod controls;
pub mod detail;
pub mod editor;
pub mod header;
mod kdbx;
pub mod list;
pub mod modals;
pub mod panels;
pub mod sidebar;

use controls::Button;
use rune::{AppSpec, Cx, El, Icon, Key, KeyEvent, TextStyle, Tx, Waker, col, el, icon, row, text};
use rune_kit::{ButtonVariant, ControlSize, Divider, Kit, glyphs, root};
use vaelguard_client::KeyOrCertExportFormat;
use vaelguard_core::{KeyBytes, KeyUsage};

use crate::backend::validate_litestream_replica_url;
use crate::state::{ActiveModal, DesktopApp, OpenDropdown, RightPaneView};

// 16 curated built-in SVG icons matching `vaelguard_core::BUILTIN_ICONS`.
static ICON_DRAGON: Icon = Icon {
    name: "vg-dragon",
    view: 16.0,
    body: r#"<path d="M3 12c1-4 4-7 8-8l2 2-3 2c2 1 3 3 2 5-2-1-4-1-6 0l-3-1Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_SHIELD: Icon = Icon {
    name: "vg-shield",
    view: 16.0,
    body: r#"<path d="M8 1.5 13.5 3.5V7.5C13.5 11 11 13.3 8 14.5 5 13.3 2.5 11 2.5 7.5V3.5L8 1.5Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_KEY: Icon = Icon {
    name: "vg-key",
    view: 16.0,
    body: r#"<circle cx="5.5" cy="8" r="3" stroke="currentColor"/><path d="M8.5 8H14M12 8V10.5M14 8V10" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_SSH: Icon = Icon {
    name: "vg-ssh",
    view: 16.0,
    body: r#"<rect x="1.5" y="2.5" width="13" height="11" rx="1.5" stroke="currentColor"/><path d="M4.5 6.5 7 8 4.5 9.5M8.5 10H11.5" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_CERT: Icon = Icon {
    name: "vg-cert",
    view: 16.0,
    body: r#"<rect x="2.5" y="2" width="11" height="9" rx="1" stroke="currentColor"/><circle cx="8" cy="12" r="2" stroke="currentColor"/><path d="M5 5.5H11M5 8H9" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_PASSKEY: Icon = Icon {
    name: "vg-passkey",
    view: 16.0,
    body: r#"<circle cx="6" cy="5.5" r="2.5" stroke="currentColor"/><path d="M2 13.5c.5-2.5 2.5-3.5 4-3.5s3.5 1 4 3.5M11.5 6.5a2 2 0 1 0 0 4M11.5 10.5V14M11.5 12.5H13.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_SERVER: Icon = Icon {
    name: "vg-server",
    view: 16.0,
    body: r#"<rect x="2" y="2.5" width="12" height="4.5" rx="1" stroke="currentColor"/><rect x="2" y="9" width="12" height="4.5" rx="1" stroke="currentColor"/><path d="M4.5 4.75H5.5M4.5 11.25H5.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_DB: Icon = Icon {
    name: "vg-db",
    view: 16.0,
    body: r#"<ellipse cx="8" cy="4" rx="5" ry="2" stroke="currentColor"/><path d="M3 4v8c0 1.1 2.2 2 5 2s5-.9 5-2V4M3 8c0 1.1 2.2 2 5 2s5-.9 5-2" stroke="currentColor"/>"#,
};
static ICON_CLOUD: Icon = Icon {
    name: "vg-cloud",
    view: 16.0,
    body: r#"<path d="M4.5 12.5h7a2.5 2.5 0 0 0 .3-5A3.5 3.5 0 0 0 5 6.5a3 3 0 0 0-.5 6Z" stroke="currentColor" stroke-linejoin="round"/>"#,
};
static ICON_GLOBE: Icon = Icon {
    name: "vg-globe",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.5" stroke="currentColor"/><path d="M2.5 8h11M8 2.5c1.8 1.8 1.8 9.2 0 11M8 2.5c-1.8 1.8-1.8 9.2 0 11" stroke="currentColor"/>"#,
};
static ICON_TERMINAL: Icon = Icon {
    name: "vg-terminal",
    view: 16.0,
    body: r#"<path d="M3 4.5 6.5 8 3 11.5M8 11.5H13" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round"/>"#,
};
static ICON_CARD: Icon = Icon {
    name: "vg-card",
    view: 16.0,
    body: r#"<rect x="2" y="3.5" width="12" height="9" rx="1.5" stroke="currentColor"/><path d="M2 6.5h12M4.5 9.5H7.5" stroke="currentColor" stroke-linecap="round"/>"#,
};
static ICON_TAG: Icon = Icon {
    name: "vg-tag",
    view: 16.0,
    body: r#"<path d="M2.5 3.5h5l6 6-4.5 4.5-6-6v-4.5Z" stroke="currentColor" stroke-linejoin="round"/><circle cx="5.5" cy="6.5" r="0.8" fill="currentColor"/>"#,
};

/// Resolve one of the 16 built-in SVG icons by slug.
#[must_use]
pub fn builtin_svg_icon(slug: &str) -> &'static Icon {
    match slug {
        "dragon" => &ICON_DRAGON,
        "shield" => &ICON_SHIELD,
        "key" => &ICON_KEY,
        "lock" => &glyphs::LOCK,
        "ssh" => &ICON_SSH,
        "cert" => &ICON_CERT,
        "passkey" => &ICON_PASSKEY,
        "server" => &ICON_SERVER,
        "db" => &ICON_DB,
        "cloud" => &ICON_CLOUD,
        "globe" => &ICON_GLOBE,
        "terminal" => &ICON_TERMINAL,
        "folder" => &glyphs::FOLDER,
        "note" => &glyphs::FILE_TEXT,
        "card" => &ICON_CARD,
        "tag" => &ICON_TAG,
        _ => &glyphs::LOCK,
    }
}

/// Render either a cached decoded custom PNG icon or a built-in SVG fallback.
#[must_use]
pub fn render_entry_icon(
    s: &DesktopApp,
    icon_id: Option<&str>,
    fallback_slug: &str,
    size: f32,
    color: rune::Color,
) -> El {
    if let Some(id_str) = icon_id {
        if let Some(pixels) = s.custom_icon_pixels.get(id_str) {
            return el().size(size, size).pixels(pixels);
        }
        return icon(builtin_svg_icon(id_str), size).color(color);
    }
    icon(builtin_svg_icon(fallback_slug), size).color(color)
}

/// Build the Rune [`AppSpec`] for `vaelguard-desktop`.
#[must_use]
pub fn app_spec() -> AppSpec<DesktopApp> {
    AppSpec {
        min_size: Some((980.0, 620.0)),
        setup: Some(setup_app),
        poll: Some(poll_app),
        on_key: Some(handle_global_key),
        ..AppSpec::new("Vaelguard", (1280.0, 820.0), DesktopApp::new, view)
    }
}

fn setup_app(s: &mut DesktopApp, waker: Waker) {
    s.waker = Some(waker);
}

fn poll_app(s: &mut DesktopApp, _elapsed: f64, _tx: &mut Tx) -> bool {
    let mut changed = s.poll_bg_task();
    if s.backend.expire_stale_totp() {
        changed = true;
    }
    changed
}

fn handle_global_key(s: &mut DesktopApp, ev: &KeyEvent, tx: &mut Tx) -> bool {
    if (ev.mods.ctrl || ev.mods.logo)
        && matches!(ev.key, Key::Text(ref c) if c.eq_ignore_ascii_case("k") || c.eq_ignore_ascii_case("f"))
        && s.active_modal == ActiveModal::None
    {
        tx.focus("search-box", true);
        return true;
    }
    if ev.mods.ctrl && matches!(ev.key, Key::Text(ref c) if c.eq_ignore_ascii_case("l")) {
        s.lock_all(tx);
        return true;
    }
    if matches!(ev.key, Key::Escape) {
        if s.open_dropdown != OpenDropdown::None {
            s.open_dropdown = OpenDropdown::None;
            return true;
        }
        if s.active_modal != ActiveModal::None && s.bg_busy_label.is_none() {
            s.dismiss_active_modal();
            return true;
        }
        if s.active_modal == ActiveModal::None
            && tx.focused() == Some("search-box")
            && !s.search_edit.text.is_empty()
        {
            s.search_edit.replace_text("");
            s.refresh_secrets_from_search();
            return true;
        }
    }
    false
}

/// Root Rune view builder for `vaelguard-desktop`.
pub fn view(s: &DesktopApp, _cx: &mut Cx<DesktopApp>) -> El {
    let k = s.theme.kit();
    let mut overlays = Vec::new();

    let header = header::build_header(s, &k, &mut overlays);
    let body = row()
        .key("workspace-panes")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .child(sidebar::build_sidebar(s, &k, &mut overlays))
        .child(Divider::vertical().build(&k))
        .child(list::build_entry_list(s, &k, &mut overlays))
        .child(Divider::vertical().build(&k))
        .child(build_right_pane(s, &k, &mut overlays));

    let mut shell = col()
        .key("desktop-shell")
        .w_full()
        .h_full()
        .fill(k.c.page)
        .child(header)
        .child(Divider::horizontal().build(&k));

    if let Some((is_err, msg)) = &s.status_banner {
        let colors = if *is_err { &k.c.danger } else { &k.c.info };
        shell = shell.child(
            row()
                .key("status-banner")
                .role("status")
                .label(msg.clone())
                .w_full()
                .px(16.0)
                .py(6.0)
                .gap(8.0)
                .center_y()
                .fill(colors.bg)
                .border(1.0, colors.border)
                .child(
                    text(msg.clone())
                        .font(k.ty.small_medium)
                        .color(colors.fg)
                        .grow(1.0)
                        .shrink(),
                )
                .child(
                    Button::new("Dismiss")
                        .variant(ButtonVariant::GhostMuted)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut DesktopApp| s.status_banner = None)
                        .build(&k)
                        .key("dismiss-banner-btn"),
                ),
        );
    }

    shell = shell.child(body);
    modals::build_active_modal(s, &k, &mut overlays);

    root(shell, overlays)
}

fn build_right_pane(s: &DesktopApp, k: &Kit, overlays: &mut Vec<El>) -> El {
    let content = match s.pane {
        RightPaneView::Detail => detail::build_detail_view(s, k, overlays),
        RightPaneView::LocalUnlock => panels::unlock::build_local_unlock_panel(s, k),
        RightPaneView::NewVault => panels::tools::build_new_vault_panel(s, k),
        RightPaneView::NewEntry | RightPaneView::NewVersion => {
            editor::build_entry_editor_panel(s, k, overlays)
        }
        RightPaneView::GroupsAndIcons => panels::tools::build_groups_and_icons_panel(s, k),
        RightPaneView::Generator => panels::tools::build_generator_panel(s, k),
        RightPaneView::ImportExportMerge => {
            panels::tools::build_import_export_merge_panel(s, k, overlays)
        }
        RightPaneView::AgentPolicies => panels::tools::build_agent_policies_panel(s, k),
        RightPaneView::BackupAndSync => panels::tools::build_backup_sync_panel(s, k, overlays),
        RightPaneView::RemoteAdmin => panels::tools::build_remote_admin_panel(s, k),
        RightPaneView::CustomTheme => panels::tools::build_custom_theme_panel(s, k),
    };

    col()
        .key("detail-pane")
        .grow(1.0)
        .shrink()
        .min_w(360.0)
        .min_h(0.0)
        .h_full()
        .fill(k.c.page)
        .child(content)
}

pub(crate) fn heading_style() -> TextStyle {
    TextStyle::new(16.0, 600.0).lh(22.0)
}

/// Render decrypted/sensitive text using `rune::text(...).secure().revealed(true)`.
pub(crate) fn secure_revealed_text(
    val: &str,
    label: &str,
    font: TextStyle,
    color: rune::Color,
) -> El {
    text(val)
        .secure()
        .revealed(true)
        .label(label)
        .font(font)
        .color(color)
        .wrap()
        .w_full()
        .shrink()
        .min_w(0.0)
}

pub(crate) fn meta_row(k: &Kit, label_str: &str, value_str: &str) -> El {
    row()
        .w_full()
        .gap(10.0)
        .center_y()
        .child(
            text(label_str.to_owned())
                .font(k.ty.small_medium)
                .color(k.c.text_muted)
                .w(120.0),
        )
        .child(
            text(value_str.to_owned())
                .font(k.ty.small.mono())
                .color(k.c.text_base)
                .grow(1.0)
                .shrink()
                .wrap(),
        )
}

/// Display label for a Mark 2 template identifier (`secret_type`).
#[must_use]
pub fn kind_label(secret_type: &str) -> &'static str {
    match secret_type {
        "login" => "Login",
        "api_key" => "API Key",
        "ssh" => "SSH",
        "device" => "Device",
        "wifi" => "Wi-Fi",
        "database" => "Database",
        "credit_card" => "Credit Card",
        "bank_account" => "Bank Account",
        "ssn" => "SSN",
        _ => "Custom",
    }
}

/// Built-in icon slug for a Mark 2 template identifier.
#[must_use]
pub fn kind_icon_slug(secret_type: &str) -> &'static str {
    match secret_type {
        "login" => "globe",
        "api_key" => "key",
        "ssh" => "ssh",
        "device" => "terminal",
        "wifi" => "globe",
        "database" => "db",
        "credit_card" => "card",
        "bank_account" => "card",
        "ssn" => "shield",
        _ => "tag",
    }
}

pub(crate) fn key_usage_label(usage: KeyUsage) -> &'static str {
    match usage {
        KeyUsage::Ssh => "SSH",
        KeyUsage::Age => "age",
        KeyUsage::Tls => "TLS",
        KeyUsage::Signing => "Signing",
        KeyUsage::Symmetric => "Symmetric",
        KeyUsage::Pgp => "PGP",
    }
}

pub(crate) fn parse_key_usage_label(raw: &str) -> Option<KeyUsage> {
    match raw {
        "SSH" | "ssh" => Some(KeyUsage::Ssh),
        "age" | "Age" => Some(KeyUsage::Age),
        "TLS" | "tls" => Some(KeyUsage::Tls),
        "Signing" | "signing" => Some(KeyUsage::Signing),
        "Symmetric" | "symmetric" => Some(KeyUsage::Symmetric),
        "PGP" | "pgp" => Some(KeyUsage::Pgp),
        _ => None,
    }
}

pub(crate) fn export_format_label(fmt: KeyOrCertExportFormat) -> &'static str {
    match fmt {
        KeyOrCertExportFormat::Pkcs8EncryptedPem => "PKCS#8 Encrypted PEM",
        KeyOrCertExportFormat::Pkcs8PlainPem => "PKCS#8 Plain PEM",
        KeyOrCertExportFormat::OpenSshEncryptedPem => "OpenSSH Encrypted Private",
        KeyOrCertExportFormat::OpenSshPlainPem => "OpenSSH Plain Private",
        KeyOrCertExportFormat::OpenSshPublicLine => "OpenSSH Public Line",
        KeyOrCertExportFormat::SpkiPublicPem => "SPKI Public PEM",
        KeyOrCertExportFormat::AgeIdentity => "age Secret Identity",
        KeyOrCertExportFormat::AgeRecipient => "age Public Recipient",
        KeyOrCertExportFormat::CertPem => "Certificate PEM (.pem/.crt)",
        KeyOrCertExportFormat::CertDer => "Certificate DER (.der)",
        KeyOrCertExportFormat::OpenSshCertLine => "OpenSSH Certificate",
        KeyOrCertExportFormat::Pkcs12Pfx => "PKCS#12 Bundle (.pfx/.p12)",
    }
}

pub(crate) fn parse_export_format_label(raw: &str) -> Option<KeyOrCertExportFormat> {
    match raw {
        "PKCS#8 Encrypted PEM" => Some(KeyOrCertExportFormat::Pkcs8EncryptedPem),
        "PKCS#8 Plain PEM" => Some(KeyOrCertExportFormat::Pkcs8PlainPem),
        "OpenSSH Encrypted Private" => Some(KeyOrCertExportFormat::OpenSshEncryptedPem),
        "OpenSSH Plain Private" => Some(KeyOrCertExportFormat::OpenSshPlainPem),
        "OpenSSH Public Line" => Some(KeyOrCertExportFormat::OpenSshPublicLine),
        "SPKI Public PEM" => Some(KeyOrCertExportFormat::SpkiPublicPem),
        "age Secret Identity" => Some(KeyOrCertExportFormat::AgeIdentity),
        "age Public Recipient" => Some(KeyOrCertExportFormat::AgeRecipient),
        "Certificate PEM (.pem/.crt)" => Some(KeyOrCertExportFormat::CertPem),
        "Certificate DER (.der)" => Some(KeyOrCertExportFormat::CertDer),
        "OpenSSH Certificate" => Some(KeyOrCertExportFormat::OpenSshCertLine),
        "PKCS#12 Bundle (.pfx/.p12)" => Some(KeyOrCertExportFormat::Pkcs12Pfx),
        _ => None,
    }
}

pub(crate) fn parse_hex_32(raw: &str) -> Option<KeyBytes> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut key = KeyBytes::zeroed();
    let (pairs, _) = trimmed.as_bytes().as_chunks::<2>();
    for (dst, chunk) in key.expose_mut().iter_mut().zip(pairs.iter()) {
        let pair = std::str::from_utf8(chunk).ok()?;
        *dst = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(key)
}

pub(crate) fn litestream_yaml_is_safe(yaml: &str) -> bool {
    for line in yaml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- url:") {
            let val = rest.trim();
            let decoded = serde_json::from_str::<String>(val)
                .unwrap_or_else(|_| val.trim_matches(|c| c == '"' || c == '\'').to_owned());
            if validate_litestream_replica_url(&decoded).is_err() {
                return false;
            }
        }
    }
    true
}
