//! Automated E2E, theme, AccessKit accessibility, and headless GPU render tests for `vaelguard-desktop` (Mark 2).

#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use std::sync::Arc;

use neotales_age::AgeKey;
use rune::accesskit::Action as Ak;
use rune::render::{Gpu, OFFSCREEN_FORMAT, Offscreen, Renderer};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use serde_json::Value;
use tempfile::tempdir;
use tokio::net::TcpListener;
use vaelguard_client::{
    AgeExportTarget, AgeImportIdentity, ClientError, ClipboardDigestMode, DetectedContainer,
    Fido2PrfProvider as _, InMemoryClipboard, InMemoryKeyringProvider, MergeStrategy, RemoteClient,
    SoftwareFido2Provider, SoftwareYubiKeyProvider, VgdbContainerMode, YubiKeyProvider as _,
    sniff_container_format,
};
use vaelguard_core::api::{
    Base64Bytes, CreateCertDto, CreateKeyDto, CreateSecretDto, SecretFieldDto, SecretTagDto,
    UpdateSecretDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    CertEncoding, EncryptionMode, FieldTypeHint, GrantEffect, Id, InstanceFlavor, KeyBytes,
    KeyKind, KeyUsage, KeyVisibility, PrincipalKind, SecretBytes, SecretText, ShareDomain,
    SshKeyAlg, StoreError, TotpAlg, VaultKind,
};
use vaelguard_daemon::{DaemonConfig, DaemonServer};
use vaelguard_desktop::backend::HealthFilter;
use vaelguard_desktop::{
    ActiveModal, BackendMode, DesktopApp, DesktopBackend, DomainView, EntryFilterChip, ExpiryState,
    MAX_THEME_JSON_BYTES, OpenDropdown, PasskeyAlg, RightPaneView, SecretViewMode, ThemeLoadError,
    ThemePreset, ThemeState, app_spec, classify_expiry, load_theme_json, preset_theme_json, view,
};
use vaelguard_seal::{
    LocalPasswordParams, OtpAlgorithm, OtpAuthUri, PassphraseGenConfig, PasswordGenConfig,
    SealError, Vgdb1CipherSuite, compute_hotp, compute_hotp_fips, compute_totp_fips,
    sha1_prefix_and_suffix,
};
use vaelguard_server::{KEY_LEN, Settings, app_with};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

/// Base32 seed decoding to the RFC 4226 test secret `12345678901234567890`.
const OTP_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const OTP_SECRET_RAW: &[u8] = b"12345678901234567890";

fn tag(pair: &str) -> SecretTagDto {
    SecretTagDto::parse_pair(pair).unwrap()
}

fn field(name: &str, value: &str, encrypted: bool, type_hint: FieldTypeHint) -> SecretFieldDto {
    SecretFieldDto {
        name: name.to_owned(),
        type_hint,
        encrypted: encrypted || type_hint.must_be_sealed(),
        value: Some(WireSecretText::new(SecretText::new(value))),
        ..SecretFieldDto::default()
    }
}

fn totp_uri(alg: &str) -> String {
    format!(
        "otpauth://totp/Example:alice?secret={OTP_SECRET_B32}&algorithm={alg}&digits=6&period=30"
    )
}

fn hotp_uri(counter: u64) -> String {
    format!(
        "otpauth://hotp/Example:alice?secret={OTP_SECRET_B32}&algorithm=SHA1&digits=6&counter={counter}"
    )
}

/// Mirror `DesktopApp::sync_domain_state` (crate-private) for tests: copy the
/// backend's cert/key/template caches into the app's pub fields.
fn sync_app_domain(s: &mut DesktopApp) {
    s.certs = s.backend.certs().to_vec();
    s.keys = s.backend.keys().to_vec();
    s.templates = s.backend.templates().to_vec();
    s.cert_key_ui_enabled = s.backend.cert_key_ui_enabled();
    if !s.cert_key_ui_enabled && s.domain_view.requires_cert_key_ui() {
        s.domain_view = DomainView::Secrets;
    }
}

/// Flat-addressed create DTO (Mark 2 Flat K/V view; groups auto-created).
fn flat_create(
    key: &str,
    secret_type: &str,
    value: &[u8],
    notes: Option<&str>,
    fields: Vec<SecretFieldDto>,
    tags: Vec<SecretTagDto>,
) -> CreateSecretDto {
    CreateSecretDto {
        key: Some(key.to_owned()),
        create_missing_groups: true,
        secret_type: secret_type.to_owned(),
        value: Some(WireSecretBytes::new(SecretBytes::from_slice(value))),
        notes: notes.map(|n| WireSecretText::new(SecretText::new(n))),
        fields,
        tags,
        ..CreateSecretDto::default()
    }
}
fn save_craft_screenshot(
    rt: &mut Runtime<DesktopApp>,
    gpu: &Gpu,
    renderer: &mut Renderer,
    preset: ThemePreset,
    size: (u32, u32),
    name: &str,
) {
    let (width, height) = size;
    rt.viewport = (width as f32, height as f32);
    rt.update(|s, _| {
        s.theme.set_preset(preset);
        s.status_banner = None;
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let target = Offscreen::new(&gpu.device, width, height);
    renderer.prepare(
        &gpu.device,
        &gpu.queue,
        &mut rt.text.atlas,
        &rt.instances,
        (width, height),
    );
    let mut encoder = gpu.device.create_command_encoder(&Default::default());
    renderer.draw(&mut encoder, &target.view, [0.0; 4]);
    target.copy(&mut encoder);
    gpu.queue.submit([encoder.finish()]);
    let pixels = target.read(&gpu.device);
    assert!(
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .any(|pixel| pixel.as_slice() != &pixels[..4])
    );
    let directory = std::path::Path::new("/home/dev/work/tmp/vaelguard/desktop-v2-screenshots");
    std::fs::create_dir_all(directory).unwrap();
    let mut png = png::Encoder::new(
        std::fs::File::create(directory.join(name)).unwrap(),
        width,
        height,
    );
    png.set_color(png::ColorType::Rgba);
    png.set_depth(png::BitDepth::Eight);
    png.write_header()
        .unwrap()
        .write_image_data(&pixels)
        .unwrap();
}
#[test]
fn forged_palette_hues_depth_and_contrast() {
    for preset in ThemePreset::ALL {
        let theme = vaelguard_desktop::DesktopTheme::from_preset(preset);
        let kit = theme.kit();
        let json: Value = serde_json::from_str(&preset_theme_json(preset)).unwrap();
        for (name, value) in json["dark"].as_object().unwrap() {
            let color = theme.rune_theme.try_color(name).unwrap();
            let [_, a, b, _] = color.to_oklab();
            let chroma = a.hypot(b);
            if chroma > 0.003 {
                let hue = b.atan2(a).to_degrees().rem_euclid(360.0);
                assert!(
                    !(170.0..=260.0).contains(&hue),
                    "{preset:?}/{name}: {value} hue {hue}"
                );
                assert!(!(260.0..340.0).contains(&hue), "Purple token {name}");
            }
        }
        let ratio = |a: rune::Color, b: rune::Color| {
            (a.luminance().max(b.luminance()) + 0.05) / (a.luminance().min(b.luminance()) + 0.05)
        };
        macro_rules! check_palette_hues {
            ($($field:ident),* $(,)?) => {$(
                let [_, a, b, _] = kit.c.$field.to_oklab();
                if a.hypot(b) > 0.003 {
                    let hue = b.atan2(a).to_degrees().rem_euclid(360.0);
                    assert!(!(170.0..340.0).contains(&hue), "{preset:?}/{} hue {hue}", stringify!($field));
                }
            )*};
        }
        check_palette_hues!(
            page,
            bg_base,
            bg_deep,
            layer_01,
            layer_02,
            layer_03,
            layer_04,
            bg_inverse,
            bg_contrast,
            bg_button_neutral,
            bg_icon_button_contrast,
            bg_accent,
            submit_highlight,
            submit_hover,
            submit_fg,
            submit_icon,
            text_base,
            text_muted,
            text_faint,
            text_inverse,
            text_contrast,
            text_accent,
            icon_base,
            icon_muted,
            icon_faint,
            icon_inverse,
            icon_contrast,
            icon_accent,
            border_muted,
            border_base,
            border_strong,
            border_focus,
            hover,
            pressed,
            contrast_hover,
            contrast_pressed,
            scrim,
            depth_top,
            depth_bottom,
            white,
            black,
            knob,
            knob_on,
            surface_base,
            surface_weak,
            surface_hover,
            surface_raised,
            surface_raised_base,
            surface_raised_hover,
            surface_float,
            surface_disabled,
            border_weak,
            border_hover,
            border_active,
            border_disabled,
            text_strong,
            text_weak,
            text_invert_strong,
            icon_weaker,
            std_border,
            std_icon,
            std_icon_invert,
            std_icon_strong,
            std_text,
        );
        for status in [kit.c.success, kit.c.warning, kit.c.danger, kit.c.info] {
            for color in [status.bg, status.fg, status.border, status.icon] {
                let [_, a, b, _] = color.to_oklab();
                if a.hypot(b) > 0.003 {
                    let hue = b.atan2(a).to_degrees().rem_euclid(360.0);
                    assert!(
                        !(170.0..340.0).contains(&hue),
                        "{preset:?} status hue {hue}"
                    );
                }
            }
        }
        assert!(ratio(kit.c.text_base, kit.c.page) >= 4.5);
        assert!(ratio(kit.c.text_muted, kit.c.layer_01) >= 4.5);
        assert!(ratio(kit.c.text_contrast, kit.c.bg_contrast) >= 4.5);
        // Warning text meets WCAG AA on the page and on its own surface.
        assert!(
            ratio(kit.c.warning.fg, kit.c.page) >= 4.5,
            "{preset:?} warning.fg on page: {}",
            ratio(kit.c.warning.fg, kit.c.page)
        );
        assert!(
            ratio(kit.c.warning.fg, kit.c.warning.bg) >= 4.5,
            "{preset:?} warning.fg on warning.bg: {}",
            ratio(kit.c.warning.fg, kit.c.warning.bg)
        );
        // Muted edges stay perceivable (>= 3:1) outside High Contrast.
        if preset != ThemePreset::HighContrast {
            assert!(
                ratio(kit.c.border_muted, kit.c.page) >= 3.0,
                "{preset:?} border_muted on page: {}",
                ratio(kit.c.border_muted, kit.c.page)
            );
        }
        if preset == ThemePreset::Dark {
            let [border_l, _, _, _] = kit.c.border_base.to_oklab();
            assert!(border_l >= 0.53, "Dark border lightness {border_l}");
            assert!(ratio(kit.c.border_base, kit.c.page) >= 3.0);
            assert!(
                ratio(kit.c.danger.border, kit.c.page) >= 3.0,
                "Dark danger.border on page: {}",
                ratio(kit.c.danger.border, kit.c.page)
            );
            assert!(
                ratio(kit.c.danger.border, kit.c.danger.bg) >= 3.0,
                "Dark danger.border on danger.bg: {}",
                ratio(kit.c.danger.border, kit.c.danger.bg)
            );
        }
        assert_ne!(kit.c.bg_deep, kit.c.layer_01);
        if preset != ThemePreset::HighContrast {
            assert_ne!(kit.c.surface_base, kit.c.bg_button_neutral);
        }
        assert_ne!(kit.c.border_muted, kit.c.border_strong);
        assert_ne!(kit.c.hover, kit.c.pressed);
    }
}
#[tokio::test]
async fn desktop_kdbx_roundtrip_and_metadata_facets() {
    use vaelguard_desktop::backend::{EntrySort, HealthFilter};
    use vaelguard_import_kdbx::{KdbxBundle, KdbxCredentialsInput, KdbxEntry};
    let dir = tempdir().unwrap();
    let source = dir.path().join("source.kdbx");
    let destination = dir.path().join("export.kdbx");
    let mut bundle = KdbxBundle::new("Operations");
    let mut login = KdbxEntry::new("Production");
    login.id = [1; 16];
    login.username = "operator".to_owned();
    login.url = "https://console.example.test".to_owned();
    login.password = Some(vaelguard_import_kdbx::SecretBytes::from_slice(
        b"fixture-password",
    ));
    login.tags = vec!["env=prod".to_owned()];
    login.expires_unix =
        Some((vaelguard_core::Timestamp::now_utc() + time::Duration::days(12)).unix_timestamp());
    bundle.upsert("Team/Production", login).unwrap();
    let mut note = KdbxEntry::new("Archive");
    note.id = [2; 16];
    note.notes = Some(vaelguard_import_kdbx::SecretText::new("fixture note"));
    note.expires_unix = Some(1_600_000_000);
    bundle.upsert("Team/Archive", note).unwrap();
    let keyfile = dir.path().join("fixture.key");
    let keybytes = [0x5a_u8; 32];
    std::fs::write(&keyfile, keybytes).unwrap();
    let credentials = KdbxCredentialsInput::with_keyfile(b"fixture-kdbx-password", keybytes);
    std::fs::write(
        &source,
        vaelguard_import_kdbx::export_bytes(&bundle, &credentials).unwrap(),
    )
    .unwrap();
    let mut backend = DesktopBackend::new();
    backend
        .init_local(
            &dir.path().join("local.vgdb"),
            "primary",
            Some(&SecretBytes::from_slice(b"fixture-local-password")),
            None,
            None,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    // Mark 2 local `.vgdb` is single-vault: `create_vault` is refused.
    assert!(matches!(
        backend
            .create_vault("operations", "Operations", None, VaultKind::Personal)
            .await,
        Err(ClientError::Unsupported(_))
    ));
    let vault = backend.selected_vault_id().unwrap();
    assert!(
        backend
            .import_kdbx(
                &source,
                SecretBytes::from_slice(b"wrong-fixture-password"),
                Some(keyfile.as_path()),
            )
            .await
            .is_err()
    );
    assert!(backend.secrets().is_empty());
    assert_eq!(
        backend
            .import_kdbx(
                &source,
                SecretBytes::from_slice(b"fixture-kdbx-password"),
                Some(keyfile.as_path()),
            )
            .await
            .unwrap(),
        2
    );
    // Facets below inspect the whole vault, not the vault-root directory.
    backend.set_group_filter(None);
    let refreshes = backend.vault_refresh_count();
    backend.set_search_query("production");
    assert_eq!(backend.secrets().len(), 1);
    backend.set_tag_filter(Some(tag("env=prod")));
    assert_eq!(backend.secrets().len(), 1);
    backend.set_tag_filter(Some(tag("env=missing")));
    assert!(backend.secrets().is_empty());
    backend.set_tag_filter(None);
    backend.set_secret_type_filter(Some("login"));
    backend.set_health_filter(HealthFilter::ExpiringSoon);
    assert_eq!(backend.secrets().len(), 1);
    backend.set_search_query("");
    backend.set_health_filter(HealthFilter::Expired);
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].leaf_key, "Archive");
    backend.set_secret_type_filter(None);
    backend.set_health_filter(HealthFilter::Revoked);
    assert!(backend.secrets().is_empty());
    backend.clear_entry_filters();
    backend.set_group_filter(None);
    backend.set_entry_sort(EntrySort::Name);
    assert_eq!(backend.secrets()[0].leaf_key, "Archive");
    backend.set_entry_sort(EntrySort::Expiry);
    assert_eq!(backend.secrets()[0].leaf_key, "Archive");
    backend.set_entry_sort(EntrySort::Updated);
    assert_eq!(backend.secrets()[0].leaf_key, "Archive");
    backend.set_entry_sort(EntrySort::Kind);
    assert_eq!(backend.secrets()[0].secret_type, "login");
    assert_eq!(
        backend.vault_refresh_count(),
        refreshes,
        "facets must not query or decrypt"
    );
    // Single local vault: all-vaults search is the singleton itself.
    backend.set_search_query("archive");
    backend.set_search_all_vaults(true).await.unwrap();
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].vault_id, vault);
    backend.set_search_all_vaults(false).await.unwrap();
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].vault_id, vault);
    backend.set_search_query("no matches");
    backend
        .export_kdbx(
            &destination,
            SecretBytes::from_slice(b"fixture-kdbx-password"),
            Some(keyfile.as_path()),
        )
        .await
        .unwrap();
    let exported = vaelguard_import_kdbx::import_bytes(
        &std::fs::read(&destination).unwrap(),
        &credentials,
        &vaelguard_import_kdbx::server_limits(),
    )
    .unwrap();
    assert_eq!(
        exported.list().len(),
        2,
        "export must ignore current filters"
    );
    let metadata = exported.list();
    let login = exported
        .get(
            &metadata
                .iter()
                .find(|e| e.title == "Production")
                .unwrap()
                .path,
        )
        .unwrap();
    assert_eq!(
        login.password.as_ref().unwrap().expose(),
        b"fixture-password"
    );
    assert_eq!(login.username, "operator");
    assert_eq!(login.url, "https://console.example.test");
    assert!(backend.revealed().is_none());
    let previous_export = std::fs::read(&destination).unwrap();
    assert!(
        backend
            .export_kdbx(
                &destination,
                SecretBytes::from_slice(b"fixture-kdbx-password"),
                Some(keyfile.as_path()),
            )
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read(&destination).unwrap(),
        previous_export,
        "exports must never replace existing files"
    );
}
fn find_a11y_node<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    if v["key"] == key {
        return Some(v);
    }
    v["children"]
        .as_array()?
        .iter()
        .find_map(|c| find_a11y_node(c, key))
}

fn has_a11y_state(v: &Value, state: &str) -> bool {
    v["states"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|s| s.as_str() == Some(state)))
}

fn click_tools_item(rt: &mut Runtime<DesktopApp>, item_key: &str) {
    assert!(
        rt.accessibility_action("tools-menu-btn", Ak::Click, None),
        "tools-menu-btn must be clickable"
    );
    rt.frame(0.0);
    assert!(
        rt.accessibility_action(item_key, Ak::Click, None),
        "tools menu item '{item_key}' must be clickable"
    );
    rt.frame(0.0);
}

fn ssh_ed25519_public_blob(pub_bytes: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    let tag = b"ssh-ed25519";
    out.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&32u32.to_be_bytes());
    out.extend_from_slice(&pub_bytes);
    out
}

async fn spawn_live_server(
    dir: &std::path::Path,
) -> (String, KeyBytes, tokio::task::JoinHandle<()>) {
    spawn_live_server_flavored(dir, InstanceFlavor::Business, None).await
}

async fn spawn_live_server_flavored(
    dir: &std::path::Path,
    flavor: InstanceFlavor,
    cert_key_ui_enabled: Option<bool>,
) -> (String, KeyBytes, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let origin = base_url.clone();
    let host = format!("127.0.0.1:{port}");

    let mut auth_key = [0u8; KEY_LEN];
    auth_key[0] = 0x42;
    let kek = KeyBytes::new([0x33u8; 32]);

    let mut settings = Settings::new(dir.join("server.sqlite"))
        .with_key(auth_key)
        .with_admin("owner@example.com", "OwnerPassword#2026!")
        .with_allowed_hosts([host])
        .with_allowed_origins([origin])
        .with_initial_vault_kek(KeyBytes::new(*kek.expose()))
        .with_instance_flavor(flavor);
    if let Some(enabled) = cert_key_ui_enabled {
        settings = settings.with_cert_key_ui_enabled(enabled);
    }

    let router = app_with(settings).await.unwrap();
    let handle = tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });

    (base_url, kek, handle)
}
#[test]
fn theme_presets_and_custom_json_validation() {
    let mut state = ThemeState::default();
    assert_eq!(state.preset(), Some(ThemePreset::Dark));
    assert_eq!(state.active_label(), "Vaelguard Dark");
    let dark_kit = state.kit();
    assert!(dark_kit.c.text_base.luminance() > dark_kit.c.bg_base.luminance());

    // Switch live to Light preset.
    state.set_preset(ThemePreset::Light);
    assert_eq!(state.preset(), Some(ThemePreset::Light));
    assert_eq!(state.active_label(), "Vaelguard Light");
    let light_kit = state.kit();
    assert!(light_kit.c.bg_base.luminance() > light_kit.c.text_base.luminance());

    // Switch live to High Contrast preset.
    state.set_preset(ThemePreset::HighContrast);
    assert_eq!(state.preset(), Some(ThemePreset::HighContrast));
    let hc_kit = state.kit();
    assert!(hc_kit.forced.is_some());
    let hc_contrast =
        (hc_kit.c.text_base.luminance() + 0.05) / (hc_kit.c.bg_base.luminance() + 0.05);
    assert!(
        hc_contrast >= 18.0,
        "expected >= 18:1 contrast, got {hc_contrast}"
    );

    // Every built-in preset produces valid Rune theme JSON.
    for preset in ThemePreset::ALL {
        let json = preset_theme_json(preset);
        let parsed = load_theme_json(&json, preset.is_dark()).unwrap();
        assert_eq!(parsed.name, preset.label());
    }

    // Custom valid JSON theme loads and activates cleanly.
    let custom_json = r##"{
        "name": "Nordic Slate",
        "blend": { "mode": "srgb", "over": "bg" },
        "dark": {
            "bg": "#11161d",
            "surface": "#1a222d",
            "text": "#eef2f7",
            "accent": "#38bdf8",
            "danger": "#f87171"
        }
    }"##;
    state.apply_json(custom_json, true).unwrap();
    assert_eq!(state.preset(), None);
    assert_eq!(state.active_label(), "Nordic Slate");
    let custom_kit = state.kit();
    assert!(custom_kit.c.text_base.luminance() > custom_kit.c.bg_base.luminance());

    // Invalid JSON must be rejected without mutating the active theme.
    let invalid_err = state.apply_json("{not valid json", true).unwrap_err();
    assert!(matches!(invalid_err, ThemeLoadError::InvalidTheme(_)));
    assert_eq!(state.active_label(), "Nordic Slate");

    // Missing required token (`accent`) must return MissingToken without panicking.
    let missing_tok_json = r##"{
        "name": "Incomplete",
        "dark": { "bg": "#111111", "text": "#ffffff" }
    }"##;
    let tok_err = load_theme_json(missing_tok_json, true).unwrap_err();
    assert_eq!(tok_err, ThemeLoadError::MissingToken("accent"));

    // Missing requested appearance section must fail gracefully.
    let light_err = load_theme_json(custom_json, false).unwrap_err();
    assert!(matches!(light_err, ThemeLoadError::InvalidTheme(_)));

    // Oversized custom theme JSON (> MAX_THEME_JSON_BYTES) must be rejected without mutating state.
    let padding = " ".repeat(MAX_THEME_JSON_BYTES + 32);
    let oversized_json = format!(
        "{{\"name\":\"Big\",{padding}\"dark\":{{\"bg\":\"#000\",\"text\":\"#fff\",\"accent\":\"#0ff\"}}}}"
    );
    let oversized_err = state.apply_json(&oversized_json, true).unwrap_err();
    assert!(matches!(oversized_err, ThemeLoadError::Oversized { .. }));
    assert_eq!(state.active_label(), "Nordic Slate");

    // Non-ASCII 3-byte hex string like "#éa" must fail cleanly without panicking in rune-core's hex().
    let non_ascii_hex = r##"{
        "name": "BadUtf8Hex",
        "dark": { "bg": "#éa", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let hex_err = load_theme_json(non_ascii_hex, true).unwrap_err();
    assert!(matches!(hex_err, ThemeLoadError::InvalidTheme(_)));

    // Non-numeric value in "numbers" must be rejected.
    let non_numeric_num = r##"{
        "name": "BadNumberType",
        "numbers": { "radius": "12" },
        "dark": { "bg": "#111111", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let num_type_err = load_theme_json(non_numeric_num, true).unwrap_err();
    assert!(matches!(num_type_err, ThemeLoadError::InvalidTheme(_)));

    // f64 that overflows f32::INFINITY (e.g. 1e300) in "numbers" must be rejected before Rune.
    let overflow_num = r##"{
        "name": "OverflowNumber",
        "numbers": { "radius": 1e300 },
        "dark": { "bg": "#111111", "text": "#ffffff", "accent": "#38bdf8" }
    }"##;
    let overflow_err = load_theme_json(overflow_num, true).unwrap_err();
    assert!(matches!(overflow_err, ThemeLoadError::InvalidTheme(_)));
}
#[tokio::test]
async fn backend_e2e_local_2fa_crud_backup_litestream_and_remote_sync() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("desktop-local.sqlite");
    let keyfile_path = dir.path().join("desktop.keyfile");
    std::fs::write(&keyfile_path, vec![0xA5u8; 64]).unwrap();

    let pw = SecretBytes::from_slice(b"correct-horse-battery-staple-2026");
    let mut backend = DesktopBackend::new();

    // 1. Local 1-file (`init_local`) with 2FA (passphrase + keyfile).
    backend
        .init_local(
            &db_path,
            "passphrase+keyfile",
            Some(&pw),
            Some(keyfile_path.as_path()),
            None,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    assert!(backend.is_local_unlocked());
    assert_eq!(backend.unlock_slots().len(), 1);

    // 2. Mark 2 local `.vgdb` is single-vault: `create_vault` is refused locally.
    assert!(matches!(
        backend
            .create_vault("personal", "Personal", None, VaultKind::Personal)
            .await,
        Err(ClientError::Unsupported(_))
    ));
    assert!(matches!(
        backend
            .create_vault(
                "work",
                "Work Ops",
                Some("Production keys & certs"),
                VaultKind::Shared,
            )
            .await,
        Err(ClientError::Unsupported(_))
    ));
    assert_eq!(backend.vaults().len(), 1);
    let personal_id = backend.selected_vault_id().unwrap();

    // 3. Typed secrets CRUD (database / login templates) in the singleton vault.
    let secret_item = backend
        .create_secret(flat_create(
            "db/postgres",
            "database",
            b"s3cr3t-v1",
            None,
            vec![
                field("db_user", "pg_admin", false, FieldTypeHint::Text),
                field("db_password", "s3cr3t-v1", true, FieldTypeHint::Password),
            ],
            vec![tag("env=prod")],
        ))
        .await
        .unwrap();
    assert_eq!(secret_item.key, "db/postgres");
    assert_eq!(secret_item.secret_type, "database");

    // Update secret item to v2 (CAS on `row_version`).
    let updated_secret = backend
        .update_secret(
            secret_item.id,
            UpdateSecretDto {
                expected_row_version: secret_item.row_version,
                value: Some(WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2"))),
                fields: Some(vec![vaelguard_core::api::SecretFieldUpdateDto::set(field(
                    "db_password",
                    "s3cr3t-v2",
                    true,
                    FieldTypeHint::Password,
                ))]),
                ..UpdateSecretDto::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(updated_secret.row_version, secret_item.row_version + 1);

    // Top-level Certificate domain (Mark 2 `vault_cert`, not a secret kind).
    let ec_body = vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(ref ec_u) = ec_body.format else {
        panic!("expected Unified key");
    };
    let ec_spki = ec_u.public_key.as_deref().unwrap();
    let cert_der = build_test_x509_cert_der(ec_spki, "edge.internal", &[0x0A, 0x1B]);
    let cert_detail = backend
        .create_cert(CreateCertDto {
            id: None,
            name: "Ingress TLS".to_owned(),
            description: None,
            encoding: CertEncoding::Der,
            fingerprint: None,
            subject: "CN=edge.internal".to_owned(),
            issuer: "CN=root-ca.internal".to_owned(),
            serial: "0A1B".to_owned(),
            not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
            not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
            key_id: None,
            leaf: Some(Base64Bytes(cert_der)),
            chain: vec![],
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
        })
        .await
        .unwrap();
    assert_eq!(
        classify_expiry(cert_detail.cert.expires_at.as_deref()),
        ExpiryState::Expired
    );

    // Top-level Key domain: public SSH key.
    let _ssh_pub_key = backend
        .create_key(CreateKeyDto {
            id: None,
            name: "Bastion SSH".to_owned(),
            description: None,
            key_usage: KeyUsage::Ssh,
            key_kind: Some(KeyKind::Ed25519),
            visibility: KeyVisibility::Public,
            algorithm: "ssh-ed25519".to_owned(),
            fingerprint: None,
            public_blob: Some(Base64Bytes(ssh_ed25519_public_blob([0x22u8; 32]))),
            comment: Some("bastion@ops".to_owned()),
            private_key: None,
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();

    // Top-level private signing key (later revoked).
    let priv_key = backend
        .create_key(CreateKeyDto {
            id: None,
            name: "Artifact Signing Key".to_owned(),
            description: None,
            key_usage: KeyUsage::Signing,
            key_kind: None,
            visibility: KeyVisibility::Private,
            algorithm: "hmac-sha256".to_owned(),
            fingerprint: None,
            public_blob: None,
            comment: None,
            private_key: Some(WireSecretBytes::new(SecretBytes::from_slice(&[0x77u8; 32]))),
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();

    // Login + note-shaped secrets in the singleton vault.
    let mut login_dto = flat_create("forge/admin", "login", b"forge-pw-99", None, vec![], vec![]);
    login_dto.username = Some("ops-admin".to_owned());
    login_dto.url = Some("https://git.internal".to_owned());
    let _login_item = backend.create_secret(login_dto).await.unwrap();

    let _note_item = backend
        .create_secret(flat_create(
            "runbook/recovery",
            "login",
            b"Verify quorum before failover.",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();

    // 4. Inspect metadata, Reveal, Hide & Wipe, Key revocation.
    assert_eq!(cert_detail.cert.subject, "CN=edge.internal");
    backend.list_certs(false).await.unwrap();
    assert!(
        backend
            .certs()
            .iter()
            .any(|c| c.id == cert_detail.cert.id && c.subject == "CN=edge.internal")
    );

    let revealed = backend.reveal_secret(secret_item.id).await.unwrap();
    assert_eq!(revealed.as_display_text(), "s3cr3t-v2");
    assert_eq!(revealed.field_text("db_password"), Some("s3cr3t-v2"));
    assert_eq!(revealed.secret_type, "database");
    assert!(!format!("{backend:?}").contains("s3cr3t-v2"));
    assert!(!format!("{backend:?}").contains("correct-horse-battery-staple-2026"));
    backend.hide_revealed();
    assert!(backend.revealed().is_none());

    // Revoke private key and verify reveal fails with KeyRevoked.
    backend.revoke_key(priv_key.id).await.unwrap();
    let rev_err = backend.reveal_key(priv_key.id).await.unwrap_err();
    assert!(matches!(rev_err, ClientError::KeyRevoked));
    backend.list_keys(false).await.unwrap();
    assert!(
        backend
            .keys()
            .iter()
            .any(|k| k.id == priv_key.id && k.revoked_at.is_some())
    );
    let refreshes = backend.vault_refresh_count();
    backend.set_health_filter(HealthFilter::Revoked);
    backend.clear_entry_filters();
    backend.set_search_query("root-ca.internal");
    // Certificates live in the top-level Certs domain, never in secret search.
    assert!(backend.secrets().is_empty());
    assert!(
        backend
            .certs()
            .iter()
            .all(|c| c.issuer.contains("root-ca.internal"))
    );
    backend.clear_entry_filters();
    assert_eq!(backend.vault_refresh_count(), refreshes);

    // 5. Add recovery slot, VACUUM INTO backup, Litestream YAML, and Lock zeroization.
    let recovery_key = KeyBytes::new([0xC3u8; 32]);
    backend
        .add_recovery_slot("paper-recovery", &recovery_key, TEST_PASS_PARAMS)
        .await
        .unwrap();
    assert_eq!(backend.unlock_slots().len(), 2);

    let backup_path = dir.path().join("desktop-backup.sqlite");
    backend.backup_to(&backup_path).await.unwrap();
    assert!(backup_path.exists());

    assert!(matches!(
        backend.generate_litestream_config("s3://vaelguard-bucket/desktop"),
        Err(ClientError::InvalidInput(_))
    ));

    let ls_db_path = dir.path().join("desktop-litestream.sqlite");
    let mut ls_backend = DesktopBackend::new();
    ls_backend
        .init_local(
            &ls_db_path,
            "litestream",
            Some(&pw),
            None,
            None,
            None,
            TEST_PASS_PARAMS,
            true,
        )
        .await
        .unwrap();
    let yaml = ls_backend
        .generate_litestream_config("s3://vaelguard-bucket/desktop")
        .unwrap();
    assert!(yaml.contains("dbs:"));
    assert!(yaml.contains("s3://vaelguard-bucket/desktop"));
    assert!(ls_backend.generate_litestream_config("ftp://bad").is_err());
    ls_backend.lock();

    backend.lock();
    assert!(!backend.is_local_unlocked());
    assert!(backend.revealed().is_none());
    assert!(backend.vaults().is_empty());
    assert!(backend.secrets().is_empty());
    assert!(matches!(
        backend.reveal_secret(secret_item.id).await,
        Err(ClientError::Locked)
    ));

    // 6. Restore / unlock the VACUUM INTO backup using recovery key alone.
    let mut restored_backend = DesktopBackend::new();
    restored_backend
        .unlock_local(
            &backup_path,
            None,
            None,
            None,
            None,
            Some(&recovery_key),
            false,
        )
        .await
        .unwrap();
    assert!(restored_backend.is_local_unlocked());
    assert_eq!(restored_backend.vaults().len(), 1);

    // 7. Remote vaelguard-server connect, lock/unlock, API keys, roles/members/audit & sync!
    let (base_url, kek, server_handle) = spawn_live_server(dir.path()).await;
    let admin_pw = SecretText::new("OwnerPassword#2026!");
    restored_backend
        .connect_remote_password(&base_url, "owner@example.com", &admin_pw)
        .await
        .unwrap();
    assert!(restored_backend.is_remote_connected());
    assert!(!restored_backend.remote_status().unwrap().locked);
    assert!(!restored_backend.roles().is_empty());
    assert!(!restored_backend.members().is_empty());

    // Lock & Unlock via KEK hex.
    let locked_status = restored_backend.lock_remote().await.unwrap();
    assert!(locked_status.locked);
    let mut kek_hex = String::with_capacity(64);
    for b in kek.expose() {
        use std::fmt::Write as _;
        let _ = write!(&mut kek_hex, "{b:02x}");
    }
    let unlocked_status = restored_backend
        .unlock_remote_hex(SecretText::new(kek_hex), Some("test-kek".to_owned()))
        .await
        .unwrap();
    assert!(!unlocked_status.locked);

    // Create API key, authenticate a remote session with it, then revoke it.
    let created_key = restored_backend
        .create_remote_api_key(
            "desktop-sync",
            vec![
                "vault:read".to_owned(),
                "vault:write".to_owned(),
                "audit:read".to_owned(),
            ],
            None,
        )
        .await
        .unwrap();
    let api_key_id = created_key.meta.id;
    let api_key_secret = created_key.secret_key.clone();
    let api_key_raw_copy = api_key_secret.as_str().to_owned();
    assert!(format!("{created_key:?}").contains("[redacted]"));
    assert!(!format!("{restored_backend:?}").contains(&api_key_raw_copy));
    assert!(!format!("{restored_backend:?}").contains("OwnerPassword#2026!"));

    let mut api_backend = DesktopBackend::new();
    api_backend.set_mode(BackendMode::Remote);
    api_backend
        .connect_remote_api_key(&base_url, api_key_secret)
        .await
        .unwrap();
    let remote_vault = api_backend
        .create_vault(
            "cloud-personal",
            "Cloud Personal",
            None,
            VaultKind::Personal,
        )
        .await
        .unwrap();
    assert!(!api_backend.audit().is_empty());
    assert!(!restored_backend.remote_audit().is_empty());

    restored_backend.refresh_remote_metadata().await.unwrap();

    // Sync local singleton vault to remote `cloud-personal` vault!
    let report1 = restored_backend
        .sync_vault_with_remote(remote_vault.id)
        .await
        .unwrap();
    assert!(
        report1.pushed >= 2,
        "expected local secrets pushed, got {report1:?}"
    );
    assert!(report1.conflicts.is_empty());

    // Add an item remotely and pull it into local via sync_vault_with_remote.
    api_backend
        .create_secret(flat_create(
            "cloud/welcome",
            "login",
            b"Synced from server",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();

    let report2 = restored_backend
        .sync_vault_with_remote(remote_vault.id)
        .await
        .unwrap();
    assert!(
        report2.pulled >= 1,
        "expected remote note pulled, got {report2:?}"
    );
    // Verify the pulled item landed in the local vault cache after sync.
    assert!(
        restored_backend
            .all_vault_secrets()
            .iter()
            .any(|it| it.key == "cloud/welcome"),
        "synced remote note must exist in local vault"
    );

    restored_backend
        .revoke_remote_api_key(api_key_id)
        .await
        .unwrap();
    assert!(
        restored_backend
            .api_keys()
            .iter()
            .find(|k| k.id == api_key_id)
            .unwrap()
            .revoked_at
            .is_some()
    );

    assert!(restored_backend.last_created_api_key().is_some());
    let locked_again = restored_backend.lock_remote().await.unwrap();
    assert!(locked_again.locked);
    assert!(restored_backend.last_created_api_key().is_none());

    let _ = personal_id;
    server_handle.abort();
}
#[test]
fn headless_rune_ui_accessibility_and_gpu_render() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ui-vault.sqlite");
    let pw = SecretBytes::from_slice(b"ui-test-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    let (_vault_id, secret_id, cert_id) = rt_tokio.block_on(async {
        backend
            .init_local(
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        let personal = backend.selected_vault_id().unwrap();
        let sec = backend
            .create_secret(flat_create(
                "api/stripe",
                "api_key",
                b"sk_test_123456",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        let ec_body =
            vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
        let vaelguard_core::KeyBodyFormat::Unified(ref ec_u) = ec_body.format else {
            panic!("expected Unified key");
        };
        let cert_der =
            build_test_x509_cert_der(ec_u.public_key.as_deref().unwrap(), "api.internal", &[0x01]);
        let cert = backend
            .create_cert(CreateCertDto {
                id: None,
                name: "API Cert".to_owned(),
                description: None,
                encoding: CertEncoding::Der,
                fingerprint: None,
                subject: "CN=api.internal".to_owned(),
                issuer: "CN=ca.internal".to_owned(),
                serial: "01".to_owned(),
                not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
                not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
                key_id: None,
                leaf: Some(Base64Bytes(cert_der)),
                chain: vec![],
                cert_cipher: None,
                seal_id: None,
                key_id_dek: None,
                outer_key_id: None,
                disabled: false,
                expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
            })
            .await
            .unwrap();
        (personal, sec.id, cert.cert.id)
    });

    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Verify AccessKit accessibility tree for header, vault, kind chips, and entries.
    let tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&tree, "app-title").unwrap()["role"],
        "heading"
    );
    assert!(find_a11y_node(&tree, "header-bar").is_some());
    assert!(find_a11y_node(&tree, "mode-switcher").is_some());
    assert!(find_a11y_node(&tree, "status-badge").is_none());
    assert!(find_a11y_node(&tree, "vgdb1-badge").is_none());
    let badge = find_a11y_node(&tree, "active-vault-badge").unwrap();
    assert_eq!(badge["name"], "Default");
    assert!(
        !badge.to_string().contains("ui-vault.sqlite"),
        "active-vault-badge must not expose the local database path: {badge}"
    );
    assert!(find_a11y_node(&tree, "vault-selector-trigger").is_none());
    assert!(find_a11y_node(&tree, "group-all").is_none());
    assert_eq!(
        find_a11y_node(&tree, "group-root").unwrap()["name"],
        "Default"
    );
    assert!(find_a11y_node(&tree, "list-breadcrumb").is_some());
    assert!(find_a11y_node(&tree, "theme-selector-trigger").is_some());
    assert!(find_a11y_node(&tree, "lock-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "tools-menu-btn").is_some());
    assert!(find_a11y_node(&tree, "kind-all").is_some());
    assert!(find_a11y_node(&tree, "kind-login").is_some());
    assert!(find_a11y_node(&tree, "kind-api_key").is_some());
    assert!(find_a11y_node(&tree, "kind-ssh").is_some());
    assert!(find_a11y_node(&tree, "kind-database").is_some());
    assert!(find_a11y_node(&tree, "kind-credit_card").is_some());
    assert!(find_a11y_node(&tree, "kind-certificate").is_none());
    assert!(find_a11y_node(&tree, "kind-key").is_none());
    assert!(find_a11y_node(&tree, "health-filter-trigger").is_some());
    assert!(find_a11y_node(&tree, "sort-entries-trigger").is_some());
    assert!(find_a11y_node(&tree, "search-clear").is_none());
    assert!(find_a11y_node(&tree, "clear-filters").is_none());
    assert!(rt.presented("kind-api_key").unwrap().0[3] >= 24.0);
    // Default-size and header buttons keep the 28pt target: header buttons
    // explicitly request ControlSize::Large.
    assert!(
        rt.presented("new-entry-btn").unwrap().0[3] >= 28.0,
        "new-entry-btn hit target"
    );
    for key in ["tools-menu-btn", "lock-toggle-btn"] {
        assert!(rt.presented(key).unwrap().0[3] >= 28.0, "{key} hit target");
    }
    assert!(
        rt.presented("group-root").unwrap().0[3] >= 32.0,
        "group-root row target"
    );
    assert!(find_a11y_node(&tree, "kind-wifi").is_some());
    assert!(find_a11y_node(&tree, "kind-device").is_some());

    // Compact dropdowns retain native selection semantics and keep Clear contextual.
    assert!(rt.accessibility_action("health-filter-trigger", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.open_dropdown, OpenDropdown::ListHealth);
    assert!(rt.accessibility_action("option1", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.health_filter(),
        vaelguard_desktop::backend::HealthFilter::ExpiringSoon
    );
    assert_eq!(rt.state.open_dropdown, OpenDropdown::None);
    assert!(rt.accessibility_action("sort-entries-trigger", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("option1", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.entry_sort(),
        vaelguard_desktop::backend::EntrySort::Updated
    );
    let clear = rt.presented("clear-filters").unwrap().0;
    let pane = rt.presented("entry-list-pane").unwrap().0;
    assert!(clear[0] + clear[2] <= pane[0] + pane[2], "toolbar must fit");
    assert!(rt.accessibility_action("clear-filters", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.has_entry_filters());

    let entry_key = format!("entry-{secret_id}");
    // Tree root lists only root entries. Flat K/V still finds subgroup entries.
    assert!(find_a11y_node(&tree, &entry_key).is_none());
    rt.update(|s, _| s.set_secret_view_mode(SecretViewMode::FlatKv));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), &entry_key).is_some());

    // 2. Click entry -> Reveal -> verify AccessKit hides revealed secret -> Copy -> Hide & Wipe.
    assert!(rt.accessibility_action(&entry_key, Ak::Click, None));
    rt.frame(0.0);
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "detail-reveal-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "detail-copy-btn").is_some());
    assert!(
        !tree.to_string().contains("sk_test_123456"),
        "masked detail must NEVER contain secret plaintext in AccessKit"
    );

    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let revealed = rt.state.backend.revealed().unwrap();
    assert_eq!(revealed.as_display_text(), "sk_test_123456");
    let tree = rt.accessibility_json();
    assert!(
        !tree.to_string().contains("sk_test_123456"),
        "AccessKit tree must NEVER contain revealed secret plaintext"
    );

    assert!(rt.accessibility_action("detail-copy-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.active_copy.is_some());

    // Hide & wipe revealed secret.
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());

    // 3. Certificates live in the top-level Certs domain (opt-in toggle).
    rt.update(|s, _| s.set_cert_key_ui_enabled(true));
    rt.update(|s, _| s.set_domain_view(DomainView::Certs));
    rt.frame(0.0);
    let cert_tree = rt.accessibility_json();
    assert!(find_a11y_node(&cert_tree, "certs-list").is_some());
    assert!(find_a11y_node(&cert_tree, &format!("entry-{cert_id}")).is_some());
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);
    click_tools_item(&mut rt, "import-export-merge-btn");
    rt.update(|s, _| {
        s.kdbx_path_edit.replace_text("/missing-fixture.kdbx");
        s.kdbx_passphrase_edit.replace_text("PendingKeePassFixture");
    });
    rt.frame(0.0);
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "import-kdbx").is_some());
    assert!(find_a11y_node(&tree, "export-kdbx").is_some());
    assert!(!tree.to_string().contains("PendingKeePassFixture"));
    assert!(rt.accessibility_action("import-kdbx", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.kdbx_passphrase_edit.text.is_empty());
    rt.update(|s, _| s.switch_pane(RightPaneView::Detail));

    // 4. Switch themes Dark -> Light -> HighContrast and render a full headless GPU frame via Gpu::headless().
    rt.update(|s, _| s.backend.clear_entry_filters());
    let capture_gpu = Gpu::headless();
    let mut capture_renderer = Renderer::new(&capture_gpu.device, OFFSCREEN_FORMAT);
    save_craft_screenshot(
        &mut rt,
        &capture_gpu,
        &mut capture_renderer,
        ThemePreset::Dark,
        (1360, 860),
        "dark-wide.png",
    );
    save_craft_screenshot(
        &mut rt,
        &capture_gpu,
        &mut capture_renderer,
        ThemePreset::Dark,
        (980, 700),
        "dark-narrow.png",
    );
    save_craft_screenshot(
        &mut rt,
        &capture_gpu,
        &mut capture_renderer,
        ThemePreset::Light,
        (1360, 860),
        "light-wide.png",
    );
    rt.viewport = (1280.0, 820.0);
    rt.update(|s, _| s.theme.set_preset(ThemePreset::Dark));
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::Dark));
    rt.update(|s, _| s.theme.set_preset(ThemePreset::Light));
    rt.frame(0.0);
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::Light));
    assert_eq!(rt.state.theme.active_label(), "Vaelguard Light");

    rt.update(|s, _| s.theme.set_preset(ThemePreset::HighContrast));
    rt.settle_all();
    rt.frame(0.0);
    assert_eq!(rt.state.theme.preset(), Some(ThemePreset::HighContrast));
    assert!(!rt.instances.is_empty());

    let gpu = capture_gpu;
    let mut renderer = capture_renderer;
    let target = Offscreen::new(&gpu.device, 1280, 820);
    renderer.prepare(
        &gpu.device,
        &gpu.queue,
        &mut rt.text.atlas,
        &rt.instances,
        (1280, 820),
    );
    let mut encoder = gpu.device.create_command_encoder(&Default::default());
    renderer.draw(&mut encoder, &target.view, [0.0; 4]);
    target.copy(&mut encoder);
    gpu.queue.submit([encoder.finish()]);
    let pixels = target.read(&gpu.device);
    assert_eq!(pixels.len(), 1280 * 820 * 4);
    let (px_chunks, _) = pixels.as_chunks::<4>();
    assert!(
        px_chunks
            .iter()
            .any(|px| px[3] > 0 && px.as_slice() != &pixels[..4]),
        "headless GPU frame must render distinct UI pixels"
    );

    // 5. Populate sensitive fields, verify redacted Debug, then call on_lock() and verify full wipe.
    rt.update(|s, _| {
        s.local_passphrase_edit.replace_text("PendingPassphrase#1");
        s.editor.value_edit.replace_text("PendingEntrySecret#2");
        s.editor.username_edit.replace_text("PendingUser#2b");
        s.editor
            .url_edit
            .replace_text("https://secret.example.test");
        s.remote_auth_secret_edit.replace_text("PendingRemoteKey#3");
    });
    let app_dbg = format!("{:?}", rt.state);
    assert!(!app_dbg.contains("PendingPassphrase#1"));
    assert!(!app_dbg.contains("PendingEntrySecret#2"));
    assert!(!app_dbg.contains("PendingUser#2b"));
    assert!(!app_dbg.contains("PendingRemoteKey#3"));

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_local_unlocked());
    assert!(!rt.state.backend.is_remote_connected());
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.local_passphrase_edit.text.is_empty());
    assert!(rt.state.editor.value_edit.text.is_empty());
    assert!(rt.state.editor.username_edit.text.is_empty());
    assert!(rt.state.remote_auth_secret_edit.text.is_empty());

    let tree = rt.accessibility_json();
    let pw_box = find_a11y_node(&tree, "local-passphrase-input").unwrap();
    let inner_pw = find_a11y_node(pw_box, "input").unwrap();
    assert_eq!(inner_pw["role"], "password-input");
    // Simulate typing into the secure field and ensure plaintext never appears in the a11y tree.
    rt.update(|s, _| s.local_passphrase_edit.replace_text("TopSecretPass#99"));
    rt.frame(0.0);
    let tree_after = rt.accessibility_json();
    let json_dump = tree_after.to_string();
    assert!(
        !json_dump.contains("TopSecretPass#99"),
        "secure TextInput must never expose plaintext in accessibility tree"
    );

    let spec = app_spec();
    assert_eq!(spec.title, "Vaelguard");
    assert_eq!(spec.size, (1280.0, 820.0));
}
fn make_test_png_4x4() -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, 4, 4);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().unwrap();
        let pixels = [0x38u8, 0xBD, 0xF8, 0xFF].repeat(16);
        writer.write_image_data(&pixels).unwrap();
    }
    out
}
#[tokio::test]
async fn backend_e2e_local_first_v2_multi_vgdb_rich_features_and_daemon() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("app").join("cfg").join("config.json");
    let db1 = dir.path().join("work.vgdb");
    let db2 = dir.path().join("personal.vgdb");

    let pw1 = SecretBytes::from_slice(b"work-vgdb-passphrase-2026");
    let pw2 = SecretBytes::from_slice(b"personal-vgdb-passphrase-2026");

    let yk = Arc::new(SoftwareYubiKeyProvider::new(KeyBytes::new([0x33; 32])));
    let fido = Arc::new(SoftwareFido2Provider::new(KeyBytes::new([0x77; 32])));
    let keyring = Arc::new(InMemoryKeyringProvider::new());

    // Sanity-check deterministic software YubiKey & FIDO2 providers.
    let yk_resp = yk.challenge_response(1, &[0x11; 32]).await.unwrap();
    assert_eq!(yk_resp.expose().len(), 20);
    let fido_prf = fido.evaluate_prf(b"cred-1", &[0x22; 32]).await.unwrap();
    assert_eq!(fido_prf.expose().len(), 32);

    let mut backend = DesktopBackend::new();
    backend.set_providers(Some(yk), Some(fido), Some(keyring.clone()));
    backend.load_config_from(&cfg_path).unwrap();

    // 1. Pre-check anti-collapse invariant: rejecting before writing prevents orphan .vgdb files!
    let orphan_db = dir.path().join("orphan-anti-collapse.vgdb");
    let precheck_err = backend
        .init_vgdb(
            Some("orphan"),
            &orphan_db,
            "bad-combo",
            Some(&pw1),
            None,
            None,
            true,
            true,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await;
    assert!(matches!(precheck_err, Err(ClientError::Forbidden)));
    assert!(
        !orphan_db.exists(),
        "anti-collapse pre-check must prevent creating orphan .vgdb on disk"
    );

    // Multi-.vgdb init (work + personal) with OS Keyring anti-collapse guard & password caching.
    backend
        .init_vgdb(
            Some("work"),
            &db1,
            "pw-keyring",
            Some(&pw1),
            None,
            None,
            true,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    assert_eq!(backend.vaults().len(), 1);
    assert_eq!(backend.vaults()[0].slug, "default");
    // Anti-collapse invariant: caching unlock password in keyring MUST be refused when slot includes OsKeyring.
    let slot_id = backend.unlock_slots()[0].id;
    let anti_collapse = backend
        .cache_unlock_password_in_keyring(slot_id, &pw1)
        .await;
    assert!(matches!(anti_collapse, Err(ClientError::Forbidden)));

    // Second .vgdb (personal) with password-only + cached password in OS Keyring.
    backend
        .init_vgdb(
            Some("personal"),
            &db2,
            "pw-cached",
            Some(&pw2),
            None,
            None,
            false,
            true,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    assert_eq!(backend.db_profiles().len(), 2);
    assert_eq!(backend.active_db_alias(), Some("personal"));
    assert!(cfg_path.exists());

    // Switch back to "work" and unlock via Password + OsKeyring provider!
    let switched_path = backend.switch_vgdb_profile("work").await.unwrap();
    assert_eq!(switched_path, db1);
    assert!(!backend.is_local_unlocked());
    backend
        .unlock_with_factors(
            &db1,
            None,
            Some(&pw1),
            None,
            None,
            true,
            false,
            1,
            false,
            None,
            false,
        )
        .await
        .unwrap();
    assert!(backend.is_local_unlocked());
    let default_vault_id = backend.selected_vault_id().unwrap();

    // 2. Nested groups (create, rename, move, trash) + custom PNG icon import.
    assert_eq!(vaelguard_core::BUILTIN_ICONS.len(), 16);
    let g_root = backend
        .create_group(None, "Infra", Some("server"), None, 0)
        .await
        .unwrap();
    let g_child = backend
        .create_group(Some(g_root.id), "Databases", Some("db"), None, 0)
        .await
        .unwrap();
    let g_tmp = backend
        .create_group(Some(g_child.id), "OldName", None, None, 0)
        .await
        .unwrap();
    let g_renamed = backend
        .rename_group(g_tmp.id, "Staging", g_tmp.row_version)
        .await
        .unwrap();
    assert_eq!(g_renamed.name, "Staging");
    backend
        .move_group(g_renamed.id, None, g_renamed.row_version)
        .await
        .unwrap();
    let g_trash = backend
        .create_group(None, "Ephemeral", None, None, 0)
        .await
        .unwrap();
    backend
        .delete_group(g_trash.id, g_trash.row_version)
        .await
        .unwrap();

    // Mark 2: certificates are a top-level domain (no group membership); a group
    // rename must leave the Cert domain intact, carrying its parsed metadata.
    let ec_body = vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(ref ec_u) = ec_body.format else {
        panic!("expected Unified key");
    };
    let cert_der = build_test_x509_cert_der(
        ec_u.public_key.as_deref().unwrap(),
        "api.internal",
        &[0x01, 0x02],
    );
    let cert_detail = backend
        .create_cert(CreateCertDto {
            id: None,
            name: "Service Cert".to_owned(),
            description: None,
            encoding: CertEncoding::Der,
            fingerprint: None,
            subject: "CN=api.internal".to_owned(),
            issuer: "CN=ca.internal".to_owned(),
            serial: "42".to_owned(),
            not_before: "2026-01-01T00:00:00.000000Z".to_owned(),
            not_after: "2027-01-01T00:00:00.000000Z".to_owned(),
            key_id: None,
            leaf: Some(Base64Bytes(cert_der)),
            chain: vec![],
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();
    let g_cert = backend
        .create_group(None, "CertsOld", Some("cert"), None, 0)
        .await
        .unwrap();
    let g_cert_renamed = backend
        .rename_group(g_cert.id, "CertsNew", g_cert.row_version)
        .await
        .unwrap();
    assert_eq!(g_cert_renamed.name, "CertsNew");
    backend.list_certs(false).await.unwrap();
    assert!(
        backend
            .certs()
            .iter()
            .any(|c| c.id == cert_detail.cert.id && c.subject == "CN=api.internal")
    );

    // A revoked top-level key does not block renaming its (former) group.
    let rev_key = backend
        .create_key(CreateKeyDto {
            id: None,
            name: "Revoked Key".to_owned(),
            description: None,
            key_usage: KeyUsage::Symmetric,
            key_kind: Some(KeyKind::Symmetric256),
            visibility: KeyVisibility::Private,
            algorithm: "aes-256-gcm".to_owned(),
            fingerprint: None,
            public_blob: None,
            comment: None,
            private_key: Some(WireSecretBytes::new(SecretBytes::from_slice(
                b"0123456789abcdef0123456789abcdef",
            ))),
            private_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();
    backend.revoke_key(rev_key.id).await.unwrap();
    let g_revoked = backend
        .create_group(None, "RevokedKeyGroup", None, None, 0)
        .await
        .unwrap();
    let folder_count_before = backend.folders().len();
    let rev_rename = backend
        .rename_group(
            g_revoked.id,
            "RevokedKeyGroupRenamed",
            g_revoked.row_version,
        )
        .await
        .expect("atomic group rename succeeds without touching revoked keys");
    assert_eq!(rev_rename.name, "RevokedKeyGroupRenamed");
    assert_eq!(backend.folders().len(), folder_count_before);
    backend.list_keys(false).await.unwrap();
    assert!(
        backend
            .keys()
            .iter()
            .any(|k| k.id == rev_key.id && k.revoked_at.is_some())
    );

    let png_bytes = make_test_png_4x4();
    let custom_icon = backend.import_custom_icon_bytes(&png_bytes).await.unwrap();
    backend
        .set_group_icon(g_root.id, Some(&custom_icon.id), g_root.row_version)
        .await
        .unwrap();
    assert_eq!(
        backend.group_icon_id(g_root.id),
        Some(custom_icon.id.as_str())
    );

    // 3. Passkey creation & reveal + KV tags + group/tag filtering + custom fields + attachments.
    let (pk_item, pk_body) = backend
        .create_passkey_secret(
            "passkeys/alice",
            "vault.example.com",
            "Example Vault",
            "alice@example.com",
            PasskeyAlg::Ed25519,
        )
        .await
        .unwrap();
    backend
        .set_secret_tags(pk_item.id, &[tag("env=prod"), tag("team=sec")])
        .await
        .unwrap();
    backend.select_secret(pk_item.id).await.unwrap();
    assert_eq!(backend.selected_secret_tags().len(), 2);

    // Group + KV tag filter check (passkey key lives at root under `passkeys/`).
    backend.set_group_filter(None);
    backend.set_tag_filter(Some(tag("env=prod")));
    backend.refresh_secrets().await.unwrap();
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].id, pk_item.id);
    backend.set_group_filter(None);
    backend.set_tag_filter(None);
    backend.refresh_secrets().await.unwrap();

    // Reveal Passkey & verify Debug + display redaction of private_key hex.
    let pk_priv_hex: String = pk_body
        .private_key
        .expose()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let pk_revealed = backend.reveal_secret(pk_item.id).await.unwrap();
    assert!(pk_revealed.has_passkey());
    let pk_json = pk_revealed.passkey_json().expect("passkey JSON present");
    assert_eq!(pk_json["rp_id"], "vault.example.com");
    assert_eq!(pk_json["alg"], "ed25519");
    assert_eq!(pk_json["sign_count"], 0);
    assert!(
        !pk_revealed.as_display_text().contains(&pk_priv_hex),
        "RevealedSecret::as_display_text() must redact Passkey private_key hex"
    );
    assert!(!format!("{pk_revealed:?}").contains(&pk_priv_hex));
    assert!(!format!("{backend:?}").contains(&pk_priv_hex));

    // Encrypted custom fields on a Secret entry.
    let mut sec_dto = flat_create(
        "app/service-secret",
        "api_key",
        b"service-opaque-token",
        None,
        vec![],
        vec![],
    );
    sec_dto.icon_id = Some("shield".to_owned());
    sec_dto.group_id = Some(g_root.id);
    sec_dto.key = None;
    sec_dto.leaf_key = Some("service-secret".to_owned());
    sec_dto.create_missing_groups = false;
    let sec_item = backend.create_secret(sec_dto).await.unwrap();
    backend
        .put_secret_field(
            sec_item.id,
            field("region", "us-east-1", true, FieldTypeHint::Text),
        )
        .await
        .unwrap();
    let sec_rev = backend.reveal_secret(sec_item.id).await.unwrap();
    assert_eq!(sec_rev.fields.len(), 1);
    assert_eq!(sec_rev.field_text("region"), Some("us-east-1"));
    assert!(!format!("{backend:?}").contains("us-east-1"));

    // Encrypted attachment round-trip (metadata list + export decrypted + delete).
    let att_payload = SecretBytes::from_slice(b"encrypted-attachment-roundtrip-bytes");
    let att_meta = backend
        .put_attachment_bytes(pk_item.id, "backup-codes.txt", "text/plain", &att_payload)
        .await
        .unwrap();
    backend.select_secret(pk_item.id).await.unwrap();
    assert_eq!(backend.selected_attachments().len(), 1);
    let att_dest = dir.path().join("exported-attachment.txt");
    backend
        .export_attachment(pk_item.id, att_meta.attachment_id, &att_dest)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(&att_dest).unwrap(),
        b"encrypted-attachment-roundtrip-bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::symlink_metadata(&att_dest)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let sym_dest = dir.path().join("sym-export.txt");
        std::os::unix::fs::symlink(&att_dest, &sym_dest).unwrap();
        let sym_export_res = backend
            .export_attachment(pk_item.id, att_meta.attachment_id, &sym_dest)
            .await;
        assert!(
            sym_export_res.is_err(),
            "must reject symlinked export target"
        );

        let sym_att_res = backend
            .attach_file(pk_item.id, &sym_dest, "text/plain")
            .await;
        assert!(sym_att_res.is_err(), "must reject symlinked attach source");

        let icon_src = dir.path().join("real-icon.png");
        std::fs::write(&icon_src, &png_bytes).unwrap();
        let sym_icon = dir.path().join("sym-icon.png");
        std::os::unix::fs::symlink(&icon_src, &sym_icon).unwrap();
        let sym_icon_res = backend.import_custom_icon_file(&sym_icon).await;
        assert!(sym_icon_res.is_err(), "must reject symlinked icon source");
    }
    backend
        .delete_attachment(pk_item.id, att_meta.attachment_id)
        .await
        .unwrap();
    backend.select_secret(pk_item.id).await.unwrap();
    assert!(backend.selected_attachments().is_empty());

    // 4. Live TOTP & atomic HOTP increment on a Login item (otpauth:// fields).
    let mut login_dto = flat_create(
        "web/example",
        "login",
        b"login-pass-2026",
        None,
        vec![
            field("totp", &totp_uri("SHA1"), true, FieldTypeHint::Totp),
            field("hotp", &hotp_uri(0), true, FieldTypeHint::Hotp),
        ],
        vec![],
    );
    login_dto.username = Some("alice".to_owned());
    login_dto.url = Some("https://vault.example.com".to_owned());
    login_dto.icon_id = Some("globe".to_owned());
    let login_item = backend.create_secret(login_dto).await.unwrap();
    let totp = backend.compute_totp(login_item.id).await.unwrap();
    assert_eq!(totp.code.as_str().len(), 6);
    let totp_exp = backend.totp_expires_at().unwrap();
    assert!(!backend.expire_stale_totp_at(totp_exp - 1));
    assert!(backend.totp_code().is_some());
    assert!(backend.expire_stale_totp_at(totp_exp));
    assert!(backend.totp_code().is_none());
    // Recompute before HOTP increment check.
    let _ = backend.compute_totp(login_item.id).await.unwrap();

    let otp_secret = SecretBytes::from_slice(OTP_SECRET_RAW);
    let expected_h0 = compute_hotp(OtpAlgorithm::Sha1, &otp_secret, 0, 6).unwrap();
    let expected_h1 = compute_hotp(OtpAlgorithm::Sha1, &otp_secret, 1, 6).unwrap();
    let actual_h0 = backend.advance_hotp(login_item.id).await.unwrap().clone();
    assert_eq!(actual_h0.as_str(), expected_h0.as_str());
    let actual_h1 = backend.advance_hotp(login_item.id).await.unwrap().clone();
    assert_eq!(actual_h1.as_str(), expected_h1.as_str());

    // 5. CSPRNG Password & Diceware Generator + Offline Breach Check.
    let gen_pw = backend
        .generate_password(&PasswordGenConfig::default())
        .unwrap()
        .value
        .clone();
    assert_eq!(gen_pw.as_str().len(), 24);
    let gen_phrase = backend
        .generate_passphrase(&PassphraseGenConfig::default())
        .unwrap()
        .value
        .clone();
    assert_eq!(gen_phrase.as_str().split('-').count(), 6);

    let bad_pw = SecretBytes::from_slice(b"compromised-test-pw-99");
    let split = sha1_prefix_and_suffix(&bad_pw);
    let hashlist_path = dir.path().join("hibp-sorted.txt");
    std::fs::write(
        &hashlist_path,
        format!(
            "0000000000000000000000000000000000000000:1\n{}{}:42\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:1\n",
            split.prefix(),
            split.suffix_str()
        ),
    )
    .unwrap();
    let bad_res = backend
        .check_password_breach_offline(&bad_pw, &hashlist_path)
        .unwrap();
    assert!(bad_res.compromised);
    assert_eq!(bad_res.count, 42);
    let safe_res = backend
        .check_password_breach_offline(&SecretBytes::from_slice(gen_pw.as_bytes()), &hashlist_path)
        .unwrap();
    assert!(!safe_res.compromised);

    // 6. Agent Policy CRUD + show-once vgc_* token mint.
    backend
        .create_or_update_agent_policy(
            "ci-read",
            Some("CI runner"),
            GrantEffect::Allow,
            None,
            true,
            None,
            Some("**".to_owned()),
            None,
            None,
            vec!["password".to_owned()],
            true,
            true,
            false,
            false,
            vec!["/usr/bin/curl".to_owned()],
        )
        .await
        .unwrap();
    assert_eq!(backend.agent_policies().len(), 1);
    let pol_id = backend.agent_policies()[0].id;
    let pol_rv = backend.agent_policies()[0].row_version;

    let issued = backend
        .issue_agent_token("ci-bot", &[pol_id], None, Some(5))
        .await
        .unwrap();
    let tok_id = issued.token_id;
    let raw_tok_copy = issued.raw_token.as_str().to_owned();
    assert!(raw_tok_copy.starts_with("vgc_"));
    assert!(!format!("{backend:?}").contains(&raw_tok_copy));
    let tok_rv = backend.agent_tokens()[0].row_version;
    backend.revoke_agent_token(tok_id, tok_rv).await.unwrap();
    assert!(backend.agent_tokens()[0].revoked_at.is_some());
    backend.revoke_agent_policy(pol_id, pol_rv).await.unwrap();
    assert!(backend.agent_policies()[0].revoked_at.is_some());

    // 7. age VGA2 Export / Import + .vgdb Merge into personal.vgdb.
    let age_id = AgeKey::generate().expect("generate age key");
    let age_recip = age_id.public_key.clone();
    let age_sec = SecretText::new(&age_id.private_key);
    let age_path = dir.path().join("work-default.vga2.age");
    backend
        .export_vault_age(
            &age_path,
            &AgeExportTarget::X25519Recipients(vec![age_recip]),
            true,
        )
        .await
        .unwrap();
    assert!(age_path.exists());

    // Switch to "personal" and unlock purely via cached password in OS Keyring!
    backend.switch_vgdb_profile("personal").await.unwrap();
    backend
        .unlock_with_factors(
            &db2, None, None, None, None, true, false, 1, false, None, false,
        )
        .await
        .unwrap();
    let imp_report = backend
        .import_vault_age(
            &age_path,
            &AgeImportIdentity::X25519Identity(age_sec),
            MergeStrategy::KeepBoth,
        )
        .await
        .unwrap();
    assert!(imp_report.created >= 3);

    // Add a unique entry in personal.vgdb, then switch to work.vgdb and merge_vgdb_file!
    backend
        .create_secret(flat_create(
            "personal/only-in-personal",
            "api_key",
            b"personal-val",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();

    backend.switch_vgdb_profile("work").await.unwrap();
    backend
        .unlock_with_factors(
            &db1,
            None,
            Some(&pw1),
            None,
            None,
            true,
            false,
            1,
            false,
            None,
            false,
        )
        .await
        .unwrap();
    // Reject self-merge & symlinked source .vgdb.
    let self_merge = backend
        .merge_vgdb_file(&db1, Some(&pw1), None, None, MergeStrategy::KeepBoth, false)
        .await;
    assert!(matches!(self_merge, Err(ClientError::InvalidInput(_))));
    #[cfg(unix)]
    {
        let sym_vgdb = dir.path().join("sym-merge.vgdb");
        std::os::unix::fs::symlink(&db2, &sym_vgdb).unwrap();
        let sym_merge = backend
            .merge_vgdb_file(
                &sym_vgdb,
                Some(&pw2),
                None,
                None,
                MergeStrategy::KeepBoth,
                false,
            )
            .await;
        assert!(sym_merge.is_err());
    }

    let merge_report = backend
        .merge_vgdb_file(
            &db2,
            Some(&pw2),
            None,
            None,
            MergeStrategy::PreferNewer,
            false,
        )
        .await
        .unwrap();
    assert!(merge_report.created >= 1);
    assert!(
        backend
            .all_vault_secrets()
            .iter()
            .any(|it| it.key == "personal/only-in-personal")
    );

    // 8. Shared DaemonServer unlock, list, reveal, and lock.
    let daemon_dir = dir.path().join("daemon-run");
    let daemon = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: daemon_dir.clone(),
            default_idle_lock_secs: 600,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
            ssh_agent_enabled: true,
            ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .unwrap();

    backend.lock();
    let ping = backend.connect_daemon(Some(&daemon_dir)).await.unwrap();
    assert!(ping.unlocked_dbs.is_empty());
    backend
        .unlock_with_factors(
            &db2,
            None,
            Some(&pw2),
            None,
            None,
            false,
            false,
            1,
            false,
            None,
            false,
        )
        .await
        .unwrap();
    assert!(backend.is_local_unlocked());
    assert!(backend.is_daemon_unlocked());
    assert!(!backend.vaults().is_empty());
    assert!(!backend.all_vault_secrets().is_empty());
    assert_eq!(daemon.unlocked_db_paths().await.len(), 1);

    // Reject merge_vgdb_file while in daemon-only mode without direct local unlock.
    let daemon_merge_err = backend
        .merge_vgdb_file(&db1, Some(&pw1), None, None, MergeStrategy::KeepBoth, false)
        .await;
    assert!(matches!(
        daemon_merge_err,
        Err(ClientError::InvalidInput(_))
    ));

    // Verify disconnect_daemon clears all stale cached state (vaults/items/policies/icons/tags/audit).
    backend.disconnect_daemon();
    assert!(!backend.is_daemon_connected());
    assert!(!backend.is_daemon_unlocked());
    assert!(backend.vaults().is_empty());
    assert!(backend.secrets().is_empty());
    assert!(backend.agent_policies().is_empty());
    assert!(backend.icons().is_empty());
    assert!(backend.vault_tags().is_empty());
    assert!(backend.audit().is_empty());

    // Reconnect and exercise lock_daemon_and_local cleanly.
    let _ = backend.connect_daemon(Some(&daemon_dir)).await.unwrap();
    assert!(backend.is_daemon_unlocked());
    backend.lock_daemon_and_local().await.unwrap();
    assert!(!backend.is_local_unlocked());
    assert!(daemon.unlocked_db_paths().await.is_empty());
    daemon.shutdown().await;
    let _ = default_vault_id;
}
#[test]
fn headless_rune_v2_rich_panels_a11y_hygiene_and_wipe_on_lock() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ui-v2.vgdb");
    let pw = SecretBytes::from_slice(b"ui-v2-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    let (vault_id, login_id, pk_id, pk_priv_hex) = rt_tokio.block_on(async {
        backend
            .init_vgdb(
                None,
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        let vid = backend.selected_vault_id().unwrap();
        let png_bytes = make_test_png_4x4();
        let _icon = backend.import_custom_icon_bytes(&png_bytes).await.unwrap();

        let mut login_dto = flat_create(
            "corp/sso",
            "login",
            b"RevealedLoginSecret#77",
            None,
            vec![
                field("totp", &totp_uri("SHA1"), true, FieldTypeHint::Totp),
                field("backup_pin", "PIN-9944", true, FieldTypeHint::Password),
            ],
            vec![tag("env=prod")],
        );
        login_dto.username = Some("sso-alice".to_owned());
        login_dto.url = Some("https://sso.example.com".to_owned());
        let login = backend.create_secret(login_dto).await.unwrap();
        let (pk_item, pk_body) = backend
            .create_passkey_secret(
                "passkeys/sso",
                "sso.example.com",
                "Corp",
                "alice",
                PasskeyAlg::Es256,
            )
            .await
            .unwrap();
        let pk_priv_hex: String = pk_body
            .private_key
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        (vid, login.id, pk_item.id, pk_priv_hex)
    });

    let rt_tokio_handle = Arc::clone(&rt_tokio);

    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Verify cached icon Pixels count, passkey reveal -> assert ZERO Passkey private_key hex or Login secret/TOTP in AccessKit!
    assert_eq!(rt.state.cached_icon_pixel_count(), 1);
    assert_eq!(rt.state.cached_icon_sha_count(), 1);
    let pk_key = format!("entry-{pk_id}");
    rt.update(|s, _| s.backend.set_group_filter(None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&pk_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let pk_rev = rt.state.backend.revealed().unwrap();
    assert!(!pk_rev.as_display_text().contains(&pk_priv_hex));
    assert!(
        !rt.accessibility_json().to_string().contains(&pk_priv_hex),
        "AccessKit must NEVER expose Passkey private_key hex"
    );

    let tree = rt.accessibility_json();
    // Passkeys are a sealed field on `login` secrets in Mark 2 (no standalone chip).
    assert!(find_a11y_node(&tree, "kind-login").is_some());
    assert!(find_a11y_node(&tree, "kind-passkey").is_none());
    let login_key = format!("entry-{login_id}");
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-totp-btn", Ak::Click, None));
    rt.frame(0.0);

    let totp_plain = rt
        .state
        .backend
        .totp_code()
        .unwrap()
        .code
        .as_str()
        .to_owned();
    assert_eq!(totp_plain.len(), 6);

    let tree_detail = rt.accessibility_json();
    assert!(find_a11y_node(&tree_detail, "detail-reveal-toggle-btn").is_some());
    let dump_detail = tree_detail.to_string();
    assert!(!dump_detail.contains("RevealedLoginSecret#77"));
    assert!(!dump_detail.contains("PIN-9944"));
    assert!(
        !dump_detail.contains(&totp_plain),
        "AccessKit must NEVER expose cached TOTP code"
    );

    // 2. Generator panel -> generate CSPRNG password -> assert ZERO plaintext in AccessKit!
    click_tools_item(&mut rt, "generator-btn");
    assert!(rt.accessibility_action("generate-secret-btn", Ak::Click, None));
    rt.frame(0.0);
    let gen_plain = rt
        .state
        .backend
        .generated_secret()
        .unwrap()
        .value
        .as_str()
        .to_owned();
    let tree_gen = rt.accessibility_json();
    assert!(find_a11y_node(&tree_gen, "generated-secret-box").is_some());
    assert!(
        !tree_gen.to_string().contains(&gen_plain),
        "AccessKit must NEVER expose generated password"
    );

    // 3. Agent Policies panel -> create policy + mint show-once vgc_* token -> assert ZERO plaintext in AccessKit!
    click_tools_item(&mut rt, "agent-policies-btn");
    rt.update(|s, _| {
        s.policy_name_edit.replace_text("ci-deploy");
        s.agent_token_label_edit.replace_text("agent-ci");
    });
    assert!(rt.accessibility_action("create-policy-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("mint-agent-token-btn", Ak::Click, None));
    rt.frame(0.0);
    let vgc_plain = rt
        .state
        .backend
        .last_issued_agent_token()
        .unwrap()
        .raw_token
        .as_str()
        .to_owned();
    assert!(vgc_plain.starts_with("vgc_"));
    let tree_agent = rt.accessibility_json();
    assert!(find_a11y_node(&tree_agent, "issued-agent-token-box").is_some());
    assert!(
        !tree_agent.to_string().contains(&vgc_plain),
        "AccessKit must NEVER expose show-once vgc_* token"
    );

    // 4. Full headless GPU render of the v2 UI.
    rt.settle_all();
    rt.frame(0.0);
    let gpu = Gpu::headless();
    let mut renderer = Renderer::new(&gpu.device, OFFSCREEN_FORMAT);
    let target = Offscreen::new(&gpu.device, 1280, 820);
    renderer.prepare(
        &gpu.device,
        &gpu.queue,
        &mut rt.text.atlas,
        &rt.instances,
        (1280, 820),
    );
    let mut encoder = gpu.device.create_command_encoder(&Default::default());
    renderer.draw(&mut encoder, &target.view, [0.0; 4]);
    target.copy(&mut encoder);
    gpu.queue.submit([encoder.finish()]);
    let pixels = target.read(&gpu.device);
    assert_eq!(pixels.len(), 1280 * 820 * 4);

    // 5. Populate revealed secret + TOTP + active_copy + generated password + vgc_* token together,
    // then call on_lock() and assert EVERY SINGLE ONE is wiped!
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-totp-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-copy-btn", Ak::Click, None));
    rt.frame(0.0);

    let policy_id = rt.state.backend.agent_policies()[0].id;
    rt_tokio_handle.block_on(async {
        rt.state
            .backend
            .issue_agent_token("lock-wipe-check", &[policy_id], None, None)
            .await
            .unwrap();
    });
    rt.update(|s, _tx| {
        s.backend
            .generate_password(&PasswordGenConfig::default())
            .unwrap();
        s.local_passphrase_edit.replace_text("pw-sensitive");
        s.local_recovery_hex_edit.replace_text("deadbeef");
        s.local_fido2_cred_hex_edit.replace_text("abcd1234");
        s.editor.value_edit.replace_text("entry-secret-tmp");
        s.editor.username_edit.replace_text("user-tmp");
        s.editor.url_edit.replace_text("https://secret.example");
        s.editor.notes_edit.replace_text("entry-notes-tmp");
        s.custom_field_value_edit.replace_text("cf-secret-tmp");
        s.age_export_passphrase_edit.replace_text("age-exp-pass");
        s.age_import_secret_edit
            .replace_text("AGE-SECRET-KEY-1QQQQQQQQQQQQ");
        s.age_import_ssh_path_edit
            .replace_text("/tmp/id_ed25519_tmp");
        s.merge_vgdb_passphrase_edit.replace_text("merge-vgdb-pass");
        s.remote_auth_secret_edit.replace_text("remote-auth-pass");
        s.remote_unlock_secret_edit
            .replace_text("remote-unlock-key");
    });
    assert!(rt.state.backend.revealed().is_some());
    assert!(rt.state.backend.totp_code().is_some());
    assert!(rt.state.backend.generated_secret().is_some());
    assert!(rt.state.backend.last_issued_agent_token().is_some());
    assert!(rt.state.active_copy.is_some());

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.backend.totp_code().is_none());
    assert!(rt.state.backend.hotp_code().is_none());
    assert!(rt.state.backend.generated_secret().is_none());
    assert!(rt.state.backend.last_issued_agent_token().is_none());
    assert!(rt.state.active_copy.is_none());
    assert_eq!(rt.state.cached_icon_pixel_count(), 0);
    assert_eq!(rt.state.cached_icon_sha_count(), 0);
    assert!(rt.state.local_passphrase_edit.text.is_empty());
    assert!(rt.state.local_recovery_hex_edit.text.is_empty());
    assert!(rt.state.local_fido2_cred_hex_edit.text.is_empty());
    assert!(rt.state.editor.value_edit.text.is_empty());
    assert!(rt.state.editor.username_edit.text.is_empty());
    assert!(rt.state.editor.url_edit.text.is_empty());
    assert!(rt.state.editor.notes_edit.text.is_empty());
    assert!(rt.state.custom_field_value_edit.text.is_empty());
    assert!(rt.state.age_export_passphrase_edit.text.is_empty());
    assert!(rt.state.age_import_secret_edit.text.is_empty());
    assert!(rt.state.age_import_ssh_path_edit.text.is_empty());
    assert!(rt.state.merge_vgdb_passphrase_edit.text.is_empty());
    assert!(rt.state.remote_auth_secret_edit.text.is_empty());
    assert!(rt.state.remote_unlock_secret_edit.text.is_empty());
    let _ = vault_id;
}
#[test]
fn headless_rune_v2_wipe_on_switch_hotp_age_merge_and_daemon_put() {
    let dir = tempdir().unwrap();
    let db_main = dir.path().join("main-ui.vgdb");
    let db_other = dir.path().join("other-ui.vgdb");
    let pw = SecretBytes::from_slice(b"ui-v2-extra-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    // Prepare secondary .vgdb for merge UI testing.
    let mut other_backend = DesktopBackend::new();
    rt_tokio.block_on(async {
        other_backend
            .init_vgdb(
                None,
                &db_other,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        other_backend
            .create_secret(flat_create(
                "incoming/merged-from-ui",
                "api_key",
                b"merged-secret-payload",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        other_backend.lock();
    });

    // Initialize main .vgdb with a Login (TOTP + HOTP) and a second secret.
    // Mark 2 local `.vgdb` is single-vault: a second local vault is refused.
    let mut backend = DesktopBackend::new();
    let (v1_id, login_id, secret_id) = rt_tokio.block_on(async {
        backend
            .init_vgdb(
                None,
                &db_main,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        let v1 = backend.selected_vault_id().unwrap();
        assert!(matches!(
            backend
                .create_vault("second", "Second Vault", None, VaultKind::Personal)
                .await,
            Err(ClientError::Unsupported(_))
        ));

        let mut login_dto = flat_create(
            "corp/hotp-login",
            "login",
            b"SwitchWipeSecret#1",
            None,
            vec![
                field("totp", &totp_uri("SHA1"), true, FieldTypeHint::Totp),
                field("hotp", &hotp_uri(0), true, FieldTypeHint::Hotp),
            ],
            vec![tag("env=prod")],
        );
        login_dto.username = Some("bob".to_owned());
        let login = backend.create_secret(login_dto).await.unwrap();
        let sec = backend
            .create_secret(flat_create(
                "corp/other-secret",
                "api_key",
                b"other-secret-val",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        (v1, login.id, sec.id)
    });

    let rt_tokio_handle = Arc::clone(&rt_tokio);
    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // A. HOTP increment via UI + AccessKit redaction.
    let login_key = format!("entry-{login_id}");
    let secret_key = format!("entry-{secret_id}");
    rt.update(|s, _| s.backend.set_group_filter(None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-hotp-btn", Ak::Click, None));
    rt.frame(0.0);
    let h0 = compute_hotp(
        OtpAlgorithm::Sha1,
        &SecretBytes::from_slice(OTP_SECRET_RAW),
        0,
        6,
    )
    .unwrap();
    let h0_actual = rt.state.backend.hotp_code().unwrap().as_str().to_owned();
    assert_eq!(h0_actual, h0.as_str());
    let hotp_tree = rt.accessibility_json();
    assert!(!hotp_tree.to_string().contains(&h0_actual));

    assert!(rt.accessibility_action("detail-hotp-btn", Ak::Click, None));
    rt.frame(0.0);
    let h1 = compute_hotp(
        OtpAlgorithm::Sha1,
        &SecretBytes::from_slice(OTP_SECRET_RAW),
        1,
        6,
    )
    .unwrap();
    assert_eq!(rt.state.backend.hotp_code().unwrap().as_str(), h1.as_str());

    // B. Wipe-on-switch checks (entry switch, kind filter change, pane switch, group switch).
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-totp-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_some());
    assert!(rt.state.backend.totp_code().is_some());
    // 1. Entry switch wipes revealed & TOTP/HOTP.
    assert!(rt.accessibility_action(&secret_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.backend.totp_code().is_none());
    assert!(rt.state.backend.hotp_code().is_none());

    // 2. Filter chip change wipes revealed & TOTP.
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("kind-login", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.accessibility_action("kind-all", Ak::Click, None));
    rt.frame(0.0);

    // 3. Pane switch wipes generated password / revealed state.
    click_tools_item(&mut rt, "generator-btn");
    assert!(rt.accessibility_action("generate-secret-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.generated_secret().is_some());
    click_tools_item(&mut rt, "import-export-merge-btn");
    assert!(rt.state.backend.generated_secret().is_none());

    // 4. Group-scope switch wipes transient secrets cleanly.
    rt_tokio_handle.block_on(async {
        rt.state.backend.reveal_secret(login_id).await.unwrap();
    });
    assert!(rt.state.backend.revealed().is_some());
    assert!(rt.accessibility_action("group-root", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());
    rt.update(|s, _| s.backend.set_group_filter(None));
    rt.frame(0.0);

    // C. .age (VGA2) export/import + .vgdb merge via UI.
    let age_out = dir.path().join("ui-export.vga2.age");
    click_tools_item(&mut rt, "import-export-merge-btn");
    rt.update(|s, _tx| {
        s.age_export_mode_idx = 2;
        s.age_export_path_edit
            .replace_text(age_out.to_str().unwrap());
        s.age_export_passphrase_edit
            .replace_text("age-ui-passphrase");
        s.age_import_mode_idx = 2;
        s.age_import_path_edit
            .replace_text(age_out.to_str().unwrap());
        s.age_import_secret_edit.replace_text("age-ui-passphrase");
        s.merge_vgdb_path_edit
            .replace_text(db_other.to_str().unwrap());
        s.merge_vgdb_passphrase_edit
            .replace_text("ui-v2-extra-passphrase-2026");
    });
    assert!(rt.accessibility_action("export-age-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(age_out.exists());
    assert!(rt.state.age_export_passphrase_edit.text.is_empty());

    assert!(rt.accessibility_action("import-age-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.age_import_secret_edit.text.is_empty());
    assert!(rt.state.backend.last_merge_report().is_some());

    assert!(rt.accessibility_action("merge-vgdb-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.merge_vgdb_passphrase_edit.text.is_empty());
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|it| it.key == "incoming/merged-from-ui")
    );
    assert!(find_a11y_node(&rt.accessibility_json(), "merge-report-card").is_some());

    // D. Shared DaemonServer mode: "Daemon Unlocked" header state + daemon PutSecret via UI.
    let daemon_dir = dir.path().join("ui-daemon");
    let daemon = rt_tokio_handle.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: daemon_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: false,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            Arc::new(InMemoryClipboard::new()),
        )
        .unwrap()
    });

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt_tokio_handle.block_on(async {
        let _ = rt
            .state
            .backend
            .connect_daemon(Some(&daemon_dir))
            .await
            .unwrap();
        rt.state
            .backend
            .unlock_with_factors(
                &db_main,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                false,
            )
            .await
            .unwrap();
    });
    rt.update(|_, _| {});
    rt.frame(0.0);
    assert!(rt.state.backend.is_daemon_unlocked());
    assert!(
        find_a11y_node(&rt.accessibility_json(), "status-badge").is_none(),
        "normal daemon unlock must not add a redundant status badge"
    );

    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _tx| {
        s.editor.secret_type = "api_key".to_owned();
        s.editor.leaf_key_edit.replace_text("daemon-ui-entry");
        s.editor.value_edit.replace_text("daemon-secret-999");
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|it| it.leaf_key == "daemon-ui-entry" && it.key == "daemon-ui-entry"),
        "daemon PutSecret via editor submit must create item with canonical key"
    );
    assert!(rt.state.editor.value_edit.text.is_empty());

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt_tokio_handle.block_on(async {
        daemon.shutdown().await;
    });
    let _ = v1_id;
}
#[test]
fn l45b_search_and_filters_are_purely_in_memory_without_redecryption() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("search-perf.vgdb");
    let pw = SecretBytes::from_slice(b"search-perf-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    let (_vault_id, folder_id) = rt_tokio.block_on(async {
        backend
            .init_vgdb(
                None,
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        let vid = backend.selected_vault_id().unwrap();
        let grp = backend
            .create_group(None, "Backend", Some("backend"), None, 0)
            .await
            .unwrap();

        // Mark 2 search covers canonical key / leaf / tags / username (no titles).
        let mut s1_dto = flat_create(
            "backend/stripe-token",
            "api_key",
            b"sec-1",
            None,
            vec![],
            vec![tag("env=prod"), tag("team=core")],
        );
        s1_dto.key = None;
        s1_dto.group_id = Some(grp.id);
        s1_dto.leaf_key = Some("stripe-token".to_owned());
        s1_dto.create_missing_groups = false;
        backend.create_secret(s1_dto).await.unwrap();

        let mut s2_dto = flat_create(
            "db-login",
            "login",
            b"pgpass-123",
            None,
            vec![],
            vec![tag("env=staging")],
        );
        s2_dto.username = Some("postgres-admin".to_owned());
        backend.create_secret(s2_dto).await.unwrap();

        let mut s3_dto = flat_create(
            "backend/runbooks",
            "api_key",
            b"step 1",
            None,
            vec![],
            vec![],
        );
        s3_dto.key = None;
        s3_dto.group_id = Some(grp.id);
        s3_dto.leaf_key = Some("runbooks".to_owned());
        s3_dto.create_missing_groups = false;
        backend.create_secret(s3_dto).await.unwrap();

        (vid, grp.id)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let baseline_refreshes = rt.state.backend.vault_refresh_count();
    // Default directory is the vault root: only `db-login` is ungrouped.
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key, "db-login");
    assert_eq!(rt.state.backend.vault_tags().len(), 3);

    // Simulate repeated search keystrokes via `refresh_secrets_from_search` (the `on_change` handler)
    // and verify ZERO DB queries / decryptions occur while filtering in memory.
    for (typed, expected_count) in [
        ("s", 3usize),       // backend/stripe-token + db-login (env=staging) + backend/runbook
        ("stripe", 1),       // backend/stripe-token (key/leaf match)
        ("stripe-token", 1), // leaf match
        ("POSTGRES", 1),     // postgres-admin (case-insensitive username match)
        ("backend/stripe", 1), // canonical key match
        ("nonexistent", 0),  // empty match
        ("", 1),             // cleared search returns to the vault root
    ] {
        rt.update(|s, _tx| {
            s.search_edit.replace_text(typed);
            s.refresh_secrets_from_search();
        });
        rt.frame(0.0);
        assert_eq!(
            rt.state.backend.secrets().len(),
            expected_count,
            "search '{typed}' mismatch"
        );
        assert_eq!(
            rt.state.backend.vault_refresh_count(),
            baseline_refreshes,
            "search keystroke '{typed}' must NOT re-query or re-decrypt vault items"
        );
    }

    // Flat K/V matches every group while the stored directory stays at the root.
    rt.update(|s, _| s.set_secret_view_mode(SecretViewMode::FlatKv));
    assert_eq!(rt.state.backend.secrets().len(), 3);
    rt.update(|s, _| s.set_secret_view_mode(SecretViewMode::Tree));
    assert_eq!(rt.state.backend.secrets().len(), 1);

    // Template-type, group, and KV tag filters must also run purely in memory.
    rt.update(|s, _| s.backend.set_secret_type_filter(Some("login")));
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key, "db-login");
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    rt.update(|s, _| {
        s.backend.set_secret_type_filter(None);
        s.backend.set_group_filter(Some(folder_id));
    });
    assert_eq!(rt.state.backend.secrets().len(), 2);
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    rt.update(|s, _| {
        s.backend.set_group_filter(None);
        s.backend.set_tag_filter(Some(tag("env=prod")));
    });
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key, "backend/stripe-token");
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    // Exact `key=value` tag filter for the staging value.
    rt.update(|s, _| s.backend.set_tag_filter(Some(tag("env=staging"))));
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key, "db-login");
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    // Locking clears cached items, tags, and vault state completely.
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    assert!(rt.state.backend.secrets().is_empty());
    assert!(rt.state.backend.vault_tags().is_empty());
    assert!(rt.state.backend.vaults().is_empty());
}
#[test]
fn l45b_hardware_factor_enforcement_on_create_and_unlock_no_silent_1fa_downgrade() {
    use vaelguard_client::list_unlock_slot_hints;
    use vaelguard_core::LocalFactorKind;
    use vaelguard_seal::LocalFactorInput;

    let dir = tempdir().unwrap();
    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let yk = Arc::new(SoftwareYubiKeyProvider::new(KeyBytes::new([0x44; 32])));
    let fido = Arc::new(SoftwareFido2Provider::new(KeyBytes::new([0x88; 32])));

    // 1. Pre-validation & missing hardware factors MUST fail closed BEFORE creating any .vgdb on disk.
    //    Mark 2: YubiKey enrollment at init is unsupported (domain-bound challenge depends on the
    //    sealed slot manifest) and FIDO2 enrollment requires pre-evaluated PRF factor bytes.
    let orphan_no_yk = dir.path().join("orphan-no-yk.vgdb");
    let orphan_bad_alias = dir.path().join("orphan-bad-alias.vgdb");
    let orphan_short_pw = dir.path().join("orphan-short-pw.vgdb");
    let orphan_missing_fido_cid = dir.path().join("orphan-missing-fido.vgdb");
    let strong_pw = SecretBytes::from_slice(b"hardware-enforced-pass-2026");
    let short_pw = SecretBytes::from_slice(b"short");

    rt_tokio.block_on(async {
        let mut no_hw_backend = DesktopBackend::new();
        let bad_alias_err = no_hw_backend
            .init_vgdb_with_factors(
                Some("bad alias!"),
                &orphan_bad_alias,
                "primary",
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
            )
            .await;
        assert!(bad_alias_err.is_err());
        assert!(!orphan_bad_alias.exists());

        let short_pw_err = no_hw_backend
            .init_vgdb_with_factors(
                Some("ok-alias"),
                &orphan_short_pw,
                "primary",
                Some(&short_pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
            )
            .await;
        assert!(short_pw_err.is_err());
        assert!(!orphan_short_pw.exists());

        let missing_fido_err = no_hw_backend
            .init_vgdb_with_factors(
                Some("fido"),
                &orphan_missing_fido_cid,
                "primary",
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                true,
                None,
            )
            .await;
        assert!(missing_fido_err.is_err());
        assert!(!orphan_missing_fido_cid.exists());

        let mut no_yk_backend = DesktopBackend::new();
        let no_yk_err = no_yk_backend
            .init_vgdb_with_factors(
                Some("yk"),
                &orphan_no_yk,
                "primary",
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                true,
                2,
                false,
                None,
            )
            .await;
        assert!(
            no_yk_err.is_err(),
            "YubiKey enrollment at init must fail closed in Mark 2"
        );
        assert!(
            !orphan_no_yk.exists(),
            "failed YubiKey create must leave zero orphan .vgdb files"
        );
    });

    // 2. UI hardware create attempts fail closed (never silently creating a 1FA DB).
    let hw_db = dir.path().join("hw-ui-created.vgdb");
    let mut backend = DesktopBackend::new();
    backend.set_providers(Some(yk.clone()), Some(fido.clone()), None);
    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // Invalid FIDO2 hex in UI fails cleanly before touching disk.
    let invalid_hex_db = dir.path().join("invalid-hex.vgdb");
    rt.update(|s, _| {
        s.local_db_path_edit
            .replace_text(invalid_hex_db.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("hardware-enforced-pass-2026");
        s.local_use_fido2 = true;
        s.local_fido2_cred_hex_edit.replace_text("not-hex!");
    });
    assert!(rt.accessibility_action("init-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!invalid_hex_db.exists());
    assert!(!rt.state.backend.is_local_unlocked());

    // YubiKey + FIDO2 checkboxes without pre-evaluated PRF bytes also fail closed (no 1FA downgrade).
    rt.update(|s, _| {
        s.local_db_path_edit.replace_text(hw_db.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("hardware-enforced-pass-2026");
        s.local_use_yubikey = true;
        s.local_yubikey_slot = 2;
        s.local_use_fido2 = true;
        s.local_fido2_cred_hex_edit.replace_text("deadbeefcafebabe");
    });
    assert!(rt.accessibility_action("init-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        !rt.state.backend.is_local_unlocked(),
        "hardware create without evaluable PRF must never silently create a 1FA vault"
    );
    assert!(!hw_db.exists());

    // 3. Enroll a password+FIDO2 slot with pre-evaluated PRF bytes (Mark 2 enrollment semantics).
    let cred_id: [u8; 8] = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe];
    let prf_bytes = rt_tokio
        .block_on(fido.evaluate_prf(&cred_id, &[0x22u8; 32]))
        .unwrap();
    rt_tokio.block_on(async {
        let mut hw_backend = DesktopBackend::new();
        hw_backend.set_providers(Some(yk.clone()), Some(fido.clone()), None);
        hw_backend
            .init_vgdb_with_factors_and_options(
                None,
                &hw_db,
                "primary",
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                Some(&prf_bytes),
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                true,
                Some(&cred_id),
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .expect("password+FIDO2 PRF enrollment succeeds");
        assert!(hw_backend.is_local_unlocked());
        hw_backend.lock();

        let hints = list_unlock_slot_hints(&hw_db, false).await.unwrap();
        assert_eq!(hints.len(), 1);
        assert!(hints[0].factors.iter().any(|f| {
            f.kind == LocalFactorKind::Fido2HmacSecret
                && f.fido2_credential_id.as_deref() == Some(b"\xde\xad\xbe\xef\xca\xfe\xba\xbe")
        }));
    });

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);

    // 4. Direct-factor unlock with the enrolled PRF bytes succeeds; wrong hardware fails closed.
    rt_tokio.block_on(async {
        let direct = vaelguard_client::LocalVaultClient::unlock_with_options(
            &hw_db,
            None,
            &[
                LocalFactorInput::Password(&strong_pw),
                LocalFactorInput::Fido2HmacSecret(&prf_bytes),
            ],
            false,
            false,
        )
        .await
        .expect("direct unlock with enrolled FIDO2 PRF bytes");
        let _ = direct
            .add_unlock_slot(
                "fallback-1fa",
                &[LocalFactorInput::Password(&strong_pw)],
                TEST_PASS_PARAMS,
            )
            .await
            .unwrap();
        drop(direct);

        let mut unlock_b = DesktopBackend::new();
        unlock_b.set_providers(Some(yk.clone()), Some(fido.clone()), None);

        // Requesting a YubiKey slot that was never enrolled MUST fail closed.
        let wrong_yk_slot = unlock_b
            .unlock_with_factors(
                &hw_db,
                None,
                Some(&strong_pw),
                None,
                None,
                false,
                true,
                1,
                false,
                None,
                false,
            )
            .await;
        assert!(
            wrong_yk_slot.is_err(),
            "unlocking with unenrolled YubiKey slot 1 must fail closed"
        );
        assert!(!unlock_b.is_local_unlocked());

        // Requesting FIDO2 with a wrong hardware key MUST fail closed, NOT fall back to 1FA slot!
        let wrong_fido = Arc::new(SoftwareFido2Provider::new(KeyBytes::new([0xAA; 32])));
        unlock_b.set_providers(Some(yk.clone()), Some(wrong_fido), None);
        let wrong_fido_err = unlock_b
            .unlock_with_factors(
                &hw_db,
                None,
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                1,
                true,
                Some(&cred_id),
                false,
            )
            .await;
        assert!(
            wrong_fido_err.is_err(),
            "wrong FIDO2 token must fail closed and never fall back to 1FA password-only slot"
        );
        assert!(!unlock_b.is_local_unlocked());

        // Correct provider still cannot unlock via provider evaluation after direct-byte
        // enrollment (manifest salt differs) — and crucially never falls back to the 1FA slot.
        unlock_b.set_providers(Some(yk.clone()), Some(fido.clone()), None);
        let provider_err = unlock_b
            .unlock_with_factors(
                &hw_db,
                None,
                Some(&strong_pw),
                None,
                None,
                false,
                false,
                1,
                true,
                Some(&cred_id),
                false,
            )
            .await;
        assert!(
            provider_err.is_err(),
            "hardware-requested unlock must fail closed instead of silently using the 1FA slot"
        );
        assert!(!unlock_b.is_local_unlocked());
    });
}
#[test]
fn l45b_unified_wipe_across_disconnect_remote_lock_and_litestream_hygiene() {
    let dir = tempdir().unwrap();
    let cfg_path = dir.path().join("app").join("cfg").join("config.json");
    let db1 = dir.path().join("wipe-one.vgdb");
    let db2 = dir.path().join("wipe-two.vgdb");
    let pw = SecretBytes::from_slice(b"unified-wipe-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let (base_url, _kek, server_handle) = rt_tokio.block_on(spawn_live_server(dir.path()));
    let daemon_dir = dir.path().join("wipe-daemon");
    let clipboard = Arc::new(InMemoryClipboard::new());
    let daemon = rt_tokio.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: daemon_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: false,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            clipboard,
        )
        .unwrap()
    });

    let mut backend = DesktopBackend::new();
    let (_v1_id, login_id) = rt_tokio.block_on(async {
        backend.load_config_from(&cfg_path).unwrap();
        backend
            .init_vgdb(
                Some("one"),
                &db1,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                true,
            )
            .await
            .unwrap();
        let vid = backend.selected_vault_id().unwrap();
        let png = make_test_png_4x4();
        let _ = backend.import_custom_icon_bytes(&png).await.unwrap();
        let mut login_dto = flat_create(
            "corp/login-1",
            "login",
            b"CorpSecret#2026",
            None,
            vec![],
            vec![],
        );
        login_dto.username = Some("alice@corp".to_owned());
        let item = backend.create_secret(login_dto).await.unwrap();
        backend
            .init_vgdb(
                Some("two"),
                &db2,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
            )
            .await
            .unwrap();
        backend.switch_vgdb_profile("one").await.unwrap();
        backend
            .unlock_with_factors(
                &db1,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                false,
            )
            .await
            .unwrap();
        (vid, item.id)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. Login password is .secure() (never leaked to accessibility tree) and cleared on submit!
    //    (Mark 2 username is a plaintext metadata slot; the password value stays secure.)
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.secret_type = "login".to_owned();
        s.editor.leaf_key_edit.replace_text("ui-created-login");
        s.editor.username_edit.replace_text("HiddenUiUser#99");
        s.editor.value_edit.replace_text("HiddenUiPass#99");
    });
    rt.frame(0.0);
    let tree_json = rt.accessibility_json().to_string();
    assert!(
        !tree_json.contains("HiddenUiPass#99"),
        "login password value_edit must use .secure() and never leak into accessibility tree"
    );
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state.editor.username_edit.text.is_empty(),
        "username_edit must clear on submit"
    );
    assert!(rt.state.editor.value_edit.text.is_empty());

    // 2. Litestream replica URL inline credential rejection (generate, cache, and UI render).
    rt.update(|s, _| {
        assert!(
            s.backend
                .generate_litestream_config("s3://access:secret@bucket/path")
                .is_err()
        );
        assert!(s.backend.last_litestream_yaml().is_none());
        assert!(
            s.backend
                .generate_litestream_config("sftp://user@host/backups")
                .is_err()
        );
        assert!(s.backend.last_litestream_yaml().is_none());
        assert!(
            s.backend
                .generate_litestream_config("s3://valid-bucket/path@v1")
                .is_ok()
        );
        s.litestream_url_edit
            .replace_text("s3://akid:secretkey@evil-bucket/db");
    });
    click_tools_item(&mut rt, "backup-sync-btn");
    assert!(rt.accessibility_action("gen-litestream-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.last_litestream_yaml().is_none());
    let tree_litestream = rt.accessibility_json();
    assert!(
        find_a11y_node(&tree_litestream, "litestream-yaml-preview").is_none(),
        "Litestream YAML preview must NOT render when replica URL has inline credentials"
    );
    assert!(
        rt.state
            .status_banner
            .as_ref()
            .is_some_and(|(is_err, _)| *is_err)
    );

    // 3. Disconnect daemon via UI button clears backend caches, icon_pixel_cache, editor inputs, and clipboards.
    rt_tokio.block_on(async {
        let _ = rt
            .state
            .backend
            .connect_daemon(Some(&daemon_dir))
            .await
            .unwrap();
        rt.state
            .backend
            .unlock_with_factors(
                &db1,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                true,
            )
            .await
            .unwrap();
        rt.state.backend.reveal_secret(login_id).await.unwrap();
        rt.state
            .backend
            .daemon_clipboard_set(&SecretText::new("daemon-clip-secret"), Some(30))
            .await
            .unwrap();
    });
    rt.update(|s, tx| {
        s.editor.username_edit.replace_text("stale-user");
        let copy = tx.copy_secret("local-clip-secret", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.state.cached_icon_pixel_count() > 0);
    click_tools_item(&mut rt, "local-slots-btn");
    rt.frame(0.0);
    // Note: switch_pane clears username_edit & active_copy; repopulate right before clicking Disconnect!
    rt.update(|s, tx| {
        s.editor.username_edit.replace_text("stale-user-before-dc");
        let copy = tx.copy_secret("local-clip-secret-2", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
        rt_tokio.block_on(async {
            s.backend
                .daemon_clipboard_set(&SecretText::new("daemon-clip-2"), Some(30))
                .await
                .unwrap();
        });
    });
    assert!(rt.accessibility_action("disconnect-daemon-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_daemon_connected());
    assert!(!rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.backend.secrets().is_empty());
    assert!(rt.state.backend.vaults().is_empty());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.editor.username_edit.text.is_empty());
    assert_eq!(rt.state.cached_icon_pixel_count(), 0);
    assert_eq!(rt.state.cached_icon_sha_count(), 0);

    // 4. Remote mode: observing remote lock from status refresh AND lock/disconnect remote triggers unified wipe!
    rt_tokio.block_on(async {
        rt.state.backend.set_mode(BackendMode::Remote);
        rt.state
            .backend
            .connect_remote_password(
                &base_url,
                "owner@example.com",
                &SecretText::new("OwnerPassword#2026!"),
            )
            .await
            .unwrap();
        let rv = rt
            .state
            .backend
            .create_vault("remote-v", "Remote V", None, VaultKind::Personal)
            .await
            .unwrap();
        let ri = rt
            .state
            .backend
            .create_secret(flat_create(
                "remote/sec",
                "api_key",
                b"remote-secret-val",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        rt.state.backend.reveal_secret(ri.id).await.unwrap();
        let _ = rv;
    });
    rt.update(|s, tx| {
        s.editor.username_edit.replace_text("remote-user-secret");
        let copy = tx.copy_secret("remote-clip-secret", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.state.backend.revealed().is_some());
    assert!(!rt.state.backend.all_vault_secrets().is_empty());

    // Lock the remote server out-of-band, then refresh status in DesktopApp!
    rt_tokio.block_on(async {
        let external = RemoteClient::new(&base_url).unwrap();
        external
            .sign_in("owner@example.com", &SecretText::new("OwnerPassword#2026!"))
            .await
            .unwrap();
        let _ = external.lock_server().await.unwrap();
    });
    rt.update(|s, tx| s.refresh_remote_status(Some(tx)));
    rt.frame(0.0);
    assert!(rt.state.backend.remote_status().unwrap().locked);
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.state.backend.secrets().is_empty());
    assert!(rt.state.backend.vaults().is_empty());
    assert!(rt.state.backend.api_keys().is_empty());
    assert!(rt.state.backend.remote_audit().is_empty());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.editor.username_edit.text.is_empty());
    assert_eq!(rt.state.cached_icon_pixel_count(), 0);

    // Disconnect remote via UI button also runs unified wipe.
    click_tools_item(&mut rt, "remote-admin-btn");
    rt.update(|s, tx| {
        s.editor.username_edit.replace_text("remote-dc-user");
        let copy = tx.copy_secret("remote-dc-clip", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.accessibility_action("disconnect-remote-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_remote_connected());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.editor.username_edit.text.is_empty());

    rt_tokio.block_on(async {
        daemon.shutdown().await;
    });
    server_handle.abort();
}
#[cfg(unix)]
#[tokio::test]
async fn l45b_chunked_zeroizing_read_ancestor_symlinks_0600_and_merge_cap() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let dir = tempdir().unwrap();
    let db_path = dir.path().join("io-hardening.vgdb");
    let pw = SecretBytes::from_slice(b"io-hardening-passphrase-2026");

    let mut backend = DesktopBackend::new();
    backend
        .init_vgdb(
            None,
            &db_path,
            "primary",
            Some(&pw),
            None,
            None,
            false,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    let item = backend
        .create_secret(flat_create(
            "files/blob",
            "api_key",
            b"x",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();

    // 1. Multi-chunk (> 8192 bytes) attach + export roundtrip & explicit 0600 mode.
    let real_dir = dir.path().join("real").join("nested");
    std::fs::create_dir_all(&real_dir).unwrap();
    let payload_20k: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    let big_src = real_dir.join("big-secret.bin");
    std::fs::write(&big_src, &payload_20k).unwrap();

    let att = backend
        .attach_file(item.id, &big_src, "application/octet-stream")
        .await
        .unwrap();
    let big_dest = real_dir.join("exported.bin");
    backend
        .export_attachment(item.id, att.attachment_id, &big_dest)
        .await
        .unwrap();
    assert_eq!(std::fs::read(&big_dest).unwrap(), payload_20k);
    let mode = std::fs::symlink_metadata(&big_dest)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // 2. Multi-level symlink ancestor checks on read, write, icon import, and merge_vgdb_file.
    let sym_root = dir.path().join("sym-ancestor");
    symlink(dir.path().join("real"), &sym_root).unwrap();
    let sym_nested_src = sym_root.join("nested").join("big-secret.bin");
    let sym_nested_dest = sym_root.join("nested").join("out.bin");

    let attach_sym_err = backend
        .attach_file(item.id, &sym_nested_src, "application/octet-stream")
        .await;
    assert!(
        matches!(attach_sym_err, Err(ClientError::InvalidInput(_))),
        "attach_file must reject symlinked multi-level ancestor"
    );

    let export_sym_err = backend
        .export_attachment(item.id, att.attachment_id, &sym_nested_dest)
        .await;
    assert!(
        matches!(export_sym_err, Err(ClientError::InvalidInput(_))),
        "export_attachment must reject symlinked multi-level ancestor"
    );

    let icon_file = real_dir.join("icon.png");
    std::fs::write(&icon_file, make_test_png_4x4()).unwrap();
    let icon_sym_err = backend
        .import_custom_icon_file(sym_root.join("nested").join("icon.png"))
        .await;
    assert!(
        matches!(icon_sym_err, Err(ClientError::InvalidInput(_))),
        "import_custom_icon_file must reject symlinked multi-level ancestor"
    );

    // 3. merge_vgdb_file: symlink ancestor checks on src_path & src_keyfile_path + 256 MiB cap.
    let other_db = real_dir.join("other.vgdb");
    let mut other_b = DesktopBackend::new();
    other_b
        .init_vgdb(
            None,
            &other_db,
            "p",
            Some(&pw),
            None,
            None,
            false,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    other_b.lock();

    let merge_sym_src_err = backend
        .merge_vgdb_file(
            &sym_root.join("nested").join("other.vgdb"),
            Some(&pw),
            None,
            None,
            MergeStrategy::KeepBoth,
            false,
        )
        .await;
    assert!(matches!(
        merge_sym_src_err,
        Err(ClientError::InvalidInput(_))
    ));

    let keyfile = real_dir.join("src.key");
    std::fs::write(&keyfile, [0x77u8; 64]).unwrap();
    let merge_sym_kf_err = backend
        .merge_vgdb_file(
            &other_db,
            Some(&pw),
            Some(&sym_root.join("nested").join("src.key")),
            None,
            MergeStrategy::KeepBoth,
            false,
        )
        .await;
    assert!(matches!(
        merge_sym_kf_err,
        Err(ClientError::InvalidInput(_))
    ));

    // Oversized (> 256 MiB) source .vgdb file rejected before opening SQLite.
    let oversized_db = real_dir.join("oversized.vgdb");
    let f = std::fs::File::create(&oversized_db).unwrap();
    f.set_len(256 * 1024 * 1024 + 1).unwrap();
    drop(f);
    let oversized_err = backend
        .merge_vgdb_file(
            &oversized_db,
            Some(&pw),
            None,
            None,
            MergeStrategy::KeepBoth,
            false,
        )
        .await;
    assert!(
        matches!(
            oversized_err,
            Err(ClientError::InvalidInput("file exceeds size bound"))
        ),
        "merge_vgdb_file must enforce 256 MiB size cap, got {oversized_err:?}"
    );
}
#[test]
fn m4_default_vgdb1_creation_writes_vgdb1_zero_sidecars_and_reloads() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("default-vgdb1.vgdb");
    let pw = SecretBytes::from_slice(b"default-vgdb1-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("config.json"))
        .unwrap();
    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // Default UI create without checking FIPS Mode creates a VGDB1\0 container with zero -wal/-shm.
    rt.update(|s, _| {
        s.local_db_path_edit.replace_text(db_path.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("default-vgdb1-passphrase-2026");
    });
    assert!(rt.accessibility_action("init-local-btn", Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(!rt.state.backend.is_fips_mode());
    assert_eq!(
        rt_tokio.block_on(rt.state.backend.local_clipboard_digest_mode()),
        ClipboardDigestMode::HmacSha256
    );

    // Normal encrypted state is quiet; exceptional FIPS sessions still get a badge.
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "vgdb1-badge").is_none());
    assert!(find_a11y_node(&tree, "fips-badge").is_none());

    // Create a secret entry, then lock and verify VGDB1\0 magic and zero -wal/-shm sidecars.
    rt_tokio.block_on(async {
        rt.state
            .backend
            .create_secret(flat_create(
                "prod/db",
                "database",
                b"super-secret-value",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
    });
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);

    assert_eq!(
        sniff_container_format(&db_path).unwrap(),
        DetectedContainer::Vgdb1
    );
    let magic = std::fs::read(&db_path).unwrap();
    assert_eq!(&magic[..6], b"VGDB1\0");
    assert!(!dir.path().join("default-vgdb1.vgdb-wal").exists());
    assert!(!dir.path().join("default-vgdb1.vgdb-shm").exists());

    // Reload via UI unlock and verify item persists and require_fips=true refuses non-FIPS DB.
    rt.update(|s, _| {
        s.local_db_path_edit.replace_text(db_path.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("default-vgdb1-passphrase-2026");
    });
    assert!(rt.accessibility_action("unlock-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(!rt.state.backend.is_fips_mode());
    assert_eq!(rt.state.backend.all_vault_secrets().len(), 1);
    assert_eq!(rt.state.backend.all_vault_secrets()[0].key, "prod/db");

    // Standard VGDB1 must also reject Litestream YAML generation (UI disabled + backend error).
    click_tools_item(&mut rt, "backup-sync-btn");
    let std_backup_tree = rt.accessibility_json();
    assert!(find_a11y_node(&std_backup_tree, "litestream-vgdb1-disabled-notice").is_some());
    assert!(has_a11y_state(
        find_a11y_node(&std_backup_tree, "gen-litestream-btn").unwrap(),
        "disabled"
    ));
    let litestream_vgdb1_err = rt
        .state
        .backend
        .generate_litestream_config("s3://valid-bucket/path")
        .expect_err("generate_litestream_config must refuse standard VGDB1");
    assert!(matches!(litestream_vgdb1_err, ClientError::InvalidInput(_)));

    // require_fips unlock must refuse standard non-FIPS VGDB1 with FipsDisallowed.
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt_tokio.block_on(async {
        let mut strict_b = DesktopBackend::new();
        let err = strict_b
            .unlock_with_factors_and_options(
                &db_path,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                false,
                true,
            )
            .await
            .expect_err("require_fips must refuse non-FIPS VGDB1");
        assert!(matches!(err, ClientError::FipsDisallowed(_)));
    });

    let _ = backend;
}
#[test]
fn m4_fips_mode_ui_badge_clipboard_and_strict_non_fips_refusals() {
    let dir = tempdir().unwrap();
    let fips_db = dir.path().join("fips-vault.vgdb");
    let pw = SecretBytes::from_slice(b"fips-desktop-passphrase-2026");
    let yk = Arc::new(SoftwareYubiKeyProvider::new(KeyBytes::new([0x55; 32])));

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    // 1. Pre-create check: FIPS + YubiKey MUST refuse BEFORE touching disk.
    let yk_orphan = dir.path().join("fips-yk-orphan.vgdb");
    rt_tokio.block_on(async {
        let mut b = DesktopBackend::new();
        b.set_providers(Some(yk.clone()), None, None);
        let err = b
            .init_vgdb_with_factors_and_options(
                None,
                &yk_orphan,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                true,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Fips,
            )
            .await
            .expect_err("FIPS init with YubiKey must fail with FipsDisallowed");
        assert!(matches!(err, ClientError::FipsDisallowed(_)));
        assert!(!yk_orphan.exists());
    });

    // 2. Toggle FIPS Mode checkbox in Rune UI (auto-clears & disables YubiKey) and initialize!
    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("config.json"))
        .unwrap();
    backend.set_providers(Some(yk), None, None);
    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    rt.update(|s, _| {
        s.local_use_yubikey = true;
        s.local_db_path_edit.replace_text(fips_db.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("fips-desktop-passphrase-2026");
    });
    assert!(rt.accessibility_action("fips-mode-checkbox", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.local_fips_mode);
    assert!(!rt.state.local_use_yubikey);
    let pre_tree = rt.accessibility_json();
    assert!(find_a11y_node(&pre_tree, "yubikey-fips-disabled-notice").is_some());

    assert!(rt.accessibility_action("init-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(rt.state.backend.is_fips_mode());
    assert_eq!(
        rt_tokio.block_on(rt.state.backend.local_clipboard_digest_mode()),
        ClipboardDigestMode::HmacSha256
    );

    let probe = DesktopBackend::probe_container(&fips_db).unwrap();
    assert!(probe.is_vgdb1);
    assert!(probe.fips_mode);
    assert_eq!(
        probe.cipher_suite,
        Some(Vgdb1CipherSuite::Aes256CtrHmacSha256)
    );

    // Lock and re-unlock with require_fips-strict unlock checkbox!
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.local_fips_mode = false;
        s.local_db_path_edit.replace_text(fips_db.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("fips-desktop-passphrase-2026");
    });
    assert!(rt.accessibility_action("require-fips-unlock-checkbox", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("unlock-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_fips_mode());
    assert_eq!(
        rt_tokio.block_on(rt.state.backend.local_clipboard_digest_mode()),
        ClipboardDigestMode::HmacSha256
    );

    // 3. FIPS remains prominent; normal encryption has no redundant badge.
    let tree = rt.accessibility_json();
    assert_eq!(find_a11y_node(&tree, "fips-badge").unwrap()["name"], "FIPS");
    assert!(find_a11y_node(&tree, "vgdb1-badge").is_none());

    // 4. Verify UI disabled notices across Generator (HIBP), Import/Export (age), and Backup/Sync.
    click_tools_item(&mut rt, "generator-btn");
    let gen_tree = rt.accessibility_json();
    assert!(find_a11y_node(&gen_tree, "breach-fips-disabled-notice").is_some());
    assert!(has_a11y_state(
        find_a11y_node(&gen_tree, "check-breach-btn").unwrap(),
        "disabled"
    ));

    click_tools_item(&mut rt, "import-export-merge-btn");
    let age_tree = rt.accessibility_json();
    assert!(find_a11y_node(&age_tree, "age-fips-disabled-notice").is_some());
    assert!(has_a11y_state(
        find_a11y_node(&age_tree, "export-age-btn").unwrap(),
        "disabled"
    ));
    assert!(has_a11y_state(
        find_a11y_node(&age_tree, "import-age-btn").unwrap(),
        "disabled"
    ));

    click_tools_item(&mut rt, "backup-sync-btn");
    let backup_tree = rt.accessibility_json();
    assert!(find_a11y_node(&backup_tree, "litestream-fips-disabled-notice").is_some());
    assert!(find_a11y_node(&backup_tree, "sync-fips-disabled-notice").is_some());
    assert!(has_a11y_state(
        find_a11y_node(&backup_tree, "gen-litestream-btn").unwrap(),
        "disabled"
    ));
    assert!(has_a11y_state(
        find_a11y_node(&backup_tree, "run-sync-btn").unwrap(),
        "disabled"
    ));

    // Entry editor in FIPS: Ed25519 passkey option is disabled (ES256 only).
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| s.open_create_editor("login"));
    rt.frame(0.0);
    let pk_tree = rt.accessibility_json();
    let ed_checkbox = find_a11y_node(&pk_tree, "editor-passkey-ed25519-checkbox").unwrap();
    assert!(
        has_a11y_state(ed_checkbox, "disabled"),
        "Ed25519 passkey checkbox must be disabled in FIPS mode"
    );

    let _vid = rt.state.backend.selected_vault_id().unwrap();

    // 5. Backend MUST refuse every non-FIPS action with ClientError::FipsDisallowed!
    let age_out = dir.path().join("blocked.age");
    let hibp_file = dir.path().join("hibp.txt");
    std::fs::write(&hibp_file, b"0000000000000000000000000000000000000000:1\n").unwrap();

    rt_tokio.block_on(async {
        let b = &mut rt.state.backend;

        let age_exp_err = b
            .export_vault_age(
                &age_out,
                &AgeExportTarget::Passphrase(SecretText::new("pass")),
                true,
            )
            .await
            .expect_err("age export must fail in FIPS mode");
        assert!(matches!(age_exp_err, ClientError::FipsDisallowed(_)));
        assert!(!age_out.exists());

        let age_imp_err = b
            .import_vault_age(
                &age_out,
                &AgeImportIdentity::Passphrase(SecretText::new("pass")),
                MergeStrategy::KeepBoth,
            )
            .await
            .expect_err("age import must fail in FIPS mode");
        assert!(matches!(age_imp_err, ClientError::FipsDisallowed(_)));

        let hibp_err = b
            .check_password_breach_offline(&pw, &hibp_file)
            .expect_err("SHA-1 breach check must fail in FIPS mode");
        assert!(matches!(hibp_err, ClientError::FipsDisallowed(_)));

        let ed_pk_err = b
            .create_passkey_secret("pk/ed", "example.com", "Ex", "alice", PasskeyAlg::Ed25519)
            .await
            .expect_err("Ed25519 passkey must fail in FIPS mode");
        assert!(matches!(ed_pk_err, ClientError::FipsDisallowed(_)));

        b.create_passkey_secret("pk/es256", "example.com", "Ex", "alice", PasskeyAlg::Es256)
            .await
            .expect("ES256 passkey must succeed in FIPS mode");

        let ssh_ed_err = b
            .create_ssh_key_secret("ssh/ed", SshKeyAlg::Ed25519, "blocked", None)
            .await
            .expect_err("Ed25519 SSH key must fail in FIPS mode");
        assert!(matches!(ssh_ed_err, ClientError::FipsDisallowed(_)));

        b.create_ssh_key_secret("ssh/p256", SshKeyAlg::EcdsaNistP256, "fips-p256", None)
            .await
            .expect("P-256 SSH key must succeed in FIPS mode");

        let age_key_err = b
            .generate_and_store_key("age-key", KeyKind::X25519, KeyUsage::Age, "")
            .await
            .expect_err("KeyUsage::Age must fail in FIPS mode");
        assert!(matches!(age_key_err, ClientError::FipsDisallowed(_)));

        let mut sha1_dto = flat_create(
            "login/sha1-totp",
            "login",
            b"p",
            None,
            vec![field("totp", &totp_uri("SHA1"), true, FieldTypeHint::Totp)],
            vec![],
        );
        sha1_dto.username = Some("u".to_owned());
        let sha1_totp_err = b
            .create_secret(sha1_dto)
            .await
            .expect_err("SHA-1 TOTP must fail in FIPS mode");
        assert!(matches!(sha1_totp_err, ClientError::FipsDisallowed(_)));

        let mut sha1_hotp_dto = flat_create(
            "login/sha1-hotp",
            "login",
            b"p",
            None,
            vec![field("hotp", &hotp_uri(0), true, FieldTypeHint::Hotp)],
            vec![],
        );
        sha1_hotp_dto.username = Some("u".to_owned());
        let sha1_hotp_err = b
            .create_secret(sha1_hotp_dto)
            .await
            .expect_err("SHA-1 HOTP must fail in FIPS mode");
        assert!(matches!(sha1_hotp_err, ClientError::FipsDisallowed(_)));

        // SHA-256 TOTP succeeds in FIPS mode, and omitted-algorithm otpauth:// URI (defaults to SHA-1)
        // is rejected with FipsDisallowed.
        assert!(matches!(
            OtpAuthUri::parse_with_fips(
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP",
                true,
            ),
            Err(SealError::FipsDisallowed(_))
        ));
        let raw_otp = SecretBytes::from_slice(OTP_SECRET_RAW);
        assert!(matches!(
            compute_totp_fips(TotpAlg::Sha1.into(), &raw_otp, 60, 30, 6, true),
            Err(SealError::FipsDisallowed(_))
        ));
        assert!(matches!(
            compute_hotp_fips(TotpAlg::Sha1.into(), &raw_otp, 0, 6, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let mut sha256_dto = flat_create(
            "login/sha256-totp",
            "login",
            b"p",
            None,
            vec![field(
                "totp",
                &totp_uri("SHA256"),
                true,
                FieldTypeHint::Totp,
            )],
            vec![],
        );
        sha256_dto.username = Some("u".to_owned());
        let sha256_item = b
            .create_secret(sha256_dto)
            .await
            .expect("SHA-256 TOTP must succeed in FIPS mode");
        b.compute_totp(sha256_item.id)
            .await
            .expect("SHA-256 compute_totp succeeds in FIPS mode");

        // merge_vgdb_file refuses non-FIPS -> FIPS with FipsDisallowed, and allows FIPS -> FIPS!
        let std_src = dir.path().join("nonfips-merge-src.vgdb");
        let fips_src = dir.path().join("fips-merge-src.vgdb");
        let mut aux_b = DesktopBackend::new();
        aux_b
            .init_vgdb_with_factors_and_options(
                None,
                &std_src,
                "p",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
        aux_b.lock();
        let merge_nonfips_err = b
            .merge_vgdb_file(
                &std_src,
                Some(&pw),
                None,
                None,
                MergeStrategy::KeepBoth,
                false,
            )
            .await
            .expect_err("non-FIPS -> FIPS merge must fail with FipsDisallowed");
        assert!(matches!(merge_nonfips_err, ClientError::FipsDisallowed(_)));

        aux_b
            .init_vgdb_with_factors_and_options(
                None,
                &fips_src,
                "p",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Fips,
            )
            .await
            .unwrap();
        aux_b
            .create_secret(flat_create(
                "fips/merged-secret",
                "api_key",
                b"fips-merged",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        aux_b.lock();
        let merge_fips_rep = b
            .merge_vgdb_file(
                &fips_src,
                Some(&pw),
                None,
                None,
                MergeStrategy::KeepBoth,
                false,
            )
            .await
            .expect("FIPS -> FIPS merge must succeed");
        assert_eq!(merge_fips_rep.created, 1);

        let litestream_err = b
            .generate_litestream_config("s3://bucket/path")
            .expect_err("Litestream must fail in FIPS mode");
        assert!(matches!(litestream_err, ClientError::FipsDisallowed(_)));

        let sync_err = b
            .sync_vault_with_remote(_vid)
            .await
            .expect_err("remote sync must fail in FIPS mode");
        assert!(matches!(sync_err, ClientError::FipsDisallowed(_)));

        // TimedClipboard uses HmacSha256 when has_active_fips_session() is true.
        let _lease = b
            .local_clipboard_set(
                &SecretText::new("fips-clipboard-secret"),
                std::time::Duration::from_secs(30),
            )
            .await
            .unwrap();
        assert_eq!(
            b.local_clipboard_digest_mode().await,
            ClipboardDigestMode::HmacSha256
        );
    });

    // Omitted-algorithm otpauth:// URI in UI Login editor refuses with FIPS!
    rt.update(|s, _| {
        s.open_create_editor("login");
        s.editor.leaf_key_edit.replace_text("omitted-alg-ui");
        s.editor.username_edit.replace_text("alice");
        s.editor.value_edit.replace_text("Pass123!");
        if let Some(totp_field) = s.editor.fields.iter_mut().find(|f| f.name.text == "totp") {
            totp_field
                .value
                .replace_text("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP");
        } else {
            let mut draft = vaelguard_desktop::CustomFieldDraft::new_user(true);
            draft.name.replace_text("totp");
            draft.type_hint = FieldTypeHint::Totp;
            draft
                .value
                .replace_text("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP");
            s.editor.fields.push(draft);
        }
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .status_banner
            .as_ref()
            .is_some_and(|(is_err, msg)| *is_err && msg.contains("FIPS")),
        "omitted-algorithm otpauth URI must be refused in FIPS mode, banner: {:?}",
        rt.state.status_banner
    );

    // Switching UI to Remote mode MUST NOT bypass active local FIPS enforcement or revert clipboard!
    rt.update(|s, _| s.backend.set_mode(BackendMode::Remote));
    rt.frame(0.0);
    assert!(rt.state.backend.has_active_fips_session());
    assert_eq!(
        rt_tokio.block_on(async {
            rt.state.backend.sync_local_clipboard_digest_mode().await;
            rt.state.backend.local_clipboard_digest_mode().await
        }),
        ClipboardDigestMode::HmacSha256
    );
    let remote_mode_hibp = rt
        .state
        .backend
        .check_password_breach_offline(&pw, &hibp_file)
        .expect_err(
            "breach check must remain blocked in Remote mode when local FIPS session is open",
        );
    assert!(matches!(remote_mode_hibp, ClientError::FipsDisallowed(_)));
    let remote_mode_ls = rt
        .state
        .backend
        .generate_litestream_config("s3://bucket/path")
        .expect_err(
            "litestream must remain blocked in Remote mode when local FIPS session is open",
        );
    assert!(matches!(remote_mode_ls, ClientError::FipsDisallowed(_)));
    click_tools_item(&mut rt, "generator-btn");
    // Dirty draft guard protects the failed FIPS Login draft until explicitly discarded.
    assert!(rt.accessibility_action("editor-discard-confirm-btn", Ak::Click, None));
    rt.frame(0.0);
    let remote_gen_tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&remote_gen_tree, "fips-badge").unwrap()["name"],
        "FIPS"
    );
    assert!(has_a11y_state(
        find_a11y_node(&remote_gen_tree, "check-breach-btn").unwrap(),
        "disabled"
    ));
    // Keys domain remains available (top-level) while FIPS session is active.
    rt.update(|s, _| {
        s.set_cert_key_ui_enabled(true);
        s.set_domain_view(DomainView::Keys);
    });
    rt.frame(0.0);
    let remote_key_tree = rt.accessibility_json();
    assert!(find_a11y_node(&remote_key_tree, "keys-list").is_some());
    rt.update(|s, _| s.backend.set_mode(BackendMode::Local));
    rt.frame(0.0);

    // 6. Daemon FIPS detection via PingStatus.dbs & require_fips daemon!
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);

    let daemon_dir = dir.path().join("fips-daemon");
    let daemon = rt_tokio.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: daemon_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: true,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            Arc::new(InMemoryClipboard::new()),
        )
        .unwrap()
    });
    rt.update(|s, _| {
        rt_tokio.block_on(async {
            let ping = s.backend.connect_daemon(Some(&daemon_dir)).await.unwrap();
            assert!(ping.fips_only);
            s.backend
                .unlock_with_factors_and_options(
                    &fips_db,
                    None,
                    Some(&pw),
                    None,
                    None,
                    false,
                    false,
                    1,
                    false,
                    None,
                    false,
                    true,
                )
                .await
                .unwrap();
        });
    });
    rt.frame(0.0);
    assert!(rt.state.backend.is_daemon_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(rt.state.backend.is_fips_mode());
    assert_eq!(
        rt_tokio.block_on(rt.state.backend.local_clipboard_digest_mode()),
        ClipboardDigestMode::HmacSha256
    );
    let daemon_tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&daemon_tree, "fips-badge").unwrap()["name"],
        "FIPS"
    );
    assert!(find_a11y_node(&daemon_tree, "vgdb1-badge").is_none());

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt_tokio.block_on(daemon.shutdown());
}
#[test]
fn m4_upgrade_legacy_plaintext_vgdb_standard_and_fips_e2e() {
    let dir = tempdir().unwrap();
    let plain_std_db = dir.path().join("legacy-std.vgdb");
    let plain_fips_db = dir.path().join("legacy-fips.vgdb");
    let pw = SecretBytes::from_slice(b"legacy-upgrade-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    // 1. Create two legacy plaintext SQLite .vgdb files via PlainSqlite container mode.
    rt_tokio.block_on(async {
        let mut b1 = DesktopBackend::new();
        b1.init_vgdb_with_factors_and_options(
            None,
            &plain_std_db,
            "primary",
            Some(&pw),
            None,
            None,
            false,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
            false,
            1,
            false,
            None,
            VgdbContainerMode::PlainSqlite,
        )
        .await
        .unwrap();
        b1.create_secret(flat_create(
            "legacy/secret",
            "api_key",
            b"legacy-secret-value",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();
        b1.lock();

        let mut b2 = DesktopBackend::new();
        b2.init_vgdb_with_factors_and_options(
            None,
            &plain_fips_db,
            "primary",
            Some(&pw),
            None,
            None,
            false,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
            false,
            1,
            false,
            None,
            VgdbContainerMode::PlainSqlite,
        )
        .await
        .unwrap();
        b2.create_secret(flat_create(
            "legacy/fips-ready",
            "api_key",
            b"fips-ready-value",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();
        b2.lock();
    });

    assert_eq!(
        sniff_container_format(&plain_std_db).unwrap(),
        DetectedContainer::PlainSqlite
    );
    assert_eq!(
        sniff_container_format(&plain_fips_db).unwrap(),
        DetectedContainer::PlainSqlite
    );

    // 2. Open legacy DB in UI, see legacy-sqlite-badge + seal-legacy-vgdb-btn, and upgrade to standard VGDB1!
    let mut backend = DesktopBackend::new();
    rt_tokio.block_on(async {
        backend
            .unlock_with_factors(
                &plain_std_db,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                false,
            )
            .await
            .unwrap();
    });
    assert!(backend.is_legacy_plaintext_open());
    assert!(!backend.is_vgdb1_container());

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    let legacy_tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&legacy_tree, "legacy-sqlite-badge").unwrap()["name"],
        "Legacy SQLite"
    );

    click_tools_item(&mut rt, "backup-sync-btn");
    assert!(rt.accessibility_action("goto-seal-legacy-btn", Ak::Click, None));
    rt.frame(0.0);

    let unlock_tree = rt.accessibility_json();
    assert!(find_a11y_node(&unlock_tree, "legacy-upgrade-card").is_some());
    assert!(find_a11y_node(&unlock_tree, "upgrade-to-fips-checkbox").is_some());
    assert!(find_a11y_node(&unlock_tree, "seal-legacy-vgdb-btn").is_some());

    rt.update(|s, _| {
        s.local_passphrase_edit
            .replace_text("legacy-upgrade-passphrase-2026");
    });
    assert!(rt.accessibility_action("seal-legacy-vgdb-btn", Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(!rt.state.backend.is_fips_mode());
    assert!(!rt.state.backend.is_legacy_plaintext_open());
    assert_eq!(
        sniff_container_format(&plain_std_db).unwrap(),
        DetectedContainer::Vgdb1
    );
    assert_eq!(rt.state.backend.all_vault_secrets().len(), 1);
    assert_eq!(rt.state.backend.all_vault_secrets()[0].key, "legacy/secret");

    // 3. Upgrade second legacy plaintext DB to FIPS VGDB1 via UI checkbox + seal-legacy-vgdb-btn!
    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.local_db_path_edit
            .replace_text(plain_fips_db.to_str().unwrap());
        s.local_passphrase_edit
            .replace_text("legacy-upgrade-passphrase-2026");
    });
    assert!(rt.accessibility_action("unlock-local-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.is_legacy_plaintext_open());

    rt.update(|s, _| s.switch_pane(RightPaneView::LocalUnlock));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.local_passphrase_edit
            .replace_text("legacy-upgrade-passphrase-2026");
    });
    assert!(rt.accessibility_action("upgrade-to-fips-checkbox", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("seal-legacy-vgdb-btn", Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.state.backend.is_local_unlocked());
    assert!(rt.state.backend.is_vgdb1_container());
    assert!(rt.state.backend.is_fips_mode());
    assert_eq!(
        rt_tokio.block_on(rt.state.backend.local_clipboard_digest_mode()),
        ClipboardDigestMode::HmacSha256
    );
    let fips_tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&fips_tree, "fips-badge").unwrap()["name"],
        "FIPS"
    );
    assert!(find_a11y_node(&fips_tree, "vgdb1-badge").is_none());

    let probe = DesktopBackend::probe_container(&plain_fips_db).unwrap();
    assert!(probe.is_vgdb1);
    assert!(probe.fips_mode);
    assert_eq!(
        probe.cipher_suite,
        Some(Vgdb1CipherSuite::Aes256CtrHmacSha256)
    );

    // Verify upgraded FIPS DB reloads cleanly with require_fips = true and preserves items.
    rt.update(|s, tx| s.on_lock(tx));
    rt_tokio.block_on(async {
        let mut verify_b = DesktopBackend::new();
        verify_b
            .unlock_with_factors_and_options(
                &plain_fips_db,
                None,
                Some(&pw),
                None,
                None,
                false,
                false,
                1,
                false,
                None,
                false,
                true,
            )
            .await
            .unwrap();
        assert!(verify_b.is_fips_mode());
        assert_eq!(verify_b.all_vault_secrets().len(), 1);
        assert_eq!(verify_b.all_vault_secrets()[0].key, "legacy/fips-ready");
    });

    // 4. Plaintext DB containing an Ed25519 SSH key refuses FIPS upgrade with FipsDisallowed,
    //    leaving the plaintext DB intact and allowing standard VGDB1 upgrade.
    let plain_bad_db = dir.path().join("legacy-nonfips-item.vgdb");
    rt_tokio.block_on(async {
        let mut bad_b = DesktopBackend::new();
        bad_b
            .init_vgdb_with_factors_and_options(
                None,
                &plain_bad_db,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::PlainSqlite,
            )
            .await
            .unwrap();
        bad_b
            .create_ssh_key_secret("ssh/legacy-ed", SshKeyAlg::Ed25519, "legacy-ed", None)
            .await
            .unwrap();
        bad_b.lock();

        let fips_err = bad_b
            .seal_plaintext_vgdb_with_options(
                &plain_bad_db,
                None,
                Some(&pw),
                None,
                None,
                true,
                None,
            )
            .await
            .expect_err("FIPS upgrade must refuse Ed25519 SSH key");
        assert!(matches!(fips_err, ClientError::FipsDisallowed(_)));
        assert_eq!(
            sniff_container_format(&plain_bad_db).unwrap(),
            DetectedContainer::PlainSqlite
        );

        bad_b
            .seal_plaintext_vgdb_with_options(
                &plain_bad_db,
                None,
                Some(&pw),
                None,
                None,
                false,
                None,
            )
            .await
            .expect("standard VGDB1 upgrade succeeds");
        assert!(bad_b.is_vgdb1_container());
        assert!(!bad_b.is_fips_mode());
    });
}
#[test]
fn m6_remote_fips_boundaries_enforced_in_desktop_backend() {
    use vaelguard_core::api::{CreateKeyDto, UpdateKeyDto};

    let dir = tempdir().unwrap();
    let fips_db = dir.path().join("fips-remote-guard.vgdb");
    let pw = SecretBytes::from_slice(b"fips-remote-guard-passphrase-2026");

    let rt_tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    rt_tokio.block_on(async {
        let mut backend = DesktopBackend::new();
        backend
            .init_vgdb_with_factors_and_options(
                None,
                &fips_db,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Fips,
            )
            .await
            .expect("init fips db");
        backend.set_mode(BackendMode::Remote);
        assert!(backend.has_active_fips_session());
        let missing = dir.path().join("not-present.kdbx");
        assert!(matches!(
            backend
                .import_kdbx(&missing, SecretBytes::from_slice(b"fixture"), None)
                .await,
            Err(ClientError::FipsDisallowed(_))
        ));
        assert!(matches!(
            backend
                .export_kdbx(&missing, SecretBytes::from_slice(b"fixture"), None)
                .await,
            Err(ClientError::FipsDisallowed(_))
        ));
        assert!(!missing.exists());

        // 1. Argon2id remote passphrase unlock must be refused with FipsDisallowed.
        let unl_err = backend
            .unlock_remote_passphrase(SecretText::new("remote-argon2-pass"), None)
            .await
            .expect_err("remote Argon2id unlock must fail during active FIPS session");
        assert!(matches!(unl_err, ClientError::FipsDisallowed(_)));

        // 2. Remote top-level Key create/update with Ed25519 / X25519 / age kinds must fail
        //    with FipsDisallowed (never reaching the remote transport).
        for (alg, usage, kind) in [
            ("Ed25519", KeyUsage::Ssh, KeyKind::Ed25519),
            ("X25519", KeyUsage::Signing, KeyKind::X25519),
            ("age", KeyUsage::Age, KeyKind::X25519),
        ] {
            let create_err = backend
                .create_key(CreateKeyDto {
                    id: None,
                    name: format!("remote-{alg}"),
                    description: None,
                    key_usage: usage,
                    key_kind: Some(kind),
                    visibility: KeyVisibility::Private,
                    algorithm: alg.to_owned(),
                    fingerprint: None,
                    public_blob: None,
                    comment: None,
                    private_key: Some(WireSecretBytes::new(SecretBytes::from_slice(b"raw"))),
                    private_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                    disabled: false,
                    expires_at: None,
                })
                .await
                .expect_err("remote Key create with non-FIPS alg must fail");
            assert!(
                matches!(create_err, ClientError::FipsDisallowed(_)),
                "{alg} create: {create_err:?}"
            );

            let update_err = backend
                .update_key(
                    Id::now_v7(),
                    UpdateKeyDto {
                        expected_row_version: 1,
                        name: None,
                        description: None,
                        key_usage: Some(usage),
                        key_kind: Some(kind),
                        visibility: Some(KeyVisibility::Private),
                        algorithm: Some(alg.to_owned()),
                        fingerprint: None,
                        public_blob: None,
                        comment: None,
                        private_key: None,
                        private_cipher: None,
                        seal_id: None,
                        key_id_dek: None,
                        outer_key_id: None,
                        disabled: None,
                        expires_at: None,
                    },
                )
                .await
                .expect_err("remote Key update with non-FIPS kind must fail");
            assert!(
                matches!(update_err, ClientError::FipsDisallowed(_)),
                "{alg} update: {update_err:?}"
            );
        }
    });
}
fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if let Ok(b) = u8::try_from(len) {
        if b < 0x80 {
            out.push(b);
        } else {
            out.push(0x81);
            out.push(b);
        }
    } else {
        out.push(0x82);
        out.extend_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

fn build_test_x509_cert_der(spki_der: &[u8], cn: &str, serial_bytes: &[u8]) -> Vec<u8> {
    let sig_alg = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    let cn_oid = [0x06, 0x03, 0x55, 0x04, 0x03];
    let cn_val = der_tlv(0x0c, cn.as_bytes());
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
    let name = der_tlv(0x30, &rdn);

    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv(0x17, b"260101000000Z"));
    validity_inner.extend_from_slice(&der_tlv(0x17, b"360101000000Z"));
    let validity = der_tlv(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    tbs_inner.extend_from_slice(&der_tlv(0x02, serial_bytes));
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(spki_der);
    let tbs = der_tlv(0x30, &tbs_inner);

    let mut sig_bits = vec![0x00u8];
    sig_bits.extend_from_slice(&[0x30u8; 64]);
    let sig_val = der_tlv(0x03, &sig_bits);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_val);
    der_tlv(0x30, &cert_inner)
}
#[test]
fn m4_filter_chips_groups_depth8_cascade_and_derived_paths() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("m4-nav.vgdb");
    let pw = SecretBytes::from_slice(b"m4-nav-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("cfg").join("config.json"))
        .unwrap();
    let (_vid, platform_id, staging_id, depth8_id) = rt_tokio.block_on(async {
        backend
            .init_vgdb_with_factors_and_options(
                Some("nav"),
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
        let vid = backend.selected_vault_id().unwrap();
        let platform = backend
            .create_group(None, "Platform", Some("platform"), None, 0)
            .await
            .unwrap();
        let staging = backend
            .create_group(Some(platform.id), "Staging", Some("staging"), None, 0)
            .await
            .unwrap();

        // Build nested depth = 8 chain (`Platform -> Staging -> L3..L8`).
        let mut cur = staging.id;
        for lvl in 3..=8 {
            cur = backend
                .create_group(Some(cur), &format!("Lvl{lvl}"), None, None, 0)
                .await
                .unwrap()
                .id;
        }
        assert_eq!(backend.group_depth(cur), 8);

        // Root secret (no group)
        backend
            .create_secret(flat_create(
                "root-secret",
                "api_key",
                b"r1",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();

        // Grouped secret under Platform/Staging
        let mut grouped_dto = flat_create(
            "platform/staging/api-token",
            "api_key",
            b"s1",
            None,
            vec![],
            vec![],
        );
        grouped_dto.key = None;
        grouped_dto.group_id = Some(staging.id);
        grouped_dto.leaf_key = Some("api-token".to_owned());
        grouped_dto.create_missing_groups = false;
        backend.create_secret(grouped_dto).await.unwrap();

        // Top-level Keys across SSH, age, Symmetric usages (Keys domain).
        backend
            .generate_and_store_key("SSH Ed25519", KeyKind::Ed25519, KeyUsage::Ssh, "ops@host")
            .await
            .unwrap();
        backend
            .generate_and_store_key("age Recipient", KeyKind::X25519, KeyUsage::Age, "")
            .await
            .unwrap();
        let sym_key = backend
            .generate_and_store_key(
                "AES Root Key",
                KeyKind::Symmetric256,
                KeyUsage::Symmetric,
                "",
            )
            .await
            .unwrap();
        assert_eq!(sym_key.key_usage, KeyUsage::Symmetric);

        // ssh-template secret + note-shaped login secret.
        backend
            .create_ssh_key_secret("ssh/deploy", SshKeyAlg::Ed25519, "ops@host", None)
            .await
            .unwrap();
        backend
            .create_secret(flat_create(
                "ops-note",
                "login",
                b"runbook",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();

        (vid, platform.id, staging.id, cur)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // Keys live in the top-level Keys domain: all usages visible there.
    rt.update(|s, _| {
        s.set_cert_key_ui_enabled(true);
        s.set_domain_view(DomainView::Keys);
    });
    rt.frame(0.0);
    assert_eq!(rt.state.backend.keys().len(), 3);
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .any(|k| k.key_usage == KeyUsage::Ssh)
    );
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .any(|k| k.key_usage == KeyUsage::Age)
    );
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .any(|k| k.key_usage == KeyUsage::Symmetric)
    );
    let keys_tree = rt.accessibility_json();
    assert!(find_a11y_node(&keys_tree, "keys-list").is_some());
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);

    // Template chips filter secrets by `secret_type` across the vault.
    rt.update(|s, _| s.backend.set_group_filter(None));
    rt.update(|s, _| s.backend.set_filter_chip(EntryFilterChip::SshKeys));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].secret_type, "ssh");

    rt.update(|s, _| s.backend.set_filter_chip(EntryFilterChip::ApiKeys));
    rt.frame(0.0);
    assert!(rt.state.backend.secrets().len() >= 2);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .all(|s| s.secret_type == "api_key")
    );

    assert!(rt.accessibility_action("kind-login", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].secret_type, "login");

    assert!(rt.accessibility_action("kind-all", Ak::Click, None));
    rt.frame(0.0);

    // 2. Root (No Group) scope shows root items, hides Platform/Staging items.
    assert!(rt.accessibility_action("group-root", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "root-secret")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "platform/staging/api-token")
    );

    // 3. Depth 8 group disables New Subgroup in the group actions menu.
    assert!(rt.accessibility_action(&format!("group-{depth8_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("group-menu-{depth8_id}"), Ak::Click, None));
    rt.frame(0.0);
    let tree_d8 = rt.accessibility_json();
    assert!(has_a11y_state(
        find_a11y_node(&tree_d8, &format!("group-add-sub-{depth8_id}")).unwrap(),
        "disabled"
    ));
    rt.update(|s, _| s.open_dropdown = OpenDropdown::None);
    rt.frame(0.0);

    // 4. Derived canonical `vg://` preview in Entry Editor (Tree addressing).
    assert!(rt.accessibility_action(&format!("group-{staging_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.leaf_key_edit.replace_text("billing-webhook");
    });
    rt.frame(0.0);
    // Preview text is `a11y_hidden` in Mark 2; assert the presented node and
    // the backend-derived canonical preview it renders.
    assert!(rt.presented("editor-vg-uri-preview").is_some());
    assert_eq!(
        rt.state
            .backend
            .preview_key_path(Some(staging_id), "billing-webhook"),
        "platform/staging/billing-webhook"
    );

    // Root-level derived preview omits prefix.
    rt.update(|s, _| s.editor.group_id = None);
    rt.frame(0.0);
    assert!(rt.presented("editor-vg-uri-preview").is_some());
    assert_eq!(
        rt.state.backend.preview_key_path(None, "billing-webhook"),
        "billing-webhook"
    );
    assert!(rt.accessibility_action("editor-cancel-btn", Ak::Click, None));
    rt.frame(0.0);

    // 5. Rename "Platform" -> "Infra" (name + slug) via GroupRenameMove modal; paths cascade!
    assert!(rt.accessibility_action(&format!("group-{platform_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("group-menu-{platform_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("group-edit-{platform_id}"), Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.group_modal.name_edit.replace_text("Infra");
        s.group_modal.slug_edit.replace_text("infra");
    });
    assert!(rt.accessibility_action("modal-group-rename-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    assert!(
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .any(|s| s.key == "infra/staging/api-token"),
        "group slug rename must cascade keys cleanly: {:?}",
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .map(|s| &s.key)
            .collect::<Vec<_>>()
    );
    let _ = _vid;
}
#[test]
fn m4_tags_custom_fields_urls_notes_pwgen_modal_and_draft_preservation() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("m4-editor.vgdb");
    let pw = SecretBytes::from_slice(b"m4-editor-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("cfg").join("config.json"))
        .unwrap();
    let _vid = rt_tokio.block_on(async {
        backend
            .init_vgdb_with_factors_and_options(
                Some("ed"),
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
        backend.selected_vault_id().unwrap()
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. Open Create Secret: verify NO dummy pre-filled leaf/value!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.editor.leaf_key_edit.text.is_empty());
    assert!(rt.state.editor.value_edit.text.is_empty());
    let base_field_count = rt.state.editor.fields.len();

    // 2. Add structured KV tag rows (add 2, remove 1), custom fields (Encrypted + plain), URL, Notes.
    assert!(rt.accessibility_action("editor-add-tag-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-tag-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-field-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-field-btn", Ak::Click, None));
    rt.frame(0.0);

    rt.update(|s, _| {
        s.editor.username_edit.replace_text("stripe-operator");
        s.editor.tags[0].key.replace_text("env");
        s.editor.tags[0].value.replace_text("prod");
        s.editor.tags[1].key.replace_text("dropme");
        s.editor.tags[1].value.replace_text("x");
        let f0 = base_field_count;
        s.editor.fields[f0].name.replace_text("api_key_id");
        s.editor.fields[f0].value.replace_text("AKIA-HIDDEN");
        s.editor.fields[f0].encrypted = true;
        s.editor.fields[f0].type_hint = FieldTypeHint::Secret;
        let f1 = base_field_count + 1;
        s.editor.fields[f1].name.replace_text("owner");
        s.editor.fields[f1].value.replace_text("platform-team");
        s.editor.fields[f1].encrypted = false;
        s.editor.fields[f1].type_hint = FieldTypeHint::Text;
        s.editor.url_edit.replace_text("https://a.example.com");
        s.editor.notes_edit.replace_text("rotate every 90d");
    });
    assert!(rt.accessibility_action("editor-tag-remove-1", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.editor.tags.len(), 1);

    // 3. Open inline Password Generator modal from Secret editor -> generate -> Use Password!
    assert!(rt.accessibility_action("editor-generate-value-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("modal-pwgen-regen-btn", Ak::Click, None));
    rt.frame(0.0);
    let generated_pw = rt
        .state
        .backend
        .generated_secret()
        .unwrap()
        .value
        .as_str()
        .to_owned();
    assert!(rt.accessibility_action("modal-pwgen-use-btn", Ak::Click, None));
    rt.frame(0.0);

    // Generated password filled WITHOUT wiping tags, custom fields, URL, or notes!
    assert_eq!(rt.state.editor.value_edit.text, generated_pw);
    assert_eq!(rt.state.editor.tags[0].key.text, "env");
    assert_eq!(rt.state.editor.fields.len(), base_field_count + 2);
    assert_eq!(rt.state.editor.url_edit.text, "https://a.example.com");
    assert_eq!(rt.state.editor.notes_edit.text, "rotate every 90d");

    // 4. Submit with BLANK leaf -> inline validation error MUST preserve all draft buffers!
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.editor.validation_error.is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-validation-error").is_some());
    assert_eq!(rt.state.editor.value_edit.text, generated_pw);
    assert_eq!(rt.state.editor.notes_edit.text, "rotate every 90d");

    // 5. Fill leaf and submit -> verify URL, Notes, unified CustomFields, and KV Tags persisted!
    rt.update(|s, _| s.editor.leaf_key_edit.replace_text("stripe-gateway"));
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);

    let sec_id = rt
        .state
        .backend
        .secrets()
        .iter()
        .find(|s| s.key == "stripe-gateway")
        .expect("created secret listed")
        .id;
    assert!(rt.accessibility_action(&format!("entry-{sec_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let rev = rt.state.backend.revealed().unwrap();
    assert_eq!(rev.value_text().unwrap().as_str(), generated_pw);
    assert_eq!(rev.notes.as_ref().unwrap().as_str(), "rotate every 90d");
    let api_key_field = rev
        .field("api_key_id")
        .expect("encrypted custom field present");
    assert!(api_key_field.encrypted);
    assert_eq!(api_key_field.value.as_str(), "AKIA-HIDDEN");
    let owner_field = rev.field("owner").expect("plain custom field present");
    assert!(!owner_field.encrypted);
    assert_eq!(owner_field.value.as_str(), "platform-team");
    assert_eq!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .secret
            .url
            .as_deref(),
        Some("https://a.example.com")
    );
    assert_eq!(rt.state.backend.selected_secret_tags()[0].key, "env");
    assert_eq!(rt.state.backend.selected_secret_tags()[0].value, "prod");
}
#[test]
fn m4_login_mandatory_username_otp_and_inline_passkeys() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("m4-login.vgdb");
    let pw = SecretBytes::from_slice(b"m4-login-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("cfg").join("config.json"))
        .unwrap();
    rt_tokio.block_on(async {
        backend
            .init_vgdb_with_factors_and_options(
                Some("login"),
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. Open Create Login, populate pw via pwgen modal, leave username whitespace -> validation rejects & preserves!
    rt.update(|s, _| s.open_create_editor("login"));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.leaf_key_edit.replace_text("github-prod");
        s.editor.username_edit.replace_text("   ");
        if let Some(totp_field) = s.editor.fields.iter_mut().find(|f| f.name.text == "totp") {
            totp_field
                .value
                .replace_text("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1");
        }
    });
    assert!(rt.accessibility_action("editor-generate-value-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("modal-pwgen-regen-btn", Ak::Click, None));
    rt.frame(0.0);
    let gen_pw = rt
        .state
        .backend
        .generated_secret()
        .unwrap()
        .value
        .as_str()
        .to_owned();
    assert!(rt.accessibility_action("modal-pwgen-use-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.editor.value_edit.text, gen_pw);

    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .editor
            .validation_error
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().contains("username")),
        "login without username must be rejected, got {:?}",
        rt.state.editor.validation_error
    );
    assert_eq!(
        rt.state.editor.value_edit.text, gen_pw,
        "failed username validation must preserve generated password"
    );

    // 2. Fix username & submit Login + CustomField + URL + Notes.
    assert!(rt.accessibility_action("editor-add-field-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.username_edit.replace_text("alice@github.com");
        s.editor.url_edit.replace_text("https://github.com/login");
        s.editor.notes_edit.replace_text("hardware 2fa backup");
        let idx = s.editor.fields.len() - 1;
        s.editor.fields[idx].name.replace_text("backup_pin");
        s.editor.fields[idx].value.replace_text("7391");
        s.editor.fields[idx].encrypted = true;
        s.editor.fields[idx].type_hint = FieldTypeHint::Password;
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);

    let login_id = rt
        .state
        .backend
        .secrets()
        .iter()
        .find(|s| s.key == "github-prod")
        .expect("login secret listed")
        .id;
    assert!(rt.accessibility_action(&format!("entry-{login_id}"), Ak::Click, None));
    rt.frame(0.0);
    let login_detail = rt.state.backend.selected_detail().unwrap();
    assert_eq!(login_detail.secret.secret_type, "login");
    assert_eq!(
        login_detail.secret.username.as_deref(),
        Some("alice@github.com")
    );

    // 3. Compute live TOTP!
    assert!(rt.accessibility_action("detail-totp-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.totp_code().unwrap().code.as_str().len(), 6);

    // 4. Create a Passkey credential (sealed `passkey` field on a login secret) via the Tools modal.
    click_tools_item(&mut rt, "header-passkey-btn");
    rt.frame(0.0);
    rt.update(|s, _| {
        s.passkey_modal
            .target_key_edit
            .replace_text("github/passkey-login");
        s.passkey_modal.rp_id_edit.replace_text("github.com");
        s.passkey_modal.rp_name_edit.replace_text("GitHub");
        s.passkey_modal
            .user_name_edit
            .replace_text("alice@github.com");
    });
    assert!(rt.accessibility_action("modal-passkey-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    let linked = rt_tokio
        .block_on(rt.state.backend.list_passkey_secrets_by_rp("github.com"))
        .unwrap();
    assert_eq!(linked.len(), 1);
    let pk_id = linked[0].id;
    assert_eq!(linked[0].secret_type, "login");

    // Remove the sealed passkey field -> no longer listed for the RP.
    rt_tokio.block_on(async {
        rt.state
            .backend
            .delete_secret_field(pk_id, "passkey")
            .await
            .unwrap();
    });
    let unlinked = rt_tokio
        .block_on(rt.state.backend.list_passkey_secrets_by_rp("github.com"))
        .unwrap();
    assert!(unlinked.is_empty());
}
#[test]
fn m4_unified_keys_certs_pfx_modals_export_and_version_history() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("m4-keys-certs.vgdb");
    let pw = SecretBytes::from_slice(b"m4-keys-certs-passphrase-2026");

    let rt_tokio = Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap(),
    );

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("cfg").join("config.json"))
        .unwrap();
    rt_tokio.block_on(async {
        backend
            .init_vgdb_with_factors_and_options(
                Some("kc"),
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. KeyGen modal -> generate Ed25519 SSH key (top-level Keys domain).
    //    Public Key visible WITHOUT reveal, Private Key masked until Reveal!
    click_tools_item(&mut rt, "header-keygen-btn");
    rt.update(|s, _| {
        s.keygen_modal.title_edit.replace_text("Bastion SSH");
        s.keygen_modal.usage = KeyUsage::Ssh;
        s.keygen_modal.key_kind = KeyKind::Ed25519;
        s.keygen_modal.comment_edit.replace_text("ops@bastion");
    });
    assert!(rt.accessibility_action("modal-keygen-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    rt_tokio
        .block_on(rt.state.backend.list_keys(false))
        .unwrap();
    let ssh_key_id = rt
        .state
        .backend
        .keys()
        .iter()
        .find(|k| k.name == "Bastion SSH")
        .expect("generated SSH key stored in Keys domain")
        .id;
    let ssh_id = ssh_key_id;
    rt.update(|s, _| {
        s.set_cert_key_ui_enabled(true);
        s.set_domain_view(DomainView::Keys);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{ssh_key_id}"), Ak::Click, None));
    rt.frame(0.0);
    let tree_ssh = rt.accessibility_json();
    assert!(find_a11y_node(&tree_ssh, "key-detail-view").is_some());
    assert!(find_a11y_node(&tree_ssh, "key-copy-pubkey-btn").is_some());
    assert!(find_a11y_node(&tree_ssh, "key-reveal-private-btn").is_some());
    let key_summary = rt
        .state
        .backend
        .keys()
        .iter()
        .find(|k| k.id == ssh_key_id)
        .unwrap()
        .clone();
    let pub_line = vaelguard_desktop::format_public_key_bytes(
        key_summary.key_usage,
        key_summary.key_kind,
        &key_summary.public_blob.as_ref().unwrap().0,
        key_summary.comment.as_deref(),
    )
    .unwrap();
    assert!(pub_line.starts_with("ssh-ed25519 "), "{pub_line}");
    assert!(rt.accessibility_action("key-reveal-private-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .revealed_key()
            .unwrap()
            .private_key
            .is_some()
    );

    // Return to Secrets domain for the PFX import flow.
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);

    // 2. Encrypted PFX Certificate import -> top-level Cert + paired Key!
    let gen_ec_body =
        vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(ref gen_ec) = gen_ec_body.format else {
        panic!("expected Unified key");
    };
    let ec_spki = gen_ec.public_key.as_deref().unwrap();
    let ec_pkcs8 = gen_ec.private_key.as_ref().unwrap();
    let cert_der = build_test_x509_cert_der(ec_spki, "api.internal", &[0x01, 0x02]);
    let pfx_path = dir.path().join("api-internal.pfx");
    let pfx_bytes = vaelguard_seal::create_pfx_with_iterations(
        ec_pkcs8.expose(),
        &cert_der,
        &[],
        b"pfx-pass-v1",
        1_000,
        false,
    )
    .unwrap();
    std::fs::write(&pfx_path, pfx_bytes.as_slice()).unwrap();

    click_tools_item(&mut rt, "header-import-btn");
    rt.update(|s, _| {
        s.import_modal
            .file_path_edit
            .replace_text(pfx_path.to_str().unwrap());
    });
    assert!(rt.accessibility_action("modal-import-inspect-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "modal-import-preview").is_some());

    rt.update(|s, _| {
        s.import_modal.title_edit.replace_text("API Internal TLS");
        s.import_modal.passphrase_edit.replace_text("pfx-pass-v1");
    });
    assert!(rt.accessibility_action("modal-import-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    rt_tokio
        .block_on(rt.state.backend.list_certs(false))
        .unwrap();
    rt_tokio
        .block_on(rt.state.backend.list_keys(false))
        .unwrap();
    let cert_summary = rt
        .state
        .backend
        .certs()
        .iter()
        .find(|c| c.subject == "CN=api.internal")
        .expect("PFX import created top-level cert")
        .clone();
    let cert_id = cert_summary.id;
    let linked_key_id = cert_summary
        .key_id
        .expect("PFX import pairs Cert to private key");
    assert_eq!(
        rt.state.backend.linked_cert_key_id(cert_id),
        Some(linked_key_id)
    );

    // 3. Re-import a second PFX with a different passphrase -> second cert created.
    let cert_der_2 = build_test_x509_cert_der(ec_spki, "api2.internal", &[0x03, 0x04]);
    let pfx_path_2 = dir.path().join("api2-internal.pfx");
    let pfx_bytes_2 = vaelguard_seal::create_pfx_with_iterations(
        ec_pkcs8.expose(),
        &cert_der_2,
        &[],
        b"pfx-pass-v2-override",
        1_000,
        false,
    )
    .unwrap();
    std::fs::write(&pfx_path_2, pfx_bytes_2.as_slice()).unwrap();

    click_tools_item(&mut rt, "header-import-btn");
    rt.update(|s, _| {
        s.import_modal
            .file_path_edit
            .replace_text(pfx_path_2.to_str().unwrap());
        s.import_modal.title_edit.replace_text("API Two TLS");
        s.import_modal
            .passphrase_edit
            .replace_text("pfx-pass-v2-override");
    });
    assert!(rt.accessibility_action("modal-import-submit-btn", Ak::Click, None));
    rt.frame(0.0);
    rt_tokio
        .block_on(rt.state.backend.list_certs(false))
        .unwrap();
    assert!(
        rt.state
            .backend
            .certs()
            .iter()
            .any(|c| c.subject == "CN=api2.internal"),
        "second PFX import must create a second cert"
    );

    // 4. Export Certificate via Export modal -> .pem written cleanly!
    rt.update(|s, _| {
        s.set_domain_view(DomainView::Certs);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{cert_id}"), Ak::Click, None));
    rt.frame(0.0);
    let export_pem_path = dir.path().join("exported-api.pem");
    assert!(rt.accessibility_action("cert-export-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.export_modal.format = vaelguard_client::KeyOrCertExportFormat::CertPem;
        s.export_modal
            .dest_path_edit
            .replace_text(export_pem_path.to_str().unwrap());
    });
    assert!(rt.accessibility_action("modal-export-submit-btn", Ak::Click, None));
    rt.frame(0.0);
    let pem_out = std::fs::read_to_string(&export_pem_path).unwrap();
    assert!(pem_out.contains("-----BEGIN CERTIFICATE-----"));

    // 5. Version History on a secret: Inspect v1 & Restore (current untouched until restore)!
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);
    let pp_secret = rt_tokio.block_on(async {
        let created = rt
            .state
            .backend
            .create_secret(flat_create(
                "vault/passphrase",
                "api_key",
                b"pfx-pass-v1",
                None,
                vec![],
                vec![],
            ))
            .await
            .unwrap();
        let updated = rt
            .state
            .backend
            .update_secret(
                created.id,
                UpdateSecretDto {
                    expected_row_version: created.row_version,
                    value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                        b"pfx-pass-v2-override",
                    ))),
                    ..UpdateSecretDto::default()
                },
            )
            .await
            .unwrap();
        (created.id, updated.row_version)
    });
    let (pp_secret_id, pp_v2_rv) = pp_secret;
    rt_tokio
        .block_on(rt.state.backend.select_secret(pp_secret_id))
        .unwrap();
    rt.frame(0.0);
    assert_eq!(rt.state.backend.selected_versions().len(), 2);
    let v1_rv = rt.state.backend.selected_versions()[1].row_version;
    assert!(v1_rv < pp_v2_rv);

    rt.update(|s, _| s.switch_pane(RightPaneView::Detail));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("detail-version-inspect-{v1_rv}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "modal-version-inspect-body").is_some());
    assert_eq!(
        rt.state
            .backend
            .inspected_version()
            .unwrap()
            .as_display_text(),
        "pfx-pass-v1"
    );
    // Current version is STILL v2!
    assert_eq!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .secret
            .row_version,
        pp_v2_rv
    );

    // Restore v1 from modal -> confirm destructive dialog -> creates v3 with
    // v1's content while preserving v1..v3 chain!
    assert!(rt.accessibility_action("modal-version-restore-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(
            vaelguard_desktop::state::DestructiveAction::RestoreVersion { .. }
        )
    ));
    assert_eq!(rt.state.backend.selected_versions().len(), 2);
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.selected_versions().len(), 3);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.revealed().unwrap().as_display_text(),
        "pfx-pass-v1"
    );

    // Cert detail present in Certs domain.
    rt.update(|s, _| {
        s.set_domain_view(DomainView::Certs);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{cert_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "cert-detail-view").is_some());
    let _ = ssh_id;

    // Compatible key kinds under FIPS exclude Ed25519 / X25519 (Symmetric allowed, EcP256 allowed)!
    assert!(
        !vaelguard_desktop::compatible_key_kinds(KeyUsage::Ssh, true).contains(&KeyKind::Ed25519)
    );
    assert!(
        vaelguard_desktop::compatible_key_kinds(KeyUsage::Ssh, true).contains(&KeyKind::EcP256)
    );
}
#[test]
fn m4_ui_review_layout_scroll_modals_new_version_and_ux_fixes() {
    let dir = tempdir().unwrap();
    let db_path = dir.path().join("ui-review.vgdb");
    let rt_tokio = Arc::new(tokio::runtime::Runtime::new().unwrap());
    let pw = SecretBytes::from_slice(b"review-master-pass-2026");

    let mut backend = DesktopBackend::new();
    backend
        .load_config_from(dir.path().join("cfg").join("config.json"))
        .unwrap();

    let (
        vid,
        infra_id,
        key_id,
        cert_id,
        login_id,
        passkey_id,
        ssh_value_bytes,
        der_bytes,
        ssh_secret_id,
    ) = rt_tokio.block_on(async {
        backend
            .init_vgdb_with_factors_and_options(
                Some("ui-review-vault-with-very-long-name-for-truncation-check"),
                &db_path,
                "primary",
                Some(&pw),
                None,
                None,
                false,
                false,
                None,
                TEST_PASS_PARAMS,
                false,
                false,
                1,
                false,
                None,
                VgdbContainerMode::Vgdb1Default,
            )
            .await
            .unwrap();
        let vid = backend.selected_vault_id().unwrap();
        let infra = backend
            .create_group(None, "Infra", Some("infra"), None, 0)
            .await
            .unwrap();

        // 1. SSH secret in Infra with custom fields + tags + 2 versions (scroll/NewVersion tests).
        let ssh_sum = backend
            .create_ssh_key_secret("infra/deploy-key", SshKeyAlg::Ed25519, "deploy@prod", None)
            .await
            .unwrap();
        backend
            .put_secret_field(
                ssh_sum.id,
                field("api_pin", "9944", true, FieldTypeHint::Password),
            )
            .await
            .unwrap();
        backend
            .put_secret_field(
                ssh_sum.id,
                field("owner", "platform-sre", false, FieldTypeHint::Text),
            )
            .await
            .unwrap();
        backend
            .set_secret_tags(ssh_sum.id, &[tag("env=prod"), tag("team=core")])
            .await
            .unwrap();
        let ssh_rev = backend.reveal_secret(ssh_sum.id).await.unwrap();
        let ssh_value_bytes = ssh_rev.value.expose().to_vec();
        backend.hide_revealed();
        let ssh_detail_rv = backend
            .all_vault_secrets()
            .iter()
            .find(|s| s.id == ssh_sum.id)
            .unwrap()
            .row_version;
        backend
            .update_secret(
                ssh_sum.id,
                UpdateSecretDto {
                    expected_row_version: ssh_detail_rv,
                    value: Some(WireSecretBytes::new(SecretBytes::from_slice(
                        &ssh_value_bytes,
                    ))),
                    fields: Some(vec![
                        vaelguard_core::api::SecretFieldUpdateDto::keep("public_key"),
                        vaelguard_core::api::SecretFieldUpdateDto::set(field(
                            "api_pin",
                            "9944",
                            true,
                            FieldTypeHint::Password,
                        )),
                        vaelguard_core::api::SecretFieldUpdateDto::set(field(
                            "owner",
                            "platform-sre",
                            false,
                            FieldTypeHint::Text,
                        )),
                    ]),
                    ..UpdateSecretDto::default()
                },
            )
            .await
            .unwrap();

        // Top-level Ed25519 key paired to the DER certificate below.
        let key_sum = backend
            .generate_and_store_key(
                "Unified Deploy Key",
                KeyKind::Ed25519,
                KeyUsage::Ssh,
                "deploy@prod",
            )
            .await
            .unwrap();

        // 2. Binary DER certificate linked via `cert.key_id` to the top-level key.
        let gen_ec_body =
            vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
        let vaelguard_core::KeyBodyFormat::Unified(ref ec_u) = gen_ec_body.format else {
            panic!("expected Unified EC key");
        };
        let der_bytes = build_test_x509_cert_der(
            ec_u.public_key.as_deref().unwrap(),
            "der-svc.internal",
            &[0x0A, 0x0B],
        );
        let cert_detail = backend
            .create_cert(CreateCertDto {
                id: None,
                name: "DER Service Cert".to_owned(),
                description: None,
                encoding: CertEncoding::Der,
                fingerprint: None,
                subject: "CN=der-svc.internal".to_owned(),
                issuer: "CN=der-svc.internal".to_owned(),
                serial: "0A0B".to_owned(),
                not_before: "2026-01-01T00:00:00.000000Z".to_owned(),
                not_after: "2027-01-01T00:00:00.000000Z".to_owned(),
                key_id: None,
                leaf: Some(Base64Bytes(der_bytes.clone())),
                chain: vec![],
                cert_cipher: None,
                seal_id: None,
                key_id_dek: None,
                outer_key_id: None,
                disabled: false,
                expires_at: None,
            })
            .await
            .unwrap();
        backend
            .link_cert_key(cert_detail.cert.id, key_sum.id)
            .await
            .unwrap();

        // 3. Login inside `Infra` with recovery codes + URL + notes, plus a passkey login.
        let mut login_dto = flat_create(
            "infra/github-login",
            "login",
            b"InitialPass#99",
            Some("Org admin login"),
            vec![field(
                "recovery_codes",
                "RC-1111\nRC-2222",
                true,
                FieldTypeHint::RecoveryCodes,
            )],
            vec![],
        );
        login_dto.username = Some("alice@example.com".to_owned());
        login_dto.url = Some("https://github.com".to_owned());
        let login_sum = backend.create_secret(login_dto).await.unwrap();
        let (pk_sum, _pk_body) = backend
            .create_passkey_secret(
                "infra/github-passkey",
                "github.com",
                "GitHub",
                "alice@example.com",
                PasskeyAlg::Es256,
            )
            .await
            .unwrap();

        (
            vid,
            infra.id,
            key_sum.id,
            cert_detail.cert.id,
            login_sum.id,
            pk_sum.id,
            ssh_value_bytes,
            der_bytes,
            ssh_sum.id,
        )
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    // H4: mount at minimum window size (980x620) and verify zero horizontal overflow.
    let mut rt = Runtime::new(app, view, (980.0, 620.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // M4: Active Vault badge is truncated within <= 180px width.
    let (vault_badge_rect, _) = rt.presented("active-vault-badge").unwrap();
    assert!(
        vault_badge_rect[2] <= 180.5,
        "active-vault-badge width {} exceeded 180px",
        vault_badge_rect[2]
    );

    // H4: 3-pane widths fit within 980px window without clipping.
    let (sb_rect, _) = rt.presented("sidebar").unwrap();
    let (list_rect, _) = rt.presented("entry-list-pane").unwrap();
    let (dp_rect, _) = rt.presented("detail-pane").unwrap();
    assert!(sb_rect[0] >= 0.0);
    assert!(list_rect[0] >= sb_rect[0] + sb_rect[2] - 0.5);
    assert!(
        dp_rect[0] + dp_rect[2] <= 980.5,
        "detail-pane right edge {} overflowed 980px window",
        dp_rect[0] + dp_rect[2]
    );

    // Select SSH secret, reveal it, and test scrolling + button wrapping + field show defaults!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(ssh_secret_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // M1: Encrypted custom field renders as secure text (never in AccessKit);
    // explicit Hide masks it, then Show reveals it again.
    let tree_pin = rt.accessibility_json();
    assert!(find_a11y_node(&tree_pin, "detail-field-hide-api_pin").is_some());
    assert!(!tree_pin.to_string().contains("9944"));
    assert!(rt.accessibility_action("detail-field-hide-api_pin", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.revealed_hidden_fields.contains("api_pin"));
    assert!(find_a11y_node(&rt.accessibility_json(), "detail-field-show-api_pin").is_some());
    assert!(rt.accessibility_action("detail-field-show-api_pin", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.revealed_hidden_fields.contains("api_pin"));

    // H4: Detail action buttons (Trash) stay inside detail-pane bounds.
    let (trash_rect, _) = rt.presented("detail-trash-btn").unwrap();
    assert!(
        trash_rect[0] + trash_rect[2] <= dp_rect[0] + dp_rect[2] + 0.5,
        "detail-trash-btn clipped right edge: {:?} vs detail-pane {:?}",
        trash_rect,
        dp_rect
    );

    // M5 (Mark 2): cert↔key pairing is via `cert.key_id`; cert detail offers the paired-key jump.
    assert_eq!(rt.state.backend.linked_cert_key_id(cert_id), Some(key_id));
    rt.update(|s, _| {
        s.set_cert_key_ui_enabled(true);
        s.set_domain_view(DomainView::Certs);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{cert_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(
        find_a11y_node(&rt.accessibility_json(), &format!("cert-pair-key-{key_id}")).is_some(),
        "Cert detail must show paired Key jump button"
    );
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);
    rt_tokio
        .block_on(rt.state.backend.select_secret(ssh_secret_id))
        .unwrap();
    rt.frame(0.0);

    // H2: `detail-view` scrolls so Version History inspect buttons scroll into view!
    let (body_rect, _) = rt.presented("detail-view").unwrap();
    assert!(
        body_rect[3] <= dp_rect[3] + 0.5,
        "detail-view height {} exceeded detail-pane height {}",
        body_rect[3],
        dp_rect[3]
    );
    let v1_rv = rt.state.backend.selected_versions()[0].row_version;
    let inspect_key = format!("detail-version-inspect-{v1_rv}");
    let initial_vh_y = rt.presented(&inspect_key).map(|(r, _)| r[1]);
    rt.wheel(
        dp_rect[0] + dp_rect[2] * 0.5,
        dp_rect[1] + dp_rect[3] * 0.5,
        -1200.0,
    );
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let (scrolled_vh_rect, _) = rt
        .presented(&inspect_key)
        .expect("version inspect button must be reachable by scrolling detail-view");
    if let Some(prev_y) = initial_vh_y {
        assert!(
            scrolled_vh_rect[1] < prev_y,
            "wheel scroll must move version inspect upward ({prev_y} -> {})",
            scrolled_vh_rect[1]
        );
    }
    assert!(
        scrolled_vh_rect[1] < dp_rect[1] + dp_rect[3],
        "version inspect button must scroll into detail-pane viewport"
    );

    // Passkey detail never renders raw private JSON in AccessKit.
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(passkey_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let pk_dump = rt.accessibility_json().to_string();
    assert!(
        !pk_dump.contains("private_key_hex"),
        "AccessKit must NEVER expose raw passkey JSON"
    );

    // Create passkey via Tools modal targeting a key under Login's folder (Infra).
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(login_id))
            .unwrap();
        s.backend.set_group_filter(None);
    });
    rt.frame(0.0);
    click_tools_item(&mut rt, "header-passkey-btn");
    rt.frame(0.0);
    rt.update(|s, _| {
        s.passkey_modal
            .target_key_edit
            .replace_text("infra/gitlab-passkey");
        s.passkey_modal
            .rp_id_edit
            .replace_text("gitlab.example.com");
        s.passkey_modal
            .user_name_edit
            .replace_text("alice@example.com");
    });
    assert!(rt.accessibility_action("modal-passkey-submit-btn", Ak::Click, None));
    rt.frame(0.0);
    let new_pk = rt
        .state
        .backend
        .all_vault_secrets()
        .iter()
        .find(|s| s.key.contains("gitlab"))
        .expect("newly created passkey should exist")
        .clone();
    assert_eq!(
        new_pk.group_id,
        Some(infra_id),
        "new passkey keyed under Infra must land in Infra group"
    );

    // H1 & H2: Entry editor leaf input bounds inside panel.
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let (ed_panel, _) = rt.presented("entry-editor-panel").unwrap();
    let (title_rect, _) = rt.presented("editor-leaf-key-input").unwrap();
    assert!(
        title_rect[0] + title_rect[2] <= ed_panel[0] + ed_panel[2] + 0.5,
        "editor-leaf-key-input overflowed entry-editor-panel: {:?} vs {:?}",
        title_rect,
        ed_panel
    );

    // Cert PEM input (Certs domain create form) is NOT `.secure()`.
    rt.update(|s, _| {
        s.editor
            .reset_clean("login", None, s.secret_view_mode, None);
        s.switch_pane(RightPaneView::Detail);
        s.set_domain_view(DomainView::Certs);
        s.selected_cert_id = None;
        sync_app_domain(s);
    });
    rt.frame(0.0);
    let cert_tree = rt.accessibility_json();
    if let Some(cert_input_node) = find_a11y_node(&cert_tree, "cert-pem-input") {
        assert!(!has_a11y_state(cert_input_node, "protected"));
    }
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);

    // H7: Dirty editor guard preserves draft on Keep Editing & discards on Discard & Continue!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.leaf_key_edit.replace_text("Unsaved Draft Secret");
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-discard-confirm").is_some());
    assert_eq!(rt.state.editor.leaf_key_edit.text, "Unsaved Draft Secret");
    assert!(rt.accessibility_action("editor-discard-cancel-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-discard-confirm").is_none());
    assert_eq!(rt.state.editor.leaf_key_edit.text, "Unsaved Draft Secret");

    // H7 & M2: `fill_generated_into_entry_form` populates active editor value without clobbering draft,
    // and `check_breach_offline` inspects `editor.value_edit`!
    rt.update(|s, _| {
        s.editor.secret_type = "login".to_owned();
        s.editor.leaf_key_edit.replace_text("portal-login");
        s.editor.username_edit.replace_text("alice");
        s.editor.url_edit.replace_text("https://portal.internal");
        s.backend
            .generate_password(&PasswordGenConfig::default())
            .unwrap();
        s.fill_generated_into_entry_form();
    });
    rt.frame(0.0);
    assert_eq!(rt.state.editor.leaf_key_edit.text, "portal-login");
    assert_eq!(rt.state.editor.username_edit.text, "alice");
    assert_eq!(rt.state.editor.url_edit.text, "https://portal.internal");
    assert!(!rt.state.editor.value_edit.text.is_empty());

    let breach_split = sha1_prefix_and_suffix(&SecretBytes::from_slice(
        rt.state.editor.value_edit.text.as_bytes(),
    ));
    let hibp_path = dir.path().join("hibp-login.txt");
    std::fs::write(
        &hibp_path,
        format!("{}{}:3\n", breach_split.prefix(), breach_split.suffix_str()),
    )
    .unwrap();
    rt.update(|s, _| {
        s.backend.clear_generated_secret();
        s.breach_hashlist_path_edit
            .replace_text(hibp_path.to_str().unwrap());
        s.check_breach_offline();
    });
    rt.frame(0.0);
    assert!(
        rt.state
            .status_banner
            .as_ref()
            .is_some_and(|(is_err, msg)| *is_err && msg.contains("COMPROMISED")),
        "check_breach_offline must check editor.value_edit"
    );
    assert!(rt.accessibility_action("editor-cancel-btn", Ak::Click, None));
    rt.frame(0.0);

    // M2 + H3 + H6: PwGen modal auto-populates on open, footer inside bounds, Escape wipes!
    rt.update(|s, _| {
        s.backend.clear_generated_secret();
    });
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-generate-value-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    assert!(
        rt.state.backend.generated_secret().is_some(),
        "PwGen modal must auto-generate preview on open"
    );
    assert!(find_a11y_node(&rt.accessibility_json(), "modal-pwgen-preview-box").is_some());
    let (pwgen_dlg, _) = rt.presented("pwgen-dialog-dialog").unwrap();
    let (pwgen_copy_btn, _) = rt.presented("modal-pwgen-copy-btn").unwrap();
    assert!(pwgen_copy_btn[1] + pwgen_copy_btn[3] <= pwgen_dlg[1] + pwgen_dlg[3] + 0.5);

    let on_key = app_spec().on_key.expect("app_spec must register on_key");
    let esc_ev = KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    };
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.active_modal, ActiveModal::None);
    assert!(
        rt.state.backend.generated_secret().is_none(),
        "Escape dismissing PwGen modal must wipe generated_secret"
    );

    assert!(rt.accessibility_action("editor-cancel-btn", Ak::Click, None));
    rt.frame(0.0);

    // H1 + H3 + H6: KeyGen modal Select bounds, footer bounds, and Escape closes dropdown BEFORE modal & wipes passphrase!
    click_tools_item(&mut rt, "header-keygen-btn");
    rt.settle_all();
    rt.frame(0.0);
    let (kg_dlg, _) = rt.presented("keygen-dialog-dialog").unwrap();
    let (kg_kind_trig, _) = rt.presented("modal-keygen-kind-select-trigger").unwrap();
    let (kg_submit, _) = rt.presented("modal-keygen-submit-btn").unwrap();
    assert!(
        kg_kind_trig[0] + kg_kind_trig[2] <= kg_dlg[0] + kg_dlg[2] + 0.5,
        "modal-keygen-kind-select-trigger overflowed keygen dialog: {:?} vs {:?}",
        kg_kind_trig,
        kg_dlg
    );
    assert!(
        kg_submit[1] + kg_submit[3] <= kg_dlg[1] + kg_dlg[3] + 0.5,
        "modal-keygen-submit-btn clipped outside keygen dialog: {:?} vs {:?}",
        kg_submit,
        kg_dlg
    );
    rt.update(|s, _| {
        s.keygen_modal
            .passphrase_edit
            .replace_text("modal-secret-pp");
        s.open_dropdown = OpenDropdown::KeyGenKind;
    });
    rt.frame(0.0);
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.open_dropdown, OpenDropdown::None);
    assert!(
        matches!(rt.state.active_modal, ActiveModal::KeyGen { .. }),
        "first Escape must close Select dropdown while keeping KeyGen dialog open"
    );
    assert_eq!(
        rt.state.keygen_modal.passphrase_edit.text,
        "modal-secret-pp"
    );
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.active_modal, ActiveModal::None);
    assert!(
        rt.state.keygen_modal.passphrase_edit.text.is_empty(),
        "second Escape must dismiss modal and wipe modal passphrase secret"
    );

    // H3: Import + Export dialog footer buttons stay strictly inside dialog frames!
    click_tools_item(&mut rt, "header-import-btn");
    rt.settle_all();
    rt.frame(0.0);
    let (imp_dlg, _) = rt.presented("import-dialog-dialog").unwrap();
    let (imp_submit, _) = rt.presented("modal-import-submit-btn").unwrap();
    assert!(imp_submit[1] + imp_submit[3] <= imp_dlg[1] + imp_dlg[3] + 0.5);
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);

    rt.update(|s, _| {
        s.set_domain_view(DomainView::Keys);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{key_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("key-export-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let (exp_dlg, _) = rt.presented("export-dialog-dialog").unwrap();
    let (exp_submit, _) = rt.presented("modal-export-submit-btn").unwrap();
    assert!(exp_submit[1] + exp_submit[3] <= exp_dlg[1] + exp_dlg[3] + 0.5);
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);
    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);

    // H8: `NewVersion` (Edit) preserves SSH value bytes AND updates `expires_at`!
    rt_tokio
        .block_on(rt.state.backend.select_secret(ssh_secret_id))
        .unwrap();
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-edit-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.expires_edit.replace_text("2030-01-01T00:00:00Z");
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.pane, RightPaneView::Detail);
    let ssh_v_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(ssh_secret_id))
        .unwrap();
    assert_eq!(ssh_v_rev.value.expose(), ssh_value_bytes.as_slice());
    assert!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .secret
            .expires_at
            .as_deref()
            .is_some_and(|s| s.starts_with("2030-01-01"))
    );

    // Top-level Cert update preserves `CertEncoding::Der` raw leaf bytes!
    rt_tokio.block_on(async {
        let certs_before = rt.state.backend.certs().to_vec();
        let rv = certs_before
            .iter()
            .find(|c| c.id == cert_id)
            .unwrap()
            .row_version;
        rt.state
            .backend
            .update_cert(
                cert_id,
                vaelguard_core::api::UpdateCertDto {
                    expected_row_version: rv,
                    name: Some("DER Service Cert v2".to_owned()),
                    description: None,
                    encoding: None,
                    fingerprint: None,
                    subject: None,
                    issuer: None,
                    serial: None,
                    not_before: None,
                    not_after: None,
                    key_id: None,
                    leaf: None,
                    chain: None,
                    cert_cipher: None,
                    seal_id: None,
                    key_id_dek: None,
                    outer_key_id: None,
                    disabled: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();
    });
    let cert_v2 = rt_tokio
        .block_on(rt.state.backend.get_cert(cert_id))
        .unwrap();
    assert_eq!(cert_v2.cert.encoding, CertEncoding::Der);
    assert_eq!(cert_v2.leaf.as_ref().unwrap().0, der_bytes);

    // `NewVersion` of Login preserves `recovery_codes` AND updates `expires_at`!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(login_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-edit-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.value_edit.replace_text("RotatedPass#2027");
        s.editor.expires_edit.replace_text("2031-06-01T00:00:00Z");
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    let login_v2_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(login_id))
        .unwrap();
    let rc_text = login_v2_rev.field_text("recovery_codes").unwrap_or("");
    assert!(rc_text.contains("RC-1111") && rc_text.contains("RC-2222"));
    assert_eq!(
        login_v2_rev.value_text().unwrap().as_str(),
        "RotatedPass#2027"
    );
    assert!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .secret
            .expires_at
            .as_deref()
            .is_some_and(|s| s.starts_with("2031-06-01"))
    );

    // M3: Destructive confirmation required for Revoke Key (Keys domain) and Trash Entry (Secrets)!
    rt.update(|s, _| {
        s.set_domain_view(DomainView::Keys);
        sync_app_domain(s);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("entry-{key_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("key-revoke-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(
            vaelguard_desktop::state::DestructiveAction::RevokeKey { .. }
        )
    ));
    assert!(rt.accessibility_action("modal-cancel-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    rt_tokio
        .block_on(rt.state.backend.list_keys(false))
        .unwrap();
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .find(|k| k.id == key_id)
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert!(rt.accessibility_action("key-revoke-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    rt_tokio
        .block_on(rt.state.backend.list_keys(false))
        .unwrap();
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .find(|k| k.id == key_id)
            .unwrap()
            .revoked_at
            .is_some()
    );

    rt.update(|s, _| s.set_domain_view(DomainView::Secrets));
    rt.frame(0.0);
    rt_tokio
        .block_on(rt.state.backend.select_secret(ssh_secret_id))
        .unwrap();
    // Out-of-band backend selection does not dirty the Rune runtime; force a
    // re-render so the detail pane (and its trash binding) shows the ssh secret.
    rt.update(|s, _| s.switch_pane(RightPaneView::Detail));
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-trash-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(
            vaelguard_desktop::state::DestructiveAction::TrashSecret { .. }
        )
    ));
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .all(|s| s.id != ssh_secret_id)
    );

    // M6: `policy-include-subfolders-chk` + custom icon import input + M3 `trash-group-btn`!
    click_tools_item(&mut rt, "agent-policies-btn");
    let before_sub = rt.state.policy_include_subgroups;
    assert!(rt.accessibility_action("policy-include-subfolders-chk", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.policy_include_subgroups, !before_sub);

    click_tools_item(&mut rt, "groups-icons-btn");
    assert!(find_a11y_node(&rt.accessibility_json(), "import-icon-btn").is_some());
    let mut temp_gid = None;
    rt.update(|s, _| {
        temp_gid = Some(
            rt_tokio
                .block_on(
                    s.backend
                        .create_group(None, "TempTrashGroup", None, None, 0),
                )
                .unwrap()
                .id,
        );
    });
    let temp_gid = temp_gid.unwrap();
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("group-{temp_gid}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("trash-group-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(
            vaelguard_desktop::state::DestructiveAction::TrashGroup { .. }
        )
    ));
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.groups().iter().all(|f| f.id != temp_gid));
    let _ = (vid, infra_id);
}
#[test]
fn m4_remote_mode_payload_keygen_passphrase_and_bg_busy_offload() {
    let dir = tempdir().unwrap();
    let rt_tokio = Arc::new(tokio::runtime::Runtime::new().unwrap());
    let (base_url, _kek, _server_task) = rt_tokio.block_on(spawn_live_server(dir.path()));

    let mut backend = DesktopBackend::new();
    backend.set_mode(BackendMode::Remote);
    let vid = rt_tokio.block_on(async {
        backend
            .connect_remote_password(
                &base_url,
                "owner@example.com",
                &SecretText::new("OwnerPassword#2026!"),
            )
            .await
            .unwrap();
        backend
            .create_vault("remote-v", "Remote Vault", None, VaultKind::Personal)
            .await
            .unwrap()
            .id
    });

    // Mark 2 remote key generation stores a top-level `vault_key` directly
    // (the pre-Mark-2 `<title>-secret` passphrase-secret link no longer exists;
    //  empty-passphrase rejection is likewise gone with that API).
    let remote_key = rt_tokio
        .block_on(backend.generate_and_store_key(
            "Remote Deploy Key",
            KeyKind::Ed25519,
            KeyUsage::Ssh,
            "ops@remote",
        ))
        .unwrap();
    rt_tokio.block_on(backend.list_keys(false)).unwrap();
    assert!(
        backend
            .keys()
            .iter()
            .any(|k| k.id == remote_key.id && k.name == "Remote Deploy Key")
    );
    let revealed_remote_key = rt_tokio
        .block_on(backend.reveal_key(remote_key.id))
        .unwrap();
    assert!(revealed_remote_key.private_key.is_some());

    // UI in Remote mode: local-only controls (import/age/merge) are gated/disabled.
    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    assert!(rt.accessibility_action("tools-menu-btn", Ak::Click, None));
    rt.frame(0.0);
    let menu_tree = rt.accessibility_json();
    assert!(has_a11y_state(
        find_a11y_node(&menu_tree, "header-import-btn").unwrap(),
        "disabled"
    ));
    let on_key = app_spec().on_key.expect("app_spec must register on_key");
    let esc_ev = KeyEvent {
        key: Key::Escape,
        mods: Mods::default(),
    };
    rt.update(|s, tx| {
        assert!(on_key(s, &esc_ev, tx));
    });
    rt.frame(0.0);

    let remote_tree = rt.accessibility_json();
    assert!(has_a11y_state(
        find_a11y_node(&remote_tree, "list-import-btn").unwrap(),
        "disabled"
    ));
    assert!(find_a11y_node(&remote_tree, "vault-selector-trigger").is_some());
    assert!(find_a11y_node(&remote_tree, "vault-list").is_none());
    assert!(find_a11y_node(&remote_tree, "group-all").is_none());
    assert_eq!(
        find_a11y_node(&remote_tree, "group-root").unwrap()["name"],
        "Remote Vault"
    );
    assert!(rt.accessibility_action("manage-vaults-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "vault-management").is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "vault-open-remote-v").is_some());
    assert!(rt.accessibility_action("vault-form-cancel-btn", Ak::Click, None));
    rt.frame(0.0);

    // Create Remote Login with TOTP via editor -> TOTP survives the round trip!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.open_create_editor("login");
        s.editor.leaf_key_edit.replace_text("remote-sso");
        s.editor.username_edit.replace_text("ops@remote.test");
        s.editor.value_edit.replace_text("RemotePw#42");
        if let Some(totp_field) = s.editor.fields.iter_mut().find(|f| f.name.text == "totp") {
            totp_field.value.replace_text(totp_uri("SHA1"));
        }
    });
    assert!(rt.accessibility_action("editor-save-btn", Ak::Click, None));
    rt.frame(0.0);
    let sso_id = rt
        .state
        .backend
        .secrets()
        .iter()
        .find(|s| s.key == "remote-sso")
        .expect("remote login listed")
        .id;
    let sso_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(sso_id))
        .unwrap();
    assert!(sso_rev.has_totp());
    assert_eq!(sso_rev.value_text().unwrap().as_str(), "RemotePw#42");

    // M7: Verify `app_spec().setup` waker + `bg_busy_label` + `app_spec().poll` non-blocking KeyGen!
    let spec = app_spec();
    let setup = spec.setup.expect("app_spec must register setup");
    let poll = spec.poll.expect("app_spec must register poll");
    let woken = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let woken_flag = Arc::clone(&woken);
    rt.update(|s, _| {
        setup(
            s,
            Arc::new(move || {
                woken_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }),
        );
    });
    click_tools_item(&mut rt, "header-keygen-btn");
    rt.update(|s, _| {
        s.keygen_modal.title_edit.replace_text("Async Waker Key");
        s.keygen_modal.usage = KeyUsage::Ssh;
        s.keygen_modal.key_kind = KeyKind::Ed25519;
    });
    assert!(rt.accessibility_action("modal-keygen-submit-btn", Ak::Click, None));
    rt.frame(0.0);
    // When `waker` is present, submit returns immediately with `bg_busy_label` set (`bg-busy-badge` + `modal-busy-banner` rendered)!
    assert!(
        rt.state.bg_busy_label.is_some(),
        "bg_busy_label must be active while background keygen task is running"
    );
    assert!(rt.presented("bg-busy-badge").is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "modal-busy-banner").is_some());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !woken.load(std::sync::atomic::Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(woken.load(std::sync::atomic::Ordering::SeqCst));
    rt.update(|s, tx| {
        assert!(poll(s, 0.016, tx));
    });
    rt.frame(0.0);
    assert!(rt.state.bg_busy_label.is_none());
    rt_tokio
        .block_on(rt.state.backend.list_keys(false))
        .unwrap();
    assert!(
        rt.state
            .backend
            .keys()
            .iter()
            .any(|s| s.name == "Async Waker Key")
    );
    let _ = vid;
}
#[tokio::test]
async fn mark2_dual_views_templates_certs_keys_member_shares_and_ssh_agent() {
    use vaelguard_core::api::{CreateVaultDto, MemberShareCreateDto};
    use vaelguard_desktop::CustomFieldDraft;

    let dir = tempdir().unwrap();
    let pw = SecretBytes::from_slice(b"mark2-feature-passphrase-2026");

    // --- Local single-vault `.vgdb`: `create_vault` is refused. ---
    let db_path = dir.path().join("feature.vgdb");
    let mut backend = DesktopBackend::new();
    backend
        .init_vgdb(
            None,
            &db_path,
            "primary",
            Some(&pw),
            None,
            None,
            false,
            false,
            None,
            TEST_PASS_PARAMS,
            false,
        )
        .await
        .unwrap();
    assert!(matches!(
        backend
            .create_vault("second", "Second", None, VaultKind::Personal)
            .await,
        Err(ClientError::Unsupported(_))
    ));
    assert_eq!(backend.vaults().len(), 1);

    // --- Dual view modes produce identical canonical keys. ---
    let team_group = backend
        .create_group(None, "Team", Some("team"), None, 0)
        .await
        .unwrap();
    let tree_dto = {
        let mut dto = flat_create(
            "team/svc-tree",
            "api_key",
            b"tree-value",
            None,
            vec![],
            vec![],
        );
        dto.key = None;
        dto.group_id = Some(team_group.id);
        dto.leaf_key = Some("svc-tree".to_owned());
        dto.create_missing_groups = false;
        dto
    };
    let tree_created = backend.create_secret(tree_dto).await.unwrap();
    assert_eq!(tree_created.key, "team/svc-tree");
    assert_eq!(tree_created.leaf_key, "svc-tree");
    assert_eq!(tree_created.group_id, Some(team_group.id));

    let flat_created = backend
        .create_secret(flat_create(
            "team/svc-flat",
            "api_key",
            b"flat-value",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(flat_created.key, "team/svc-flat");
    assert_eq!(flat_created.leaf_key, "svc-flat");

    // Editor-level equivalence: Tree (group+leaf) and Flat K/V (full key) DTOs
    // resolve to the same canonical key, and the UI view-mode switch preserves drafts.
    let mut app = DesktopApp::with_runtime(
        Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        ),
        std::mem::take(&mut backend),
    );
    app.editor.leaf_key_edit.replace_text("svc-tree");
    app.editor.group_id = Some(team_group.id);
    app.set_secret_view_mode(SecretViewMode::FlatKv);
    assert_eq!(app.secret_view_mode, SecretViewMode::FlatKv);
    assert_eq!(app.editor.key_edit.text, "team/svc-tree");
    app.set_secret_view_mode(SecretViewMode::Tree);
    assert_eq!(app.secret_view_mode, SecretViewMode::Tree);
    assert_eq!(app.editor.leaf_key_edit.text, "svc-tree");
    backend = std::mem::take(&mut app.backend);
    tokio::task::spawn_blocking(move || drop(app))
        .await
        .unwrap();

    // --- Data-driven templates (`login`, `credit_card`, `ssh`) + unified custom fields. ---
    let templates = backend.list_templates(false).await.unwrap();
    for secret_type in ["login", "credit_card", "ssh"] {
        assert!(
            templates.iter().any(|t| t.secret_type == secret_type),
            "built-in template {secret_type} must be listed"
        );
        let template = backend
            .template_for(secret_type, 1)
            .expect("template cached after list")
            .clone();
        let editor = vaelguard_desktop::EntryEditorState::new_create(
            secret_type,
            None,
            SecretViewMode::Tree,
            Some(&template),
        );
        assert_eq!(editor.secret_type, secret_type);
        // Every template custom field whose hint is mandatory-sealed is locked `encrypted = true`.
        for draft in &editor.fields {
            if draft.type_hint.must_be_sealed() {
                assert!(
                    draft.effective_encrypted(),
                    "{secret_type}/{} must be sealed-locked",
                    draft.name.text
                );
                assert!(
                    draft.encrypted,
                    "{secret_type}/{} encrypted flag",
                    draft.name.text
                );
                assert!(
                    draft.template_locked,
                    "{secret_type}/{} template-locked",
                    draft.name.text
                );
            }
        }
    }
    // Unified custom-field engine: a user field's effective encryption follows its hint.
    let mut user_field = CustomFieldDraft::new_user(false);
    assert!(!user_field.effective_encrypted());
    user_field.type_hint = FieldTypeHint::Password;
    assert!(
        user_field.effective_encrypted(),
        "mandatory-sealed hint forces sealed"
    );

    let mut login_dto = flat_create(
        "templates/login-1",
        "login",
        b"login-pass-1",
        None,
        vec![field(
            "totp",
            &totp_uri("SHA256"),
            true,
            FieldTypeHint::Totp,
        )],
        vec![],
    );
    login_dto.username = Some("mark2-user".to_owned());
    let login_created = backend.create_secret(login_dto).await.unwrap();
    assert_eq!(login_created.secret_type, "login");
    let login_rev = backend.reveal_secret(login_created.id).await.unwrap();
    assert!(login_rev.has_totp());
    assert!(login_rev.field_text("totp").is_some());

    let card_created = backend
        .create_secret(flat_create(
            "templates/card-1",
            "credit_card",
            b"4111111111111111",
            None,
            vec![
                field("cvv", "123", true, FieldTypeHint::Secret),
                field("exp", "2031-05", true, FieldTypeHint::Date),
            ],
            vec![],
        ))
        .await
        .unwrap();
    assert_eq!(card_created.secret_type, "credit_card");
    let card_rev = backend.reveal_secret(card_created.id).await.unwrap();
    assert_eq!(card_rev.field_text("cvv"), Some("123"));
    assert_eq!(card_rev.field_text("exp"), Some("2031-05"));
    assert!(
        card_rev
            .field("cvv")
            .is_some_and(|f| f.encrypted && f.type_hint.must_be_sealed())
    );

    let ssh_created = backend
        .create_ssh_key_secret("templates/ssh-1", SshKeyAlg::Ed25519, "mark2@host", None)
        .await
        .unwrap();
    assert_eq!(ssh_created.secret_type, "ssh");
    let ssh_rev = backend.reveal_secret(ssh_created.id).await.unwrap();
    assert!(
        ssh_rev
            .formatted_public_key()
            .is_some_and(|line| line.starts_with("ssh-ed25519 ")),
        "ssh template must expose plaintext public_key field"
    );

    // --- `cert_key_ui_enabled` opt-in toggle gates top-level Certs & Keys navigation. ---
    let mut ui_app = DesktopApp::with_runtime(
        Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap(),
        ),
        DesktopBackend::new(),
    );
    ui_app.set_cert_key_ui_enabled(false);
    ui_app.set_domain_view(DomainView::Certs);
    assert_eq!(ui_app.domain_view, DomainView::Secrets);
    ui_app.set_domain_view(DomainView::Keys);
    assert_eq!(ui_app.domain_view, DomainView::Secrets);
    ui_app.set_cert_key_ui_enabled(true);
    ui_app.set_domain_view(DomainView::Certs);
    assert_eq!(ui_app.domain_view, DomainView::Certs);
    ui_app.set_domain_view(DomainView::Keys);
    assert_eq!(ui_app.domain_view, DomainView::Keys);
    // Disabling while in Keys returns to Secrets.
    ui_app.set_cert_key_ui_enabled(false);
    assert_eq!(ui_app.domain_view, DomainView::Secrets);
    tokio::task::spawn_blocking(move || drop(ui_app))
        .await
        .unwrap();

    // Top-level cert/key CRUD in the local vault.
    let ec_body = vaelguard_seal::generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
    let vaelguard_core::KeyBodyFormat::Unified(ref ec_u) = ec_body.format else {
        panic!("expected Unified key");
    };
    let cert_der = build_test_x509_cert_der(
        ec_u.public_key.as_deref().unwrap(),
        "feature.internal",
        &[0x07],
    );
    let cert_detail = backend
        .create_cert(CreateCertDto {
            id: None,
            name: "Feature TLS".to_owned(),
            description: None,
            encoding: CertEncoding::Der,
            fingerprint: None,
            subject: "CN=feature.internal".to_owned(),
            issuer: "CN=feature-ca.internal".to_owned(),
            serial: "07".to_owned(),
            not_before: "2026-01-01T00:00:00.000000Z".to_owned(),
            not_after: "2027-01-01T00:00:00.000000Z".to_owned(),
            key_id: None,
            leaf: Some(Base64Bytes(cert_der)),
            chain: vec![],
            cert_cipher: None,
            seal_id: None,
            key_id_dek: None,
            outer_key_id: None,
            disabled: false,
            expires_at: None,
        })
        .await
        .unwrap();
    backend.list_certs(false).await.unwrap();
    assert!(backend.certs().iter().any(|c| c.id == cert_detail.cert.id));

    let top_key = backend
        .generate_and_store_key(
            "Feature Key",
            KeyKind::Ed25519,
            KeyUsage::Ssh,
            "feature@host",
        )
        .await
        .unwrap();
    backend.list_keys(false).await.unwrap();
    assert!(backend.keys().iter().any(|k| k.id == top_key.id));
    backend
        .link_cert_key(cert_detail.cert.id, top_key.id)
        .await
        .unwrap();
    assert_eq!(
        backend.linked_cert_key_id(cert_detail.cert.id),
        Some(top_key.id)
    );

    // --- Remote `remote_server` SQLite DB is rejected locally (`StoreModeMismatch`). ---
    let server_dir = dir.path().join("server-home");
    std::fs::create_dir_all(&server_dir).unwrap();
    let (base_url, _kek, server_handle) =
        spawn_live_server_flavored(&server_dir, InstanceFlavor::Business, None).await;
    let server_db = server_dir.join("server.sqlite");
    assert!(server_db.exists());
    let mut local_probe = DesktopBackend::new();
    let mismatch_err = local_probe
        .unlock_local(&server_db, None, Some(&pw), None, None, None, false)
        .await
        .expect_err("local unlock of a remote_server DB must fail closed");
    assert!(
        matches!(
            mismatch_err,
            ClientError::Store(StoreError::StoreModeMismatch)
        ),
        "expected StoreModeMismatch, got {mismatch_err:?}"
    );
    assert!(!local_probe.is_local_unlocked());

    // --- Remote ServerSealed member shares: create + redeem. ---
    let mut remote = DesktopBackend::new();
    remote.set_mode(BackendMode::Remote);
    remote
        .connect_remote_password(
            &base_url,
            "owner@example.com",
            &SecretText::new("OwnerPassword#2026!"),
        )
        .await
        .unwrap();
    let sealed_vault = remote
        .create_vault(
            "feature-shared",
            "Feature Shared",
            None,
            VaultKind::Personal,
        )
        .await
        .unwrap();
    assert_eq!(sealed_vault.encryption_mode, EncryptionMode::ServerSealed);
    let shared_secret = remote
        .create_secret(flat_create(
            "shared/item",
            "api_key",
            b"share-secret-value",
            None,
            vec![],
            vec![],
        ))
        .await
        .unwrap();
    remote
        .create_ssh_key_secret("shared/ssh", SshKeyAlg::Ed25519, "agent@host", None)
        .await
        .unwrap();

    let me = remote.remote_me().expect("me after connect").clone();
    let created_share = remote
        .create_member_share(&MemberShareCreateDto {
            recipient_principal_id: me.principal_id,
            vault_id: sealed_vault.id,
            domain: ShareDomain::Secret,
            item_id: shared_secret.id,
            pinned_row_version: shared_secret.row_version,
            projection: vec!["value".to_owned()],
            ttl_secs: Some(600),
            max_views: None,
            expires_at: None,
        })
        .await
        .unwrap();
    let share_token_raw = created_share.token.as_str().to_owned();
    assert!(!share_token_raw.is_empty());
    assert!(remote.last_member_share_token().is_some());
    assert!(!format!("{remote:?}").contains(&share_token_raw));
    assert!(!remote.member_shares().is_empty());

    let redeemed = remote
        .redeem_member_share(SecretText::new(share_token_raw.clone()))
        .await
        .unwrap();
    assert_eq!(redeemed.projection, vec!["value".to_owned()]);
    assert_eq!(
        redeemed
            .value
            .as_ref()
            .map(|v| v.as_secret().expose().to_vec()),
        Some(b"share-secret-value".to_vec())
    );

    // --- ClientE2eeDouble vault: member-share create refused; redeem is not
    // gated by the selected vault (only Remote + authenticated). ---
    let scope_id = me.scope_id;
    let owner_principal = me.principal_id;
    let slot_aad =
        vaelguard_seal::ContextAad::wrapped_response(scope_id, Id::now_v7(), 0).expect("slot aad");
    let slot_wrapped = vaelguard_seal::VgEnvelope::seal(
        &vaelguard_seal::SealConfig::symmetric_default(),
        vaelguard_seal::KeyMaterial::Symmetric(&KeyBytes::new([7_u8; 32])),
        &vaelguard_seal::HeaderExt::default(),
        &slot_aad,
        &[9_u8; 32],
    )
    .expect("seal client slot fixture");
    let inner_key_id = Id::now_v7();
    let raw_client = RemoteClient::new(&base_url).unwrap();
    raw_client
        .sign_in("owner@example.com", &SecretText::new("OwnerPassword#2026!"))
        .await
        .unwrap();
    let e2ee_vault = raw_client
        .create_vault(&CreateVaultDto {
            id: None,
            slug: "feature-e2ee".to_owned(),
            name: "Feature E2EE".to_owned(),
            description: None,
            vault_kind: Some(VaultKind::Personal),
            encryption_mode: Some(EncryptionMode::ClientE2eeDouble),
            current_inner_key_id: Some(inner_key_id),
            initial_slots: vec![vaelguard_core::api::CreateKeySlotDto {
                id: None,
                principal_kind: PrincipalKind::User,
                principal_id: owner_principal,
                recipient_key_id: Some(Id::now_v7()),
                wrapped_key: Base64Bytes(slot_wrapped),
            }],
        })
        .await
        .unwrap();
    assert_eq!(e2ee_vault.encryption_mode, EncryptionMode::ClientE2eeDouble);

    remote.refresh_remote_metadata().await.unwrap();
    remote.refresh_active().await.unwrap();
    remote.select_vault(e2ee_vault.id).await.unwrap();
    let e2ee_share_err = remote
        .create_member_share(&MemberShareCreateDto {
            recipient_principal_id: owner_principal,
            vault_id: e2ee_vault.id,
            domain: ShareDomain::Secret,
            item_id: shared_secret.id,
            pinned_row_version: shared_secret.row_version,
            projection: vec!["value".to_owned()],
            ttl_secs: Some(600),
            max_views: None,
            expires_at: None,
        })
        .await
        .expect_err("member share on ClientE2eeDouble vault must be refused");
    assert!(matches!(e2ee_share_err, ClientError::Unsupported(_)));
    // Redeem requires only Remote + authenticated, not a selected
    // ServerSealed vault: the same (still valid) token redeems even while
    // the ClientE2eeDouble vault is selected.
    let redeemed_after_e2ee_select = remote
        .redeem_member_share(SecretText::new(share_token_raw.clone()))
        .await
        .expect("member share redeem must not be gated by the selected vault");
    assert_eq!(
        redeemed_after_e2ee_select
            .value
            .as_ref()
            .map(|v| v.as_secret().expose().to_vec()),
        Some(b"share-secret-value".to_vec())
    );

    // Back to the ServerSealed vault for ssh-agent attach below.
    remote.select_vault(sealed_vault.id).await.unwrap();

    // --- ssh-agent status/lease controls via DaemonServer. ---
    let ssh_identities = backend.list_ssh_secret_identities().await.unwrap();
    assert!(
        ssh_identities
            .iter()
            .any(|i| i.public_key_line.starts_with("ssh-ed25519 ")),
        "local ssh secret identities must be listable without private material"
    );

    let daemon_dir = dir.path().join("feature-daemon");
    let daemon = DaemonServer::start_with_clipboard(
        DaemonConfig {
            runtime_dir: daemon_dir.clone(),
            default_idle_lock_secs: 600,
            default_clipboard_ttl_secs: 30,
            require_fips: false,
            ssh_agent_enabled: true,
            ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
        },
        Arc::new(InMemoryClipboard::new()),
    )
    .unwrap();

    backend.lock();
    let ping = backend.connect_daemon(Some(&daemon_dir)).await.unwrap();
    assert!(ping.unlocked_dbs.is_empty());
    backend
        .unlock_with_factors(
            &db_path,
            None,
            Some(&pw),
            None,
            None,
            false,
            false,
            1,
            false,
            None,
            false,
        )
        .await
        .unwrap();
    assert!(backend.is_daemon_unlocked());

    let status = backend.refresh_ssh_agent_status().await.unwrap();
    assert!(status.enabled);
    assert!(
        status
            .socket_path
            .display()
            .to_string()
            .contains("ssh-agent.sock")
    );

    backend
        .ssh_agent_set_lease(Some(db_path.clone()), 900)
        .await
        .unwrap();
    let leased_status = backend.refresh_ssh_agent_status().await.unwrap();
    assert!(
        leased_status.local_identities >= 1,
        "leased local .vgdb must expose its ssh identity to the agent: {leased_status:?}"
    );

    // Attach the ServerSealed remote vault; ClientE2eeDouble attach refused.
    let api_key = remote
        .create_remote_api_key("feature-ssh-agent", vec!["vault:read".to_owned()], None)
        .await
        .unwrap()
        .secret_key
        .clone();
    backend
        .ssh_agent_attach_remote(&base_url, sealed_vault.id, Some(api_key.clone()), 900)
        .await
        .unwrap();
    let attached_status = backend.refresh_ssh_agent_status().await.unwrap();
    assert!(
        attached_status
            .remote_sessions
            .iter()
            .any(|s| s.vault_id == sealed_vault.id),
        "ServerSealed vault must appear in remote ssh-agent sessions: {attached_status:?}"
    );

    let e2ee_attach = backend
        .ssh_agent_attach_remote(&base_url, e2ee_vault.id, Some(api_key.clone()), 900)
        .await;
    assert!(
        e2ee_attach.is_err(),
        "ssh-agent attach of a ClientE2eeDouble vault must be rejected"
    );
    let after_e2ee_status = backend.refresh_ssh_agent_status().await.unwrap();
    assert!(
        !after_e2ee_status
            .remote_sessions
            .iter()
            .any(|s| s.vault_id == e2ee_vault.id)
    );

    backend
        .ssh_agent_detach_remote(Some(sealed_vault.id))
        .await
        .unwrap();
    let detached_status = backend.refresh_ssh_agent_status().await.unwrap();
    assert!(
        !detached_status
            .remote_sessions
            .iter()
            .any(|s| s.vault_id == sealed_vault.id)
    );
    backend
        .ssh_agent_set_lease(Some(db_path.clone()), 0)
        .await
        .unwrap();
    let revoked_lease_status = backend.refresh_ssh_agent_status().await.unwrap();
    assert_eq!(revoked_lease_status.local_identities, 0);

    backend.lock_daemon_and_local().await.unwrap();
    assert!(!backend.is_local_unlocked());
    daemon.shutdown().await;
    server_handle.abort();
}

fn click_vault_option(rt: &mut Runtime<DesktopApp>, vault_id: vaelguard_core::Id) {
    let idx = rt
        .state
        .backend
        .vaults()
        .iter()
        .position(|v| v.id == vault_id)
        .expect("vault must be listed in the selector");
    assert!(rt.accessibility_action("vault-selector-trigger", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.accessibility_action(&format!("option{idx}"), Ak::Click, None),
        "vault option {idx} must be clickable"
    );
    rt.frame(0.0);
}

#[test]
fn terra_astra_vault_selector_manager_search_scope_and_group_menu() {
    use vaelguard_core::api::UpdateVaultDto;
    use vaelguard_desktop::GroupScope;

    let dir = tempdir().unwrap();
    let rt_tokio = Arc::new(tokio::runtime::Runtime::new().unwrap());
    let (base_url, _kek, server_task) = rt_tokio.block_on(spawn_live_server(dir.path()));

    let mut backend = DesktopBackend::new();
    backend.set_mode(BackendMode::Remote);
    let (alpha, beta, literal) = rt_tokio.block_on(async {
        backend
            .connect_remote_password(
                &base_url,
                "owner@example.com",
                &SecretText::new("OwnerPassword#2026!"),
            )
            .await
            .unwrap();
        let alpha = backend
            .create_vault("shared-alpha", "Shared Name", None, VaultKind::Personal)
            .await
            .unwrap();
        backend
            .create_secret_by_key(
                "alpha-root",
                "login",
                SecretBytes::from_slice(b"alpha-root-secret"),
                None,
                vec![],
                vec![],
            )
            .await
            .unwrap();
        backend
            .create_secret_by_key(
                "team/alpha-nested",
                "login",
                SecretBytes::from_slice(b"alpha-nested-secret"),
                None,
                vec![],
                vec![],
            )
            .await
            .unwrap();
        let beta = backend
            .create_vault("shared-beta", "Shared Name", None, VaultKind::Personal)
            .await
            .unwrap();
        backend
            .create_secret_by_key(
                "beta-root",
                "login",
                SecretBytes::from_slice(b"beta-root-secret"),
                None,
                vec![],
                vec![],
            )
            .await
            .unwrap();
        let literal = backend
            .create_vault(
                "manage-literal",
                "Manage Vaults…",
                None,
                VaultKind::Personal,
            )
            .await
            .unwrap();
        backend
            .create_secret_by_key(
                "literal-root",
                "login",
                SecretBytes::from_slice(b"literal-root-secret"),
                None,
                vec![],
                vec![],
            )
            .await
            .unwrap();
        backend.select_vault(alpha.id).await.unwrap();
        backend.set_group_scope(GroupScope::RootOnly);
        backend.set_search_query("a");
        backend.set_search_all_vaults(true).await.unwrap();
        backend.set_search_query("");
        assert!(backend.search_all_vaults());
        assert!(backend.secrets().iter().all(|s| s.group_id.is_none()));
        assert!(backend.secrets().iter().any(|s| s.key == "alpha-root"));
        assert!(
            !backend
                .secrets()
                .iter()
                .any(|s| s.key == "team/alpha-nested")
        );
        assert!(!backend.secrets().iter().any(|s| s.key == "beta-root"));
        backend.set_search_all_vaults(false).await.unwrap();
        backend.set_search_query("");
        (alpha, beta, literal)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    let gen_before = rt.state.context_generation();

    click_vault_option(&mut rt, beta.id);
    assert_eq!(
        rt.state.backend.selected_vault().unwrap().slug,
        "shared-beta"
    );
    assert!(rt.state.context_generation() > gen_before);
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "beta-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert_eq!(rt.state.pane, RightPaneView::Detail);

    click_vault_option(&mut rt, literal.id);
    assert_eq!(
        rt.state.backend.selected_vault().unwrap().name,
        "Manage Vaults…"
    );
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "literal-root")
    );
    assert_eq!(rt.state.pane, RightPaneView::Detail);
    assert_eq!(
        find_a11y_node(&rt.accessibility_json(), "group-root").unwrap()["name"],
        "Manage Vaults…"
    );

    click_vault_option(&mut rt, alpha.id);
    assert_eq!(
        rt.state.backend.selected_vault().unwrap().slug,
        "shared-alpha"
    );
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "beta-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "team/alpha-nested")
    );

    assert!(rt.accessibility_action("manage-vaults-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.pane, RightPaneView::NewVault);
    rt.update(|s, _| {
        s.vault_slug_edit.replace_text("ui-vault");
        s.vault_name_edit.replace_text("UI Vault");
        s.vault_desc_edit.replace_text("created from the manager");
    });
    assert!(rt.accessibility_action("create-vault-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .vaults()
            .iter()
            .any(|v| v.slug == "ui-vault")
    );

    assert!(rt.accessibility_action("manage-vaults-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("vault-edit-ui-vault", Ak::Click, None));
    rt.frame(0.0);
    let (ui_id, captured) = {
        let vault = rt
            .state
            .backend
            .vaults()
            .iter()
            .find(|v| v.slug == "ui-vault")
            .unwrap();
        (vault.id, vault.row_version)
    };
    assert_eq!(rt.state.editing_vault_id, Some(ui_id));
    assert_eq!(rt.state.editing_vault_row_version, Some(captured));
    rt.update(|s, _| {
        s.vault_name_edit.replace_text("UI Vault Draft");
    });
    rt_tokio.block_on(async {
        let external = RemoteClient::new(&base_url).unwrap();
        external
            .sign_in("owner@example.com", &SecretText::new("OwnerPassword#2026!"))
            .await
            .unwrap();
        external
            .update_vault(
                ui_id,
                &UpdateVaultDto {
                    expected_row_version: captured,
                    slug: None,
                    name: None,
                    description: Some("bumped elsewhere".to_owned()),
                    vault_kind: None,
                    encryption_mode: None,
                    rekey_required: None,
                },
            )
            .await
            .unwrap();
    });
    assert!(rt.accessibility_action("save-vault-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.vault_edit_conflict);
    assert_eq!(rt.state.vault_name_edit.text, "UI Vault Draft");
    assert_eq!(rt.state.editing_vault_row_version, Some(captured));
    assert!(find_a11y_node(&rt.accessibility_json(), "vault-edit-reload-btn").is_some());
    assert!(rt.accessibility_action("vault-edit-reload-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.vault_edit_conflict);
    assert_eq!(rt.state.vault_name_edit.text, "UI Vault");
    assert!(
        rt.state
            .editing_vault_row_version
            .is_some_and(|v| v > captured)
    );

    rt.update(|s, _| {
        s.vault_name_edit.replace_text("UI Vault Renamed");
        s.vault_desc_edit.replace_text("renamed from the manager");
    });
    assert!(rt.accessibility_action("save-vault-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.vault_edit_conflict);
    assert!(rt.state.editing_vault_id.is_none());
    let saved = rt
        .state
        .backend
        .vaults()
        .iter()
        .find(|v| v.slug == "ui-vault")
        .expect("renamed vault remains listed");
    assert_eq!(saved.name, "UI Vault Renamed");
    assert_eq!(
        saved.description.as_deref(),
        Some("renamed from the manager")
    );
    assert_eq!(
        rt.state.backend.selected_vault().unwrap().name,
        "UI Vault Renamed"
    );
    let saved_tree = rt.accessibility_json();
    let selector = find_a11y_node(&saved_tree, "vault-selector-trigger").unwrap();
    let selector_value = selector["value"].as_str().unwrap_or("");
    assert!(
        selector_value.contains("UI Vault Renamed"),
        "header selector should show the saved name, got {selector_value}"
    );
    assert_eq!(
        find_a11y_node(&saved_tree, "group-root").unwrap()["name"],
        "UI Vault Renamed"
    );

    assert!(rt.accessibility_action("vault-delete-shared-beta", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(_)
    ));
    assert!(rt.accessibility_action("modal-cancel-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .vaults()
            .iter()
            .any(|v| v.slug == "shared-beta")
    );

    click_vault_option(&mut rt, alpha.id);
    let (group_id, group_name) = rt
        .state
        .backend
        .groups()
        .iter()
        .find(|g| g.slug == "team" || g.name == "team")
        .map(|g| (g.id, g.name.clone()))
        .expect("alpha nested group");
    assert!(rt.accessibility_action(&format!("group-{group_id}"), Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.search_edit.replace_text("a");
        s.refresh_secrets_from_search();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("search-scope", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.search_all_vaults());
    rt.update(|s, _| {
        s.search_edit.replace_text("");
        s.refresh_secrets_from_search();
    });
    rt.frame(0.0);
    assert!(rt.state.backend.search_query().trim().is_empty());
    assert!(rt.state.backend.search_all_vaults());
    assert_eq!(rt.state.backend.group_scope(), GroupScope::Group(group_id));
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "team/alpha-nested")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "beta-root")
    );
    let directory = rt.state.backend.group_display_path(group_id);
    assert_eq!(
        find_a11y_node(&rt.accessibility_json(), "list-breadcrumb").unwrap()["name"],
        format!("Shared Name / {directory}")
    );

    assert!(rt.accessibility_action("group-root", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.search_all_vaults());
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "team/alpha-nested")
    );
    assert_eq!(
        find_a11y_node(&rt.accessibility_json(), "list-breadcrumb").unwrap()["name"],
        "Shared Name"
    );

    assert!(rt.state.backend.search_query().trim().is_empty());
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(rt.accessibility_action("search-scope", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.search_all_vaults());
    assert!(rt.state.backend.search_query().trim().is_empty());
    assert_eq!(rt.state.backend.group_scope(), GroupScope::RootOnly);
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .all(|s| s.vault_id == alpha.id && s.group_id.is_none())
    );
    assert!(
        rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "team/alpha-nested"
                || s.key == "beta-root"
                || s.key == "literal-root")
    );
    let scoped = rt.accessibility_json();
    let entries = find_a11y_node(&scoped, "entries-list").unwrap().to_string();
    assert!(
        entries.contains("alpha-root"),
        "active-vault root item must stay visible"
    );
    assert!(
        !entries.contains("beta-root")
            && !entries.contains("team/alpha-nested")
            && !entries.contains("literal-root"),
        "RootOnly with an empty query must not display other vaults or subgroups: {entries}"
    );
    assert!(rt.accessibility_action("search-scope", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.search_all_vaults());

    let tree = rt.accessibility_json();
    let row = find_a11y_node(&tree, &format!("group-row-{group_id}")).unwrap();
    let item = find_a11y_node(row, &format!("group-{group_id}")).unwrap();
    assert_eq!(item["role"], "tree-item");
    assert_eq!(item["name"], group_name);
    assert!(find_a11y_node(row, &format!("group-menu-{group_id}")).is_some());
    assert!(find_a11y_node(item, &format!("group-menu-{group_id}")).is_none());
    let nested = find_a11y_node(&tree, "group-children-root").unwrap();
    assert_eq!(nested["role"], "group");
    assert!(find_a11y_node(nested, &format!("group-{group_id}")).is_some());
    assert!(find_a11y_node(nested, &format!("group-menu-{group_id}")).is_some());
    assert!(find_a11y_node(nested, &format!("group-row-{group_id}")).is_some());
    let menu_btn = find_a11y_node(&tree, &format!("group-menu-{group_id}")).unwrap();
    assert_eq!(menu_btn["name"], format!("Actions for {group_name}"));

    assert!(rt.accessibility_action(&format!("group-{group_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.group_scope(), GroupScope::Group(group_id));
    assert!(rt.accessibility_action(&format!("group-{group_id}"), Ak::Focus, None));
    rt.frame(0.0);
    rt.key(KeyEvent {
        key: Key::Up,
        mods: Mods::default(),
    });
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.group_scope(),
        GroupScope::RootOnly,
        "ArrowUp from a nested tree item selects the parent vault root"
    );

    assert!(rt.accessibility_action(&format!("group-menu-{group_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), &format!("group-edit-{group_id}")).is_some());
    let on_key = app_spec().on_key.expect("app_spec must register on_key");
    rt.update(|s, tx| {
        assert!(on_key(
            s,
            &KeyEvent {
                key: Key::Escape,
                mods: Mods::default(),
            },
            tx,
        ));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.open_dropdown, OpenDropdown::None);
    assert!(find_a11y_node(&rt.accessibility_json(), &format!("group-edit-{group_id}")).is_none());

    let alpha_groups: Vec<_> = rt.state.backend.groups().iter().map(|g| g.id).collect();
    assert!(rt.accessibility_action("manage-vaults-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("vault-delete-shared-alpha", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .vaults()
            .iter()
            .all(|v| v.slug != "shared-alpha")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.key == "alpha-root")
    );
    assert!(
        !rt.state
            .backend
            .groups()
            .iter()
            .any(|g| alpha_groups.contains(&g.id))
    );
    assert!(rt.state.backend.selected_detail().is_none());
    server_task.abort();
}
