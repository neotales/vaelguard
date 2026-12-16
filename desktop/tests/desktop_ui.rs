//! Automated E2E, theme, AccessKit accessibility, and headless GPU render tests for `vaelguard-desktop`.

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
    Fido2PrfProvider as _, InMemoryClipboard, InMemoryKeyringProvider, MergeStrategy,
    SoftwareFido2Provider, SoftwareYubiKeyProvider, VgdbContainerMode, YubiKeyProvider as _,
    sniff_container_format,
};
use vaelguard_core::api::{
    Base64Bytes, CertMetaInputDto, CertificatePayloadDto, CreateSecretRequestDto, KeyFormatDto,
    KeyPayloadDto, LoginPayloadDto, NotePayloadDto, SecretFieldDto, SecretPayloadDto,
    UpdateSecretRequestDto, VaultPayloadDto, WireSecretBytes, WireSecretText,
};
use vaelguard_core::{
    BUILTIN_ICONS, CertEncoding, CustomField, CustomFieldKind, GrantEffect, HotpConfig, KeyBody,
    KeyBodyFormat, KeyBytes, KeyUsage, KeyVisibility, LoginBody, PasskeyAlg, Payload, SecretBody,
    SecretBytes, SecretText, SshKeyAlg, TotpAlg, TotpConfig, UnifiedKeyMaterial, VaultKind,
    VaultSecretKind,
};
use vaelguard_daemon::{DaemonConfig, DaemonServer};
use vaelguard_desktop::{
    ActiveModal, BackendMode, DesktopApp, DesktopBackend, ExpiryState, MAX_THEME_JSON_BYTES,
    OpenDropdown, RevealedPayload, RightPaneView, ThemeLoadError, ThemePreset, ThemeState,
    app_spec, classify_expiry, generate_passkey_body, generate_ssh_key_body, load_theme_json,
    preset_theme_json, view,
};
use vaelguard_seal::{
    LocalPasswordParams, OtpAuthUri, PassphraseGenConfig, PasswordGenConfig, SealError,
    Vgdb1CipherSuite, compute_hotp, compute_hotp_fips, compute_totp_fips, sha1_prefix_and_suffix,
};
use vaelguard_server::{KEY_LEN, Settings, app_with};

const TEST_PASS_PARAMS: LocalPasswordParams = LocalPasswordParams {
    mem_kib: 19_456,
    time: 1,
    parallelism: 1,
};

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
    login.tags = vec!["production".to_owned()];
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
    let vault = backend
        .create_vault("operations", "Operations", None, VaultKind::Personal)
        .await
        .unwrap()
        .id;
    assert!(
        backend
            .import_kdbx(
                vault,
                &source,
                SecretBytes::from_slice(b"wrong-fixture-password"),
                Some(&keyfile)
            )
            .await
            .is_err()
    );
    assert!(backend.secrets().is_empty());
    assert_eq!(
        backend
            .import_kdbx(
                vault,
                &source,
                SecretBytes::from_slice(b"fixture-kdbx-password"),
                Some(&keyfile)
            )
            .await
            .unwrap(),
        2
    );
    let refreshes = backend.vault_refresh_count();
    backend.set_search_query("production");
    assert_eq!(backend.secrets().len(), 1);
    backend.set_tag_filter(Some(("production".to_owned(), None)));
    assert_eq!(backend.secrets().len(), 1);
    backend.set_tag_filter(Some(("missing".to_owned(), None)));
    assert!(backend.secrets().is_empty());
    backend.set_tag_filter(None);
    backend.set_kind_filter(Some(VaultSecretKind::Login));
    backend.set_health_filter(HealthFilter::ExpiringSoon);
    assert_eq!(backend.secrets().len(), 1);
    backend.set_search_query("");
    backend.set_health_filter(HealthFilter::Expired);
    assert!(backend.secrets().is_empty());
    backend.set_kind_filter(None);
    assert_eq!(backend.secrets()[0].title.as_deref(), Some("Archive"));
    backend.set_health_filter(HealthFilter::Revoked);
    assert!(backend.secrets().is_empty());
    backend.clear_entry_filters();
    backend.set_entry_sort(EntrySort::Name);
    assert_eq!(backend.secrets()[0].title.as_deref(), Some("Archive"));
    backend.set_entry_sort(EntrySort::Expiry);
    assert_eq!(backend.secrets()[0].title.as_deref(), Some("Archive"));
    backend.set_entry_sort(EntrySort::Updated);
    assert_eq!(backend.secrets()[0].title.as_deref(), Some("Archive"));
    backend.set_entry_sort(EntrySort::Kind);
    assert_eq!(backend.secrets()[0].secret_kind, VaultSecretKind::Login);
    assert_eq!(
        backend.vault_refresh_count(),
        refreshes,
        "facets must not query or decrypt"
    );
    let other_vault = backend
        .create_vault("other", "Other", None, VaultKind::Personal)
        .await
        .unwrap()
        .id;
    backend.select_vault(other_vault).await.unwrap();
    backend.set_search_query("archive");
    assert!(backend.secrets().is_empty());
    backend.set_search_all_vaults(true).await.unwrap();
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].vault_id, vault);
    backend.set_search_all_vaults(false).await.unwrap();
    assert!(backend.secrets().is_empty());
    backend.select_vault(vault).await.unwrap();
    backend.set_search_query("no matches");
    backend
        .export_kdbx(
            vault,
            &destination,
            SecretBytes::from_slice(b"fixture-kdbx-password"),
            Some(&keyfile),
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
                vault,
                &destination,
                SecretBytes::from_slice(b"fixture-kdbx-password"),
                Some(&keyfile)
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let base_url = format!("http://127.0.0.1:{port}");
    let origin = base_url.clone();
    let host = format!("127.0.0.1:{port}");

    let mut auth_key = [0u8; KEY_LEN];
    auth_key[0] = 0x42;
    let kek = KeyBytes::new([0x33u8; 32]);

    let settings = Settings::new(dir.join("server.sqlite"))
        .with_key(auth_key)
        .with_admin("owner@example.com", "OwnerPassword#2026!")
        .with_allowed_hosts([host])
        .with_allowed_origins([origin])
        .with_initial_vault_kek(KeyBytes::new(*kek.expose()));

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

    // 1. Local 1-file SQLite init with 2FA (passphrase + keyfile).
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

    // 2. Multi-vault creation.
    let personal = backend
        .create_vault("personal", "Personal", None, VaultKind::Personal)
        .await
        .unwrap();
    let work = backend
        .create_vault(
            "work",
            "Work Ops",
            Some("Production keys & certs"),
            VaultKind::Shared,
        )
        .await
        .unwrap();
    assert_eq!(backend.vaults().len(), 2);

    // 3. CRUD across all 5 item kinds: Secret, Certificate, Key, Login, Note.
    let secret_item = backend
        .create_secret(
            personal.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Secret,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("Postgres DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![
                        SecretFieldDto {
                            name: "username".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"pg_admin")),
                        },
                        SecretFieldDto {
                            name: "password".to_owned(),
                            value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v1")),
                        },
                    ],
                    urls: vec![],
                    notes: Default::default(),
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    // Update secret item to v2.
    let updated_secret = backend
        .update_secret(
            personal.id,
            secret_item.id,
            UpdateSecretRequestDto {
                expected_row_version: secret_item.row_version,
                version_id: None,
                path: "db/postgres".to_owned(),
                folder_id: None,
                title: Some("Postgres DB".to_owned()),
                tags: vec!["prod".to_owned()],
                summary: None,
                payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::KvFields {
                    fields: vec![SecretFieldDto {
                        name: "password".to_owned(),
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"s3cr3t-v2")),
                    }],
                    urls: vec![],
                    notes: Default::default(),
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(updated_secret.current_version_num, 2);

    let cert_item = backend
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Certificate,
                path: "tls/ingress".to_owned(),
                folder_id: None,
                title: Some("Ingress TLS".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
                payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
                    encoding: CertEncoding::Der,
                    leaf: Base64Bytes(vec![
                        0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01,
                        0x00,
                    ]),
                    chain: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: Some(CertMetaInputDto {
                    encoding: Some(CertEncoding::Der),
                    fingerprint: None,
                    subject: "CN=edge.internal".to_owned(),
                    issuer: "CN=root-ca.internal".to_owned(),
                    serial: "0A1B".to_owned(),
                    not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
                    not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
                }),
                login_index: vec![],
            },
        )
        .await
        .unwrap();
    assert_eq!(
        classify_expiry(cert_item.expires_at.as_deref()),
        ExpiryState::Expired
    );

    let _ssh_pub_item = backend
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "ssh/bastion-pub".to_owned(),
                folder_id: None,
                title: Some("Bastion SSH".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Ssh,
                    visibility: KeyVisibility::Public,
                    algorithm: "ssh-ed25519".to_owned(),
                    body: KeyFormatDto::SshParsed {
                        alg: vaelguard_core::api::SshKeyAlgDto::Ed25519,
                        pub_blob: Base64Bytes(ssh_ed25519_public_blob([0x22u8; 32])),
                        comment: "bastion@ops".to_owned(),
                        private: None,
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let priv_key_item = backend
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: "signing/artifact".to_owned(),
                folder_id: None,
                title: Some("Artifact Signing Key".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: KeyUsage::Signing,
                    visibility: KeyVisibility::Private,
                    algorithm: "hmac-sha256".to_owned(),
                    body: KeyFormatDto::GenericRaw {
                        bytes: WireSecretBytes::new(SecretBytes::from_slice(&[0x77u8; 32])),
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let _login_item = backend
        .create_secret(
            personal.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Login,
                path: "forge/admin".to_owned(),
                folder_id: None,
                title: Some("Git Forge".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Login(LoginPayloadDto {
                    username: WireSecretText::new(SecretText::new("ops-admin")),
                    password: WireSecretText::new(SecretText::new("forge-pw-99")),
                    totp: None,
                    hotp: None,
                    urls: vec![WireSecretText::new(SecretText::new("https://git.internal"))],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: WireSecretText::new(SecretText::new("")),
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let _note_item = backend
        .create_secret(
            work.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Note,
                path: "runbook/recovery".to_owned(),
                folder_id: None,
                title: Some("Recovery Runbook".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Verify quorum before failover.")),
                    tags: vec![],
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    // 4. Inspect metadata, Reveal, Hide & Wipe, Key revocation.
    let cert_detail = backend.select_secret(work.id, cert_item.id).await.unwrap();
    assert_eq!(
        cert_detail.cert_meta.as_ref().unwrap().subject,
        "CN=edge.internal"
    );

    let revealed = backend
        .reveal_secret(personal.id, secret_item.id, None)
        .await
        .unwrap();
    assert_eq!(revealed.as_display_text(), "password: s3cr3t-v2");
    match &revealed.payload {
        RevealedPayload::SecretKv { fields } => {
            assert_eq!(fields[0].value.expose(), b"s3cr3t-v2");
        }
        other => panic!("unexpected revealed payload: {other:?}"),
    }
    assert!(!format!("{backend:?}").contains("s3cr3t-v2"));
    assert!(!format!("{backend:?}").contains("correct-horse-battery-staple-2026"));
    backend.hide_revealed();
    assert!(backend.revealed().is_none());

    // Revoke private key and verify reveal fails with KeyRevoked.
    let key_detail = backend
        .select_secret(work.id, priv_key_item.id)
        .await
        .unwrap();
    let key_rv = key_detail.key_meta.as_ref().unwrap().row_version;
    backend
        .revoke_key(work.id, priv_key_item.id, key_rv)
        .await
        .unwrap();
    let rev_err = backend
        .reveal_secret(work.id, priv_key_item.id, None)
        .await
        .unwrap_err();
    assert!(matches!(rev_err, ClientError::KeyRevoked));
    let refreshes = backend.vault_refresh_count();
    backend.set_health_filter(vaelguard_desktop::backend::HealthFilter::Revoked);
    assert!(
        backend
            .secrets()
            .iter()
            .any(|item| item.id == priv_key_item.id)
    );
    backend.clear_entry_filters();
    backend.set_search_query("ca.internal");
    assert!(
        backend
            .secrets()
            .iter()
            .all(|item| item.secret_kind == VaultSecretKind::Certificate)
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
        backend
            .reveal_secret(personal.id, secret_item.id, None)
            .await,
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
    assert_eq!(restored_backend.vaults().len(), 2);

    // 7. Remote vaelguard-server connect, lock/unlock, API keys, roles/members/audit & sync_vault!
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

    // Sync local `personal` vault to remote `cloud-personal` vault!
    let report1 = restored_backend
        .sync_vault_with_remote(personal.id, remote_vault.id)
        .await
        .unwrap();
    assert!(
        report1.pushed >= 2,
        "expected local Secret + Login pushed, got {report1:?}"
    );
    assert!(report1.conflicts.is_empty());

    // Add an item remotely and pull it into local via sync_vault_with_remote.
    api_backend
        .create_secret(
            remote_vault.id,
            CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Note,
                path: "cloud/welcome".to_owned(),
                folder_id: None,
                title: Some("Cloud Note".to_owned()),
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Note(NotePayloadDto {
                    body: WireSecretText::new(SecretText::new("Synced from server")),
                    tags: vec![],
                    custom_fields: vec![],
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: None,
                cert_meta: None,
                login_index: vec![],
            },
        )
        .await
        .unwrap();

    let report2 = restored_backend
        .sync_vault_with_remote(personal.id, remote_vault.id)
        .await
        .unwrap();
    assert!(
        report2.pulled >= 1,
        "expected remote note pulled, got {report2:?}"
    );
    restored_backend.select_vault(personal.id).await.unwrap();
    assert!(
        restored_backend
            .secrets()
            .iter()
            .any(|it| it.path == "cloud/welcome"),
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
    let (vault_id, secret_id) = rt_tokio.block_on(async {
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
        let personal = backend
            .create_vault("personal", "Personal", None, VaultKind::Personal)
            .await
            .unwrap();
        let sec = backend
            .create_secret(
                personal.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Secret,
                    path: "api/stripe".to_owned(),
                    folder_id: None,
                    title: Some("Stripe Key".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"sk_test_123456")),
                        urls: vec![],
                        notes: Default::default(),
                        custom_fields: vec![],
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: vec![],
                },
            )
            .await
            .unwrap();
        let _cert = backend
            .create_secret(
                personal.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Certificate,
                    path: "tls/api".to_owned(),
                    folder_id: None,
                    title: Some("API Cert".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: Some("2020-01-01T00:00:00.000000Z".to_owned()),
                    payload: Some(VaultPayloadDto::Certificate(CertificatePayloadDto {
                        encoding: CertEncoding::Der,
                        leaf: Base64Bytes(vec![
                            0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01,
                            0x00,
                        ]),
                        chain: vec![],
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: Some(CertMetaInputDto {
                        encoding: Some(CertEncoding::Der),
                        fingerprint: None,
                        subject: "CN=api.internal".to_owned(),
                        issuer: "CN=ca.internal".to_owned(),
                        serial: "01".to_owned(),
                        not_before: "2019-01-01T00:00:00.000000Z".to_owned(),
                        not_after: "2020-01-01T00:00:00.000000Z".to_owned(),
                    }),
                    login_index: vec![],
                },
            )
            .await
            .unwrap();
        (personal.id, sec.id)
    });
    let _ = vault_id;

    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Verify AccessKit accessibility tree for header, vaults, kind tabs, and entries.
    let tree = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&tree, "app-title").unwrap()["role"],
        "heading"
    );
    assert!(find_a11y_node(&tree, "header-bar").is_some());
    assert!(find_a11y_node(&tree, "mode-switcher").is_some());
    assert!(find_a11y_node(&tree, "status-badge").is_none());
    assert!(find_a11y_node(&tree, "vgdb1-badge").is_none());
    assert_eq!(
        find_a11y_node(&tree, "active-vault-badge").unwrap()["name"],
        "Personal"
    );
    assert!(find_a11y_node(&tree, "theme-selector-trigger").is_some());
    assert!(find_a11y_node(&tree, "lock-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "tools-menu-btn").is_some());
    assert!(find_a11y_node(&tree, "vault-personal").is_some());
    assert!(find_a11y_node(&tree, "kind-secret").is_some());
    assert!(find_a11y_node(&tree, "kind-certificate").is_some());
    assert!(find_a11y_node(&tree, "kind-key").is_some());
    assert!(find_a11y_node(&tree, "health-filter-trigger").is_some());
    assert!(find_a11y_node(&tree, "sort-entries-trigger").is_some());
    assert!(find_a11y_node(&tree, "search-clear").is_none());
    assert!(find_a11y_node(&tree, "clear-filters").is_none());
    assert_eq!(rt.presented("kind-secret").unwrap().0[3], 24.0);
    for key in ["new-entry-btn", "tools-menu-btn", "lock-toggle-btn"] {
        assert!(rt.presented(key).unwrap().0[3] >= 28.0, "{key} hit target");
    }
    for key in ["group-all", "group-root", "vault-personal"] {
        assert!(rt.presented(key).unwrap().0[3] >= 32.0, "{key} row target");
    }
    assert!(find_a11y_node(&tree, "kind-login").is_some());
    assert!(find_a11y_node(&tree, "kind-note").is_some());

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
    assert!(find_a11y_node(&tree, &entry_key).is_some());

    // 2. Click entry -> Reveal -> verify AccessKit hides revealed secret -> SecretCopy -> Hide & Wipe.
    assert!(rt.accessibility_action(&entry_key, Ak::Click, None));
    rt.frame(0.0);
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "reveal-toggle-btn").is_some());
    assert!(find_a11y_node(&tree, "copy-secret-btn").is_some());
    assert!(find_a11y_node(&tree, "masked-secret-placeholder").is_some());

    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let revealed = rt.state.backend.revealed().unwrap();
    assert_eq!(revealed.as_display_text(), "sk_test_123456");
    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "revealed-payload-box").is_some());
    assert!(
        !tree.to_string().contains("sk_test_123456"),
        "AccessKit tree must NEVER contain revealed secret plaintext"
    );

    assert!(rt.accessibility_action("copy-secret-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.active_copy.is_some());

    // Hide & wipe revealed secret.
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());

    // 3. Filter entries by Certificate chip.
    assert!(rt.accessibility_action("kind-certificate", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(
        rt.state.backend.secrets()[0].secret_kind,
        VaultSecretKind::Certificate
    );
    assert!(find_a11y_node(&rt.accessibility_json(), "clear-filters").is_some());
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
        s.editor
            .secret_value_edit
            .replace_text("PendingEntrySecret#2");
        s.editor.login_username_edit.replace_text("PendingUser#2b");
        s.editor
            .login_urls
            .push(rune::TextEdit::new("https://secret.example.test"));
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
    assert!(rt.state.editor.secret_value_edit.text.is_empty());
    assert!(rt.state.editor.login_username_edit.text.is_empty());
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
    assert_eq!(BUILTIN_ICONS.len(), 16);
    let g_root = backend
        .create_group(default_vault_id, None, "Infra", Some("server"), None)
        .await
        .unwrap();
    let g_child = backend
        .create_group(
            default_vault_id,
            Some(g_root.id),
            "Databases",
            Some("db"),
            None,
        )
        .await
        .unwrap();
    let g_tmp = backend
        .create_group(default_vault_id, Some(g_child.id), "OldName", None, None)
        .await
        .unwrap();
    let g_renamed = backend
        .rename_group(default_vault_id, g_tmp.id, "Staging", g_tmp.row_version)
        .await
        .unwrap();
    assert_eq!(g_renamed.name.as_deref(), Some("Staging"));
    backend
        .move_group(default_vault_id, g_renamed.id, None, g_renamed.row_version)
        .await
        .unwrap();
    let g_trash = backend
        .create_group(default_vault_id, None, "Ephemeral", None, None)
        .await
        .unwrap();
    backend
        .trash_group(default_vault_id, g_trash.id, g_trash.row_version)
        .await
        .unwrap();

    // Verify rename_group safely moves Certificate items (preserving cert_meta) and cleanly rejects
    // groups containing a revoked Key without leaving an orphan renamed folder behind.
    let g_cert = backend
        .create_group(default_vault_id, None, "CertsOld", Some("cert"), None)
        .await
        .unwrap();
    let _cert_in_group = backend
        .create_secret_payload(
            default_vault_id,
            Some(g_cert.id),
            "certs/service-leaf",
            Some("Service Cert"),
            vec![],
            None,
            None,
            Payload::Certificate(vaelguard_core::CertificateBody {
                encoding: vaelguard_core::CertEncoding::Der,
                leaf: vec![
                    0x30, 0x0b, 0x30, 0x02, 0x05, 0x00, 0x30, 0x02, 0x05, 0x00, 0x03, 0x01, 0x00,
                ],
                chain: Vec::new(),
            }),
            None,
            Some(&vaelguard_core::api::CertMetaInputDto {
                encoding: Some(vaelguard_core::CertEncoding::Der),
                fingerprint: None,
                subject: "CN=leaf.internal".to_owned(),
                issuer: "CN=ca.internal".to_owned(),
                serial: "42".to_owned(),
                not_before: "2026-01-01T00:00:00.000000Z".to_owned(),
                not_after: "2027-01-01T00:00:00.000000Z".to_owned(),
            }),
        )
        .await
        .unwrap();
    let g_cert_renamed = backend
        .rename_group(default_vault_id, g_cert.id, "CertsNew", g_cert.row_version)
        .await
        .unwrap();
    assert_eq!(g_cert_renamed.name.as_deref(), Some("CertsNew"));

    let g_revoked = backend
        .create_group(default_vault_id, None, "RevokedKeyGroup", None, None)
        .await
        .unwrap();
    let rev_key = backend
        .create_secret_payload(
            default_vault_id,
            Some(g_revoked.id),
            "keys/revoked-in-group",
            Some("Revoked Key"),
            vec![],
            None,
            None,
            Payload::Key(vaelguard_core::KeyBody {
                key_usage: vaelguard_core::KeyUsage::Symmetric,
                visibility: vaelguard_core::KeyVisibility::Private,
                algorithm: "aes-256-gcm".to_owned(),
                format: vaelguard_core::KeyBodyFormat::GenericRaw(SecretBytes::from_slice(
                    b"0123456789abcdef0123456789abcdef",
                )),
            }),
            None,
            None,
        )
        .await
        .unwrap();
    backend
        .revoke_key(default_vault_id, rev_key.id, rev_key.row_version)
        .await
        .unwrap();
    let folder_count_before = backend.folders().len();
    let rev_rename = backend
        .rename_group(
            default_vault_id,
            g_revoked.id,
            "RevokedKeyGroupRenamed",
            g_revoked.row_version,
        )
        .await
        .expect("atomic rename_or_move_folder succeeds without touching revoked key versions");
    assert_eq!(rev_rename.name.as_deref(), Some("RevokedKeyGroupRenamed"));
    assert_eq!(backend.folders().len(), folder_count_before);

    let png_bytes = make_test_png_4x4();
    let custom_icon = backend
        .import_custom_icon_bytes(default_vault_id, Some("corp-logo"), &png_bytes)
        .await
        .unwrap();
    backend
        .set_group_icon(
            default_vault_id,
            g_root.id,
            Some(&custom_icon.id),
            g_root.row_version,
        )
        .await
        .unwrap();
    assert_eq!(
        backend.folder_icon_id(g_root.id),
        Some(custom_icon.id.as_str())
    );

    // 3. Passkey creation & reveal + KV tags + group/tag filtering + custom fields + attachments.
    let pk_body = generate_passkey_body(
        "vault.example.com",
        "Example Vault",
        "alice@example.com",
        PasskeyAlg::Ed25519,
    )
    .unwrap();
    let pk_item = backend
        .create_passkey_secret(
            default_vault_id,
            Some(g_child.id),
            "passkeys/alice",
            Some("Alice Passkey"),
            vec!["fido".to_owned()],
            Some(&custom_icon.id),
            pk_body,
        )
        .await
        .unwrap();
    backend
        .set_secret_tags(
            default_vault_id,
            pk_item.id,
            &[("env", Some("prod")), ("team", Some("sec"))],
        )
        .await
        .unwrap();
    assert_eq!(backend.selected_secret_tags().len(), 2);

    // Group + KV tag filter check.
    backend.set_folder_filter(Some(g_child.id));
    backend.set_tag_filter(Some(("env".to_owned(), Some("prod".to_owned()))));
    backend.refresh_secrets().await.unwrap();
    assert_eq!(backend.secrets().len(), 1);
    assert_eq!(backend.secrets()[0].id, pk_item.id);
    backend.set_folder_filter(None);
    backend.set_tag_filter(None);
    backend.refresh_secrets().await.unwrap();

    // Reveal Passkey & verify Debug + display redaction of private_key hex.
    let pk_revealed = backend
        .reveal_secret(default_vault_id, pk_item.id, None)
        .await
        .unwrap();
    let pk_priv_hex: String = match &pk_revealed.payload {
        RevealedPayload::Passkey {
            rp_id,
            alg,
            sign_count,
            private_key,
            ..
        } => {
            assert_eq!(rp_id.as_str(), "vault.example.com");
            assert_eq!(*alg, PasskeyAlg::Ed25519);
            assert_eq!(*sign_count, 0);
            private_key
                .expose()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        }
        other => panic!("expected passkey revealed payload, got {other:?}"),
    };
    assert!(
        !pk_revealed.as_display_text().contains(&pk_priv_hex),
        "RevealedSecret::as_display_text() must redact Passkey private_key hex"
    );
    assert!(!format!("{pk_revealed:?}").contains(&pk_priv_hex));
    assert!(!format!("{backend:?}").contains(&pk_priv_hex));

    // Encrypted custom fields on a Secret entry.
    let sec_item = backend
        .create_secret_payload(
            default_vault_id,
            Some(g_root.id),
            "app/service-secret",
            Some("Service Secret"),
            vec![],
            Some("shield"),
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"service-opaque-token",
            ))),
            None,
            None,
        )
        .await
        .unwrap();
    backend
        .set_secret_custom_fields(
            default_vault_id,
            sec_item.id,
            vec![CustomField {
                name: "region".to_owned(),
                kind: CustomFieldKind::Hidden,
                value: SecretBytes::from_slice(b"us-east-1"),
            }],
        )
        .await
        .unwrap();
    let sec_rev = backend
        .reveal_secret(default_vault_id, sec_item.id, None)
        .await
        .unwrap();
    assert_eq!(sec_rev.custom_fields.len(), 1);
    assert_eq!(sec_rev.custom_fields[0].as_display_text(), "us-east-1");
    assert!(!format!("{backend:?}").contains("us-east-1"));

    // Encrypted attachment round-trip (metadata list + export decrypted + delete).
    let att_payload = SecretBytes::from_slice(b"encrypted-attachment-roundtrip-bytes");
    let att_meta = backend
        .put_attachment_bytes(
            default_vault_id,
            pk_item.id,
            "backup-codes.txt",
            "text/plain",
            &att_payload,
        )
        .await
        .unwrap();
    backend
        .select_secret(default_vault_id, pk_item.id)
        .await
        .unwrap();
    assert_eq!(backend.selected_attachments().len(), 1);
    let att_dest = dir.path().join("exported-attachment.txt");
    backend
        .export_attachment(default_vault_id, att_meta.id, &att_dest)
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
            .export_attachment(default_vault_id, att_meta.id, &sym_dest)
            .await;
        assert!(
            sym_export_res.is_err(),
            "must reject symlinked export target"
        );

        let sym_att_res = backend
            .attach_file(default_vault_id, pk_item.id, &sym_dest, "text/plain")
            .await;
        assert!(sym_att_res.is_err(), "must reject symlinked attach source");

        let icon_src = dir.path().join("real-icon.png");
        std::fs::write(&icon_src, &png_bytes).unwrap();
        let sym_icon = dir.path().join("sym-icon.png");
        std::os::unix::fs::symlink(&icon_src, &sym_icon).unwrap();
        let sym_icon_res = backend
            .import_custom_icon_file(default_vault_id, Some("sym-bad"), &sym_icon)
            .await;
        assert!(sym_icon_res.is_err(), "must reject symlinked icon source");
    }
    backend
        .delete_attachment(default_vault_id, att_meta.id, pk_item.id)
        .await
        .unwrap();
    assert!(backend.selected_attachments().is_empty());

    // 4. Live TOTP & atomic HOTP increment on a Login item.
    let otp_secret = SecretBytes::from_slice(b"12345678901234567890");
    let login_payload = Payload::Extended {
        inner: Box::new(Payload::Login(LoginBody {
            username: SecretBytes::from_slice(b"alice"),
            password: SecretBytes::from_slice(b"login-pass-2026"),
            totp: Some(TotpConfig {
                alg: TotpAlg::Sha1,
                digits: 6,
                period_secs: 30,
                secret: SecretBytes::from_slice(otp_secret.expose()),
            }),
            urls: vec![SecretText::new("https://vault.example.com")],
            recovery_codes: vec![],
            custom_fields: vec![],
            notes: SecretBytes::new(Vec::new()),
        })),
        custom_fields: vec![],
        hotp: Some(HotpConfig {
            alg: TotpAlg::Sha1,
            digits: 6,
            counter: 0,
            secret: SecretBytes::from_slice(otp_secret.expose()),
        }),
        urls: vec![],
        notes: SecretBytes::new(vec![]),
    };
    let login_item = backend
        .create_secret_payload(
            default_vault_id,
            None,
            "web/example",
            Some("Example Login"),
            vec![],
            Some("globe"),
            None,
            login_payload,
            None,
            None,
        )
        .await
        .unwrap();
    let totp = backend
        .compute_totp(default_vault_id, login_item.id)
        .await
        .unwrap();
    assert_eq!(totp.code.as_str().len(), 6);
    let totp_exp = backend.totp_expires_at().unwrap();
    assert!(!backend.expire_stale_totp_at(totp_exp - 1));
    assert!(backend.totp_code().is_some());
    assert!(backend.expire_stale_totp_at(totp_exp));
    assert!(backend.totp_code().is_none());
    // Recompute before HOTP increment check.
    let _ = backend
        .compute_totp(default_vault_id, login_item.id)
        .await
        .unwrap();

    let expected_h0 = compute_hotp(vaelguard_seal::OtpAlgorithm::Sha1, &otp_secret, 0, 6).unwrap();
    let expected_h1 = compute_hotp(vaelguard_seal::OtpAlgorithm::Sha1, &otp_secret, 1, 6).unwrap();
    let actual_h0 = backend
        .advance_hotp(default_vault_id, login_item.id)
        .await
        .unwrap()
        .clone();
    assert_eq!(actual_h0.as_str(), expected_h0.as_str());
    let actual_h1 = backend
        .advance_hotp(default_vault_id, login_item.id)
        .await
        .unwrap()
        .clone();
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
            default_vault_id,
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
        .issue_agent_token(default_vault_id, "ci-bot", &[pol_id], None, Some(5))
        .await
        .unwrap();
    let tok_id = issued.token_id;
    let raw_tok_copy = issued.raw_token.as_str().to_owned();
    assert!(raw_tok_copy.starts_with("vgc_"));
    assert!(!format!("{backend:?}").contains(&raw_tok_copy));
    let tok_rv = backend.agent_tokens()[0].row_version;
    backend
        .revoke_agent_token(default_vault_id, tok_id, tok_rv)
        .await
        .unwrap();
    assert!(backend.agent_tokens()[0].revoked_at.is_some());
    backend
        .revoke_agent_policy(default_vault_id, pol_id, pol_rv)
        .await
        .unwrap();
    assert!(backend.agent_policies()[0].revoked_at.is_some());

    // 7. age Export / Import + .vgdb Merge into personal.vgdb.
    let age_id = AgeKey::generate().expect("generate age key");
    let age_recip = age_id.public_key.clone();
    let age_sec = SecretText::new(&age_id.private_key);
    let age_path = dir.path().join("work-default.vga1.age");
    backend
        .export_vault_age(
            default_vault_id,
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
            "default",
            &age_path,
            &AgeImportIdentity::X25519Identity(age_sec),
            MergeStrategy::KeepBoth,
        )
        .await
        .unwrap();
    assert!(imp_report.created >= 3);

    // Add a unique entry in personal.vgdb, then switch to work.vgdb and merge_vgdb_file!
    let p_vault_id = backend.selected_vault_id().unwrap();
    backend
        .create_secret_payload(
            p_vault_id,
            None,
            "personal/only-in-personal",
            Some("Personal Only"),
            vec![],
            None,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"personal-val"))),
            None,
            None,
        )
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
        .merge_vgdb_file(
            &db1,
            Some(&pw1),
            None,
            None,
            "default",
            MergeStrategy::KeepBoth,
            false,
        )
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
                "default",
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
            "default",
            MergeStrategy::PreferNewer,
            false,
        )
        .await
        .unwrap();
    assert!(merge_report.created >= 1);
    assert!(
        backend
            .secrets()
            .iter()
            .any(|it| it.path == "personal/only-in-personal")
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
    assert!(!backend.secrets().is_empty());
    assert_eq!(daemon.unlocked_db_paths().await.len(), 1);

    // Reject merge_vgdb_file while in daemon-only mode without direct local unlock.
    let daemon_merge_err = backend
        .merge_vgdb_file(
            &db1,
            Some(&pw1),
            None,
            None,
            "default",
            MergeStrategy::KeepBoth,
            false,
        )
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
    let (vault_id, login_id, pk_id, pk_priv_hex, otp_secret) = rt_tokio.block_on(async {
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
        let icon = backend
            .import_custom_icon_bytes(vid, Some("ui-logo"), &png_bytes)
            .await
            .unwrap();

        let otp_sec = SecretBytes::from_slice(b"12345678901234567890");
        let login = backend
            .create_secret_payload(
                vid,
                None,
                "corp/sso",
                Some("Corp SSO"),
                vec!["env=prod".to_owned()],
                Some(&icon.id),
                None,
                Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"sso-alice"),
                    password: SecretBytes::from_slice(b"RevealedLoginSecret#77"),
                    totp: Some(TotpConfig {
                        alg: TotpAlg::Sha1,
                        digits: 6,
                        period_secs: 30,
                        secret: SecretBytes::from_slice(otp_sec.expose()),
                    }),
                    urls: vec![SecretText::new("https://sso.example.com")],
                    recovery_codes: vec![],
                    custom_fields: vec![CustomField {
                        name: "backup_pin".to_owned(),
                        kind: CustomFieldKind::Hidden,
                        value: SecretBytes::from_slice(b"PIN-9944"),
                    }],
                    notes: SecretBytes::new(Vec::new()),
                }),
                None,
                None,
            )
            .await
            .unwrap();
        let pk =
            generate_passkey_body("sso.example.com", "Corp", "alice", PasskeyAlg::Es256).unwrap();
        let pk_priv_hex: String = pk
            .private_key
            .expose()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pk_item = backend
            .create_passkey_secret(
                vid,
                None,
                "passkeys/sso",
                Some("Corp Passkey"),
                vec![],
                Some("passkey"),
                pk,
            )
            .await
            .unwrap();
        (vid, login.id, pk_item.id, pk_priv_hex, otp_sec)
    });
    let _ = otp_secret;
    let rt_tokio_handle = Arc::clone(&rt_tokio);

    let app = DesktopApp::with_runtime(rt_tokio, backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // 1. Verify cached icon Pixels count, Passkeys tab & reveal -> assert ZERO Passkey private_key hex or Login secret/TOTP in AccessKit!
    assert_eq!(rt.state.cached_icon_pixel_count(), 1);
    assert_eq!(rt.state.cached_icon_sha_count(), 1);
    let pk_key = format!("entry-{pk_id}");
    assert!(rt.accessibility_action(&pk_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let pk_rev = rt.state.backend.revealed().unwrap();
    assert!(!pk_rev.as_display_text().contains(&pk_priv_hex));
    assert!(
        !rt.accessibility_json().to_string().contains(&pk_priv_hex),
        "AccessKit must NEVER expose Passkey private_key hex"
    );

    let tree = rt.accessibility_json();
    assert!(find_a11y_node(&tree, "kind-passkey").is_some());
    let login_key = format!("entry-{login_id}");
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("compute-totp-btn", Ak::Click, None));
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
    assert!(find_a11y_node(&tree_detail, "revealed-payload-box").is_some());
    assert!(find_a11y_node(&tree_detail, "totp-code-box").is_some());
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
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("compute-totp-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("copy-secret-btn", Ak::Click, None));
    rt.frame(0.0);

    let policy_id = rt.state.backend.agent_policies()[0].id;
    rt_tokio_handle.block_on(async {
        rt.state
            .backend
            .issue_agent_token(vault_id, "lock-wipe-check", &[policy_id], None, None)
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
        s.editor.secret_value_edit.replace_text("entry-secret-tmp");
        s.editor.login_username_edit.replace_text("user-tmp");
        s.editor
            .login_urls
            .push(rune::TextEdit::new("https://secret.example"));
        s.editor
            .login_otp_uri_edit
            .replace_text("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP");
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
    assert!(rt.state.editor.secret_value_edit.text.is_empty());
    assert!(rt.state.editor.login_username_edit.text.is_empty());
    assert!(rt.state.editor.login_otp_uri_edit.text.is_empty());
    assert!(rt.state.custom_field_value_edit.text.is_empty());
    assert!(rt.state.age_export_passphrase_edit.text.is_empty());
    assert!(rt.state.age_import_secret_edit.text.is_empty());
    assert!(rt.state.age_import_ssh_path_edit.text.is_empty());
    assert!(rt.state.merge_vgdb_passphrase_edit.text.is_empty());
    assert!(rt.state.remote_auth_secret_edit.text.is_empty());
    assert!(rt.state.remote_unlock_secret_edit.text.is_empty());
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
        let ovid = other_backend.selected_vault_id().unwrap();
        other_backend
            .create_secret_payload(
                ovid,
                None,
                "incoming/merged-from-ui",
                Some("Merged From UI"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                    b"merged-secret-payload",
                ))),
                None,
                None,
            )
            .await
            .unwrap();
        other_backend.lock();
    });

    // Initialize main .vgdb with two vaults, a Login (TOTP + HOTP), and a Secret entry.
    let mut backend = DesktopBackend::new();
    let otp_sec = SecretBytes::from_slice(b"12345678901234567890");
    let (v1_id, v2_id, login_id, secret_id) = rt_tokio.block_on(async {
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
        let v2 = backend
            .create_vault("second", "Second Vault", None, VaultKind::Personal)
            .await
            .unwrap()
            .id;
        backend.select_vault(v1).await.unwrap();

        let login = backend
            .create_secret_payload(
                v1,
                None,
                "corp/hotp-login",
                Some("HOTP Login"),
                vec!["env=prod".to_owned()],
                None,
                None,
                Payload::Extended {
                    inner: Box::new(Payload::Login(LoginBody {
                        username: SecretBytes::from_slice(b"bob"),
                        password: SecretBytes::from_slice(b"SwitchWipeSecret#1"),
                        totp: Some(TotpConfig {
                            alg: TotpAlg::Sha1,
                            digits: 6,
                            period_secs: 30,
                            secret: SecretBytes::from_slice(otp_sec.expose()),
                        }),
                        urls: vec![],
                        recovery_codes: vec![],
                        custom_fields: vec![],
                        notes: SecretBytes::new(Vec::new()),
                    })),
                    custom_fields: vec![],
                    hotp: Some(HotpConfig {
                        alg: TotpAlg::Sha1,
                        digits: 6,
                        counter: 0,
                        secret: SecretBytes::from_slice(otp_sec.expose()),
                    }),
                    urls: vec![],
                    notes: SecretBytes::new(vec![]),
                },
                None,
                None,
            )
            .await
            .unwrap();
        let sec = backend
            .create_secret_payload(
                v1,
                None,
                "corp/other-secret",
                Some("Other Secret"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                    b"other-secret-val",
                ))),
                None,
                None,
            )
            .await
            .unwrap();
        (v1, v2, login.id, sec.id)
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
    assert!(rt.accessibility_action(&login_key, Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("advance-hotp-btn", Ak::Click, None));
    rt.frame(0.0);
    let h0 = compute_hotp(vaelguard_seal::OtpAlgorithm::Sha1, &otp_sec, 0, 6).unwrap();
    let h0_actual = rt.state.backend.hotp_code().unwrap().as_str().to_owned();
    assert_eq!(h0_actual, h0.as_str());
    let hotp_tree = rt.accessibility_json();
    assert!(find_a11y_node(&hotp_tree, "hotp-code-box").is_some());
    assert!(!hotp_tree.to_string().contains(&h0_actual));

    assert!(rt.accessibility_action("advance-hotp-btn", Ak::Click, None));
    rt.frame(0.0);
    let h1 = compute_hotp(vaelguard_seal::OtpAlgorithm::Sha1, &otp_sec, 1, 6).unwrap();
    assert_eq!(rt.state.backend.hotp_code().unwrap().as_str(), h1.as_str());

    // B. Wipe-on-switch checks (entry switch, kind filter change, pane switch, vault switch).
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("compute-totp-btn", Ak::Click, None));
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
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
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

    // 4. Vault switch wipes transient secrets cleanly.
    rt_tokio_handle.block_on(async {
        rt.state
            .backend
            .reveal_secret(v1_id, login_id, None)
            .await
            .unwrap();
    });
    assert!(rt.state.backend.revealed().is_some());
    let _ = v2_id;
    assert!(rt.accessibility_action("vault-second", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.backend.revealed().is_none());
    assert!(rt.accessibility_action("vault-default", Ak::Click, None));
    rt.frame(0.0);

    // C. .age export/import + .vgdb merge via UI.
    let age_out = dir.path().join("ui-export.vga1.age");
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
        s.age_import_vault_slug_edit.replace_text("second");
        s.age_import_secret_edit.replace_text("age-ui-passphrase");
        s.merge_vgdb_path_edit
            .replace_text(db_other.to_str().unwrap());
        s.merge_vgdb_passphrase_edit
            .replace_text("ui-v2-extra-passphrase-2026");
        s.merge_vault_slug_edit.replace_text("default");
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
            .any(|it| it.path == "incoming/merged-from-ui")
    );
    assert!(find_a11y_node(&rt.accessibility_json(), "merge-report-card").is_some());

    // D. Shared DaemonServer mode: "Daemon Unlocked" header badge + PutItem create via UI.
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
        s.editor.kind = VaultSecretKind::Secret;
        s.editor.title_edit.replace_text("Daemon UI Entry");
        s.editor.secret_value_edit.replace_text("daemon-secret-999");
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state.backend.secrets().iter().any(
            |it| it.title.as_deref() == Some("Daemon UI Entry") && it.path == "daemon-ui-entry"
        ),
        "daemon PutSecret via submit_entry_editor must create item with derived canonical path"
    );
    assert!(rt.state.editor.secret_value_edit.text.is_empty());

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);
    rt_tokio_handle.block_on(async {
        daemon.shutdown().await;
    });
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
    let (vault_id, folder_id) = rt_tokio.block_on(async {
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
            .create_group(vid, None, "Backend", None, None)
            .await
            .unwrap();

        let s1 = backend
            .create_secret_payload(
                vid,
                Some(grp.id),
                "prod/api-token",
                Some("Stripe API Key"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"sec-1"))),
                None,
                None,
            )
            .await
            .unwrap();
        backend
            .set_secret_tags(vid, s1.id, &[("env", Some("prod")), ("team", Some("core"))])
            .await
            .unwrap();

        let s2 = backend
            .create_secret_payload(
                vid,
                None,
                "staging/db-login",
                Some("Postgres Staging"),
                vec![],
                None,
                None,
                Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"pguser"),
                    password: SecretBytes::from_slice(b"pgpass-123"),
                    totp: None,
                    urls: vec![],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: SecretBytes::new(vec![]),
                }),
                None,
                None,
            )
            .await
            .unwrap();
        backend
            .set_secret_tags(vid, s2.id, &[("env", Some("staging"))])
            .await
            .unwrap();

        let _s3 = backend
            .create_secret_payload(
                vid,
                Some(grp.id),
                "notes/runbook",
                Some("Incident Runbook"),
                vec![],
                None,
                None,
                Payload::Note(vaelguard_core::NoteBody {
                    body: SecretBytes::from_slice(b"step 1"),
                    tags: vec![],
                    custom_fields: vec![],
                }),
                None,
                None,
            )
            .await
            .unwrap();

        backend.select_vault(vid).await.unwrap();
        (vid, grp.id)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    let baseline_refreshes = rt.state.backend.vault_refresh_count();
    assert_eq!(rt.state.backend.secrets().len(), 3);
    assert_eq!(rt.state.backend.vault_tags().len(), 3);

    // Simulate repeated search keystrokes via `refresh_secrets_from_search` (the `on_change` handler)
    // and verify ZERO DB queries / decryptions occur while filtering in memory.
    for (typed, expected_count) in [
        ("s", 3usize),      // Stripe API Key + staging/db-login + notes/runbook
        ("st", 2),          // Stripe API Key + staging/db-login
        ("stripe", 1),      // Stripe API Key (title match)
        ("POSTGRES", 1),    // Postgres Staging (case-insensitive title match)
        ("prod/api", 1),    // path match
        ("nonexistent", 0), // empty match
        ("", 3),            // cleared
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

    // Kind, folder, and KV tag filters must also run purely in memory.
    rt.update(|s, _| s.backend.set_kind_filter(Some(VaultSecretKind::Login)));
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].path, "staging/db-login");
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    rt.update(|s, _| {
        s.backend.set_kind_filter(None);
        s.backend.set_folder_filter(Some(folder_id));
    });
    assert_eq!(rt.state.backend.secrets().len(), 2);
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    rt.update(|s, _| {
        s.backend.set_folder_filter(None);
        s.backend
            .set_tag_filter(Some(("env".to_owned(), Some("prod".to_owned()))));
    });
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].path, "prod/api-token");
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    // Key-only tag filter (`value == None`) matches any value for key `env`.
    rt.update(|s, _| s.backend.set_tag_filter(Some(("env".to_owned(), None))));
    assert_eq!(rt.state.backend.secrets().len(), 2);
    assert_eq!(rt.state.backend.vault_refresh_count(), baseline_refreshes);

    // Locking clears cached items, tags, and vault state completely.
    let _ = vault_id;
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

    // 1. Pre-validation & missing hardware provider MUST fail closed BEFORE creating any .vgdb on disk.
    let orphan_no_yk = dir.path().join("orphan-no-yk.vgdb");
    let orphan_bad_alias = dir.path().join("orphan-bad-alias.vgdb");
    let orphan_short_pw = dir.path().join("orphan-short-pw.vgdb");
    let orphan_missing_fido_cid = dir.path().join("orphan-missing-fido.vgdb");
    let strong_pw = SecretBytes::from_slice(b"hardware-enforced-pass-2026");
    let short_pw = SecretBytes::from_slice(b"short");

    rt_tokio.block_on(async {
        let mut no_hw_backend = DesktopBackend::new();
        // Override providers to none; hardware create without valid provider/device must fail closed.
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
        // On systems without `ykman` installed this returns Unavailable; even if `ykman` exists,
        // without a physical key it fails before writing `.vgdb` (never creating a 1FA DB).
        if no_yk_err.is_err() {
            assert!(
                !orphan_no_yk.exists(),
                "failed YubiKey create must leave zero orphan .vgdb files"
            );
        }
    });

    // 2. Create .vgdb via UI with YubiKey Slot 2 + FIDO2 PRF selected -> both enrolled + hints persisted!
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

    // Valid YubiKey Slot 2 + FIDO2 PRF create via UI.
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
        rt.state.backend.is_local_unlocked(),
        "hardware-enrolled .vgdb create via UI must succeed"
    );

    // Verify hints & manifest: slot 2 YubiKey + FIDO2 hint persisted (NO silent 1FA downgrade!).
    rt_tokio.block_on(async {
        let hints = list_unlock_slot_hints(&hw_db, false).await.unwrap();
        assert_eq!(hints.len(), 1);
        assert!(
            hints[0].factors.iter().any(|f| {
                f.kind == LocalFactorKind::YubiKeyChallenge && f.yubikey_slot == Some(2)
            })
        );
        assert!(hints[0].factors.iter().any(|f| {
            f.kind == LocalFactorKind::Fido2HmacSecret
                && f.fido2_credential_id.as_deref() == Some(b"\xde\xad\xbe\xef\xca\xfe\xba\xbe")
        }));
    });

    rt.update(|s, tx| s.on_lock(tx));
    rt.frame(0.0);

    // Add a password-only 1FA fallback slot to prove unlock with hardware flags NEVER falls back to 1FA!
    rt_tokio.block_on(async {
        let mut unlock_b = DesktopBackend::new();
        unlock_b.set_providers(Some(yk.clone()), Some(fido.clone()), None);
        unlock_b
            .unlock_with_factors(
                &hw_db,
                None,
                Some(&strong_pw),
                None,
                None,
                false,
                true,
                2,
                true,
                None,
                false,
            )
            .await
            .expect("unlock with YubiKey slot 2 + FIDO2");
        unlock_b.lock();

        // Add a second 1FA password-only slot directly via LocalVaultClient + SoftwareYubiKey/Fido2
        let client = vaelguard_client::unlock_with_providers(
            &hw_db,
            None,
            &vaelguard_client::ProviderUnlockInputs {
                password: Some(&strong_pw),
                yubikey: Some(yk.as_ref()),
                fido2: Some(fido.as_ref()),
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();
        let _ = client
            .add_unlock_slot(
                "fallback-1fa",
                &[LocalFactorInput::Password(&strong_pw)],
                TEST_PASS_PARAMS,
            )
            .await
            .unwrap();
        drop(client);

        // Requesting YubiKey slot 1 (wrong slot!) MUST fail closed, NOT unlock slot 2 or 1FA slot.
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
            "unlocking with wrong YubiKey slot 1 must fail closed"
        );
        assert!(!unlock_b.is_local_unlocked());

        // Requesting YubiKey slot 2 with a wrong hardware key MUST fail closed, NOT fall back to 1FA slot!
        let wrong_yk = Arc::new(SoftwareYubiKeyProvider::new(KeyBytes::new([0x99; 32])));
        unlock_b.set_providers(Some(wrong_yk), Some(fido.clone()), None);
        let wrong_yk_err = unlock_b
            .unlock_with_factors(
                &hw_db,
                None,
                Some(&strong_pw),
                None,
                None,
                false,
                true,
                2,
                true,
                None,
                false,
            )
            .await;
        assert!(
            wrong_yk_err.is_err(),
            "wrong YubiKey must fail closed and never silently fall back to 1FA password-only slot"
        );
        assert!(!unlock_b.is_local_unlocked());

        // Requesting FIDO2 only with wrong FIDO2 key MUST fail closed, NOT fall back to 1FA slot!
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
                None,
                false,
            )
            .await;
        assert!(
            wrong_fido_err.is_err(),
            "wrong FIDO2 token must fail closed and never fall back to 1FA password-only slot"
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
    let (v1_id, login_id) = rt_tokio.block_on(async {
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
        let _ = backend
            .import_custom_icon_bytes(vid, Some("custom-icon"), &png)
            .await
            .unwrap();
        let item = backend
            .create_secret_payload(
                vid,
                None,
                "corp/login-1",
                Some("Corp Login"),
                vec![],
                None,
                None,
                Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"alice@corp"),
                    password: SecretBytes::from_slice(b"CorpSecret#2026"),
                    totp: None,
                    urls: vec![],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: SecretBytes::new(vec![]),
                }),
                None,
                None,
            )
            .await
            .unwrap();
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

    // 1. login_username_edit is .secure() (never leaked to accessibility tree) and cleared on submit!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Login;
        s.editor.title_edit.replace_text("UI Created Login");
        s.editor.login_username_edit.replace_text("HiddenUiUser#99");
        s.editor.login_password_edit.replace_text("HiddenUiPass#99");
    });
    rt.frame(0.0);
    let tree_json = rt.accessibility_json().to_string();
    assert!(
        !tree_json.contains("HiddenUiUser#99"),
        "login_username_edit must use .secure() and never leak into accessibility tree"
    );
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state.editor.login_username_edit.text.is_empty(),
        "login_username_edit must clear on submit"
    );
    assert!(rt.state.editor.login_password_edit.text.is_empty());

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

    // 3. Disconnect daemon via UI button clears backend caches, icon_pixel_cache, entry_username_edit, and clipboards.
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
        rt.state
            .backend
            .reveal_secret(v1_id, login_id, None)
            .await
            .unwrap();
        rt.state
            .backend
            .daemon_clipboard_set(&SecretText::new("daemon-clip-secret"), Some(30))
            .await
            .unwrap();
    });
    rt.update(|s, tx| {
        s.editor.login_username_edit.replace_text("stale-user");
        let copy = tx.copy_secret("local-clip-secret", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.state.cached_icon_pixel_count() > 0);
    assert!(rt.accessibility_action("local-slots-btn", Ak::Click, None));
    rt.frame(0.0);
    // Note: switch_pane clears login_username_edit & active_copy; repopulate right before clicking Disconnect!
    rt.update(|s, tx| {
        s.editor
            .login_username_edit
            .replace_text("stale-user-before-dc");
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
    assert!(rt.state.editor.login_username_edit.text.is_empty());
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
            .create_secret(
                rv.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Secret,
                    path: "remote/sec".to_owned(),
                    folder_id: None,
                    title: Some("Remote Secret".to_owned()),
                    tags: vec![],
                    summary: None,
                    disabled: false,
                    expires_at: None,
                    payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"remote-secret-val")),
                        urls: vec![],
                        notes: Default::default(),
                        custom_fields: vec![],
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: vec![],
                },
            )
            .await
            .unwrap();
        rt.state
            .backend
            .reveal_secret(rv.id, ri.id, None)
            .await
            .unwrap();
    });
    rt.update(|s, tx| {
        s.editor
            .login_username_edit
            .replace_text("remote-user-secret");
        let copy = tx.copy_secret("remote-clip-secret", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.state.backend.revealed().is_some());
    assert!(!rt.state.backend.secrets().is_empty());

    // Lock the remote server out-of-band, then refresh status in DesktopApp!
    rt_tokio.block_on(async {
        let external = vaelguard_client::RemoteClient::new(&base_url).unwrap();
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
    assert!(rt.state.editor.login_username_edit.text.is_empty());
    assert_eq!(rt.state.cached_icon_pixel_count(), 0);

    // Disconnect remote via UI button also runs unified wipe.
    click_tools_item(&mut rt, "remote-admin-btn");
    rt.update(|s, tx| {
        s.editor.login_username_edit.replace_text("remote-dc-user");
        let copy = tx.copy_secret("remote-dc-clip", std::time::Duration::from_secs(30));
        s.active_copy = Some(copy);
    });
    assert!(rt.accessibility_action("disconnect-remote-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(!rt.state.backend.is_remote_connected());
    assert!(rt.state.active_copy.is_none());
    assert!(rt.state.editor.login_username_edit.text.is_empty());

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
    let vid = backend.selected_vault_id().unwrap();
    let item = backend
        .create_secret_payload(
            vid,
            None,
            "files/blob",
            Some("Blob"),
            vec![],
            None,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"x"))),
            None,
            None,
        )
        .await
        .unwrap();

    // 1. Multi-chunk (> 8192 bytes) attach + export roundtrip & explicit 0600 mode.
    let real_dir = dir.path().join("real").join("nested");
    std::fs::create_dir_all(&real_dir).unwrap();
    let payload_20k: Vec<u8> = (0..20_000).map(|i| (i % 251) as u8).collect();
    let big_src = real_dir.join("big-secret.bin");
    std::fs::write(&big_src, &payload_20k).unwrap();

    let att = backend
        .attach_file(vid, item.id, &big_src, "application/octet-stream")
        .await
        .unwrap();
    let big_dest = real_dir.join("exported.bin");
    backend
        .export_attachment(vid, att.id, &big_dest)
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
        .attach_file(vid, item.id, &sym_nested_src, "application/octet-stream")
        .await;
    assert!(
        matches!(attach_sym_err, Err(ClientError::InvalidInput(_))),
        "attach_file must reject symlinked multi-level ancestor"
    );

    let export_sym_err = backend
        .export_attachment(vid, att.id, &sym_nested_dest)
        .await;
    assert!(
        matches!(export_sym_err, Err(ClientError::InvalidInput(_))),
        "export_attachment must reject symlinked multi-level ancestor"
    );

    let icon_file = real_dir.join("icon.png");
    std::fs::write(&icon_file, make_test_png_4x4()).unwrap();
    let icon_sym_err = backend
        .import_custom_icon_file(vid, Some("sym"), sym_root.join("nested").join("icon.png"))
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
            "default",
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
            "default",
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
            "default",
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
    let vid = rt.state.backend.selected_vault_id().unwrap();
    rt_tokio.block_on(async {
        rt.state
            .backend
            .create_secret_payload(
                vid,
                None,
                "prod/db",
                Some("Prod DB"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                    b"super-secret-value",
                ))),
                None,
                None,
            )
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
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].path, "prod/db");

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

    // 4. Verify UI disabled notices across Generator (HIBP), Import/Export (age), Backup/Sync (Litestream/Sync),
    //    and Entry Editor (Passkey ES256-only, Key Age/Ed25519 disabled, OTP SHA-1 disabled).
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

    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| s.editor.kind = VaultSecretKind::Passkey);
    rt.frame(0.0);
    let pk_tree = rt.accessibility_json();
    assert!(find_a11y_node(&pk_tree, "passkey-fips-disabled-notice").is_some());
    let pk_alg_json = find_a11y_node(&pk_tree, "passkey-alg-select")
        .unwrap()
        .to_string();
    assert!(pk_alg_json.contains("ES256 (P-256)"));
    assert!(!pk_alg_json.contains("Ed25519"));

    rt.update(|s, _| s.editor.kind = VaultSecretKind::Key);
    rt.frame(0.0);
    let key_tree = rt.accessibility_json();
    assert!(find_a11y_node(&key_tree, "key-fips-disabled-notice").is_some());

    rt.update(|s, _| s.editor.kind = VaultSecretKind::Login);
    rt.frame(0.0);
    let login_tree = rt.accessibility_json();
    assert!(find_a11y_node(&login_tree, "otp-fips-disabled-notice").is_some());

    // 5. Backend MUST refuse every non-FIPS action with ClientError::FipsDisallowed!
    let vid = rt.state.backend.selected_vault_id().unwrap();
    let age_out = dir.path().join("blocked.age");
    let hibp_file = dir.path().join("hibp.txt");
    std::fs::write(&hibp_file, b"0000000000000000000000000000000000000000:1\n").unwrap();

    rt_tokio.block_on(async {
        let b = &mut rt.state.backend;

        let age_exp_err = b
            .export_vault_age(
                vid,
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
                "default",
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

        let ed_pk =
            generate_passkey_body("example.com", "Ex", "alice", PasskeyAlg::Ed25519).unwrap();
        let ed_pk_err = b
            .create_passkey_secret(vid, None, "pk/ed", None, vec![], None, ed_pk)
            .await
            .expect_err("Ed25519 passkey must fail in FIPS mode");
        assert!(matches!(ed_pk_err, ClientError::FipsDisallowed(_)));

        let es_pk = generate_passkey_body("example.com", "Ex", "alice", PasskeyAlg::Es256).unwrap();
        b.create_passkey_secret(vid, None, "pk/es256", None, vec![], None, es_pk)
            .await
            .expect("ES256 passkey must succeed in FIPS mode");

        let ssh_ed_err = b
            .create_ssh_key_secret(
                vid,
                None,
                "ssh/ed",
                None,
                vec![],
                None,
                SshKeyAlg::Ed25519,
                "blocked",
            )
            .await
            .expect_err("Ed25519 SSH key must fail in FIPS mode");
        assert!(matches!(ssh_ed_err, ClientError::FipsDisallowed(_)));

        b.create_ssh_key_secret(
            vid,
            None,
            "ssh/p256",
            None,
            vec![],
            None,
            SshKeyAlg::EcdsaNistP256,
            "fips-p256",
        )
        .await
        .expect("P-256 SSH key must succeed in FIPS mode");

        let age_key_err = b
            .create_secret_payload(
                vid,
                None,
                "key/age",
                None,
                vec![],
                None,
                None,
                Payload::Key(KeyBody {
                    key_usage: KeyUsage::Age,
                    visibility: KeyVisibility::Private,
                    algorithm: "x25519".to_owned(),
                    format: KeyBodyFormat::GenericRaw(SecretBytes::from_slice(b"age-secret")),
                }),
                None,
                None,
            )
            .await
            .expect_err("KeyUsage::Age must fail in FIPS mode");
        assert!(matches!(age_key_err, ClientError::FipsDisallowed(_)));

        let sha1_totp_err = b
            .create_secret_payload(
                vid,
                None,
                "login/sha1-totp",
                None,
                vec![],
                None,
                None,
                Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"u"),
                    password: SecretBytes::from_slice(b"p"),
                    totp: Some(TotpConfig {
                        alg: TotpAlg::Sha1,
                        digits: 6,
                        period_secs: 30,
                        secret: SecretBytes::from_slice(b"12345678901234567890"),
                    }),
                    urls: vec![],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: SecretBytes::new(vec![]),
                }),
                None,
                None,
            )
            .await
            .expect_err("SHA-1 TOTP must fail in FIPS mode");
        assert!(matches!(sha1_totp_err, ClientError::FipsDisallowed(_)));

        let sha1_hotp_err = b
            .create_secret_payload(
                vid,
                None,
                "login/sha1-hotp",
                None,
                vec![],
                None,
                None,
                Payload::Extended {
                    inner: Box::new(Payload::Login(LoginBody {
                        username: SecretBytes::from_slice(b"u"),
                        password: SecretBytes::from_slice(b"p"),
                        totp: None,
                        urls: vec![],
                        recovery_codes: vec![],
                        custom_fields: vec![],
                        notes: SecretBytes::new(vec![]),
                    })),
                    custom_fields: vec![],
                    hotp: Some(HotpConfig {
                        alg: TotpAlg::Sha1,
                        digits: 6,
                        counter: 0,
                        secret: SecretBytes::from_slice(b"12345678901234567890"),
                    }),
                    urls: vec![],
                    notes: SecretBytes::new(vec![]),
                },
                None,
                None,
            )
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
        let raw_otp = SecretBytes::from_slice(b"12345678901234567890");
        assert!(matches!(
            compute_totp_fips(TotpAlg::Sha1.into(), &raw_otp, 60, 30, 6, true),
            Err(SealError::FipsDisallowed(_))
        ));
        assert!(matches!(
            compute_hotp_fips(TotpAlg::Sha1.into(), &raw_otp, 0, 6, true),
            Err(SealError::FipsDisallowed(_))
        ));

        let sha256_item = b
            .create_secret_payload(
                vid,
                None,
                "login/sha256-totp",
                None,
                vec![],
                None,
                None,
                Payload::Login(LoginBody {
                    username: SecretBytes::from_slice(b"u"),
                    password: SecretBytes::from_slice(b"p"),
                    totp: Some(TotpConfig {
                        alg: TotpAlg::Sha256,
                        digits: 6,
                        period_secs: 30,
                        secret: SecretBytes::from_slice(&[0x42u8; 32]),
                    }),
                    urls: vec![],
                    recovery_codes: vec![],
                    custom_fields: vec![],
                    notes: SecretBytes::new(vec![]),
                }),
                None,
                None,
            )
            .await
            .expect("SHA-256 TOTP must succeed in FIPS mode");
        b.compute_totp(vid, sha256_item.id)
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
                "default",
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
        let fips_src_vid = aux_b.selected_vault_id().unwrap();
        aux_b
            .create_secret_payload(
                fips_src_vid,
                None,
                "fips/merged-secret",
                Some("Merged FIPS Secret"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"fips-merged"))),
                None,
                None,
            )
            .await
            .unwrap();
        aux_b.lock();
        let merge_fips_rep = b
            .merge_vgdb_file(
                &fips_src,
                Some(&pw),
                None,
                None,
                "default",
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
            .sync_vault_with_remote(vid, vid)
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

    // Omitted-algorithm otpauth:// URI in UI Login editor refuses with FipsDisallowed!
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Login;
        s.editor.title_edit.replace_text("omitted-alg-ui");
        s.editor.login_username_edit.replace_text("alice");
        s.editor.login_password_edit.replace_text("Pass123!");
        s.editor
            .login_otp_uri_edit
            .replace_text("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP");
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .status_banner
            .as_ref()
            .is_some_and(|(is_err, msg)| *is_err && msg.contains("FIPS"))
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
    assert!(rt.accessibility_action("editor-discard-continue-btn", Ak::Click, None));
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
    // Remote Key entry editor keeps editor-key-material-input visible & exposes unified KeyUsage!
    rt.update(|s, _| {
        s.pane = vaelguard_desktop::RightPaneView::NewEntry;
        s.editor.kind = VaultSecretKind::Key;
    });
    rt.frame(0.0);
    let remote_key_tree = rt.accessibility_json();
    assert!(find_a11y_node(&remote_key_tree, "editor-key-material-input").is_some());
    assert!(find_a11y_node(&remote_key_tree, "key-fips-disabled-notice").is_some());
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
        let vid1 = b1.selected_vault_id().unwrap();
        b1.create_secret_payload(
            vid1,
            None,
            "legacy/secret",
            Some("Legacy Secret"),
            vec![],
            None,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"legacy-secret-value",
            ))),
            None,
            None,
        )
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
        let vid2 = b2.selected_vault_id().unwrap();
        b2.create_secret_payload(
            vid2,
            None,
            "legacy/fips-ready",
            Some("FIPS Ready Secret"),
            vec![],
            None,
            None,
            Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(
                b"fips-ready-value",
            ))),
            None,
            None,
        )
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
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].path, "legacy/secret");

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

    rt.update(|s, _| s.switch_pane(vaelguard_desktop::RightPaneView::LocalUnlock));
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
        assert_eq!(verify_b.secrets().len(), 1);
        assert_eq!(verify_b.secrets()[0].path, "legacy/fips-ready");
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
        let vid = bad_b.selected_vault_id().unwrap();
        let ed_ssh = generate_ssh_key_body(SshKeyAlg::Ed25519, "legacy-ed").unwrap();
        bad_b
            .create_secret_payload(
                vid,
                None,
                "ssh/legacy-ed",
                Some("Legacy Ed25519 SSH"),
                vec![],
                None,
                None,
                Payload::Key(ed_ssh),
                None,
                None,
            )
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
    use vaelguard_core::api::{
        Base64Bytes, CreateSecretRequestDto, KeyFormatDto, KeyMetaInputDto, KeyPayloadDto,
        SshKeyAlgDto, UpdateSecretRequestDto, VaultPayloadDto, WireSecretBytes,
    };
    use vaelguard_core::{Id, KeyUsage, KeyVisibility};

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
        let vault = vaelguard_core::Id::now_v7();
        assert!(matches!(
            backend
                .import_kdbx(vault, &missing, SecretBytes::from_slice(b"fixture"), None)
                .await,
            Err(ClientError::FipsDisallowed(_))
        ));
        assert!(matches!(
            backend
                .export_kdbx(vault, &missing, SecretBytes::from_slice(b"fixture"), None)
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

        let vid = Id::now_v7();
        let iid = Id::now_v7();

        // 2. Remote Key create/update with Ed25519 / X25519 / age metadata or payload must fail with FipsDisallowed.
        for alg in ["Ed25519", "X25519", "age"] {
            let create_req = CreateSecretRequestDto {
                id: None,
                version_id: None,
                secret_kind: VaultSecretKind::Key,
                path: format!("keys/{alg}"),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                disabled: false,
                expires_at: None,
                payload: Some(VaultPayloadDto::Key(KeyPayloadDto {
                    key_usage: if alg == "age" {
                        KeyUsage::Age
                    } else {
                        KeyUsage::Ssh
                    },
                    visibility: KeyVisibility::Private,
                    algorithm: alg.to_owned(),
                    body: if alg == "Ed25519" {
                        KeyFormatDto::SshParsed {
                            alg: SshKeyAlgDto::Ed25519,
                            pub_blob: Base64Bytes(vec![1, 2, 3]),
                            comment: String::new(),
                            private: None,
                        }
                    } else {
                        KeyFormatDto::GenericRaw {
                            bytes: WireSecretBytes::new(SecretBytes::from_slice(b"raw")),
                        }
                    },
                })),
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(KeyMetaInputDto {
                    key_usage: if alg == "age" {
                        KeyUsage::Age
                    } else {
                        KeyUsage::Ssh
                    },
                    key_kind: match alg {
                        "Ed25519" => Some(vaelguard_core::KeyKind::Ed25519),
                        "X25519" | "age" => Some(vaelguard_core::KeyKind::X25519),
                        _ => None,
                    },
                    visibility: KeyVisibility::Private,
                    algorithm: alg.to_owned(),
                    fingerprint: "0".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            };
            let create_err = backend
                .create_secret(vid, create_req)
                .await
                .expect_err("remote Key create with non-FIPS alg must fail");
            assert!(matches!(create_err, ClientError::FipsDisallowed(_)));

            let update_req = UpdateSecretRequestDto {
                expected_row_version: 1,
                version_id: None,
                path: format!("keys/{alg}"),
                folder_id: None,
                title: None,
                tags: vec![],
                summary: None,
                payload: None,
                inner_ciphertext: None,
                inner_metadata_cipher: None,
                dek_id: None,
                dek_epoch: None,
                key_meta: Some(KeyMetaInputDto {
                    key_usage: if alg == "age" {
                        KeyUsage::Age
                    } else {
                        KeyUsage::Ssh
                    },
                    key_kind: match alg {
                        "Ed25519" => Some(vaelguard_core::KeyKind::Ed25519),
                        "X25519" | "age" => Some(vaelguard_core::KeyKind::X25519),
                        _ => None,
                    },
                    visibility: KeyVisibility::Private,
                    algorithm: alg.to_owned(),
                    fingerprint: "0".repeat(64),
                    public_blob: None,
                    comment: None,
                }),
                cert_meta: None,
                login_index: vec![],
            };
            let update_err = backend
                .update_secret(vid, iid, update_req)
                .await
                .expect_err("remote Key update with non-FIPS key_meta must fail");
            assert!(matches!(update_err, ClientError::FipsDisallowed(_)));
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
    let (vid, platform_id, staging_id, depth8_id) = rt_tokio.block_on(async {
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
            .create_group(vid, None, "Platform", Some("folder"), None)
            .await
            .unwrap();
        let staging = backend
            .create_group(vid, Some(platform.id), "Staging", Some("server"), None)
            .await
            .unwrap();

        // Build nested depth = 8 chain (`Platform -> Staging -> L3..L8`).
        let mut cur = staging.id;
        for lvl in 3..=8 {
            cur = backend
                .create_group(vid, Some(cur), &format!("Lvl{lvl}"), None, None)
                .await
                .unwrap()
                .id;
        }
        assert_eq!(backend.folder_depth(cur), 8);

        // Root secret (no group)
        backend
            .create_secret_payload(
                vid,
                None,
                "root-secret",
                Some("Root Secret"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"r1"))),
                None,
                None,
            )
            .await
            .unwrap();

        // Grouped secret under Platform/Staging
        backend
            .create_secret_payload(
                vid,
                Some(staging.id),
                "platform/staging/api-token",
                Some("API Token"),
                vec![],
                None,
                None,
                Payload::Secret(SecretBody::Opaque(SecretBytes::from_slice(b"s1"))),
                None,
                None,
            )
            .await
            .unwrap();

        // Key items across SSH, age, Symmetric ("Other Keys")
        backend
            .generate_and_store_key(
                vid,
                None,
                "SSH Ed25519",
                vaelguard_core::KeyKind::Ed25519,
                KeyUsage::Ssh,
                "ops@host",
                None,
                vec![],
                None,
            )
            .await
            .unwrap();
        backend
            .generate_and_store_key(
                vid,
                None,
                "age Recipient",
                vaelguard_core::KeyKind::X25519,
                KeyUsage::Age,
                "",
                None,
                vec![],
                None,
            )
            .await
            .unwrap();
        backend
            .generate_and_store_key(
                vid,
                None,
                "AES Root Key",
                vaelguard_core::KeyKind::Symmetric256,
                KeyUsage::Symmetric,
                "",
                None,
                vec![],
                None,
            )
            .await
            .unwrap();

        // Note, Login, Cert
        backend
            .create_secret_payload(
                vid,
                None,
                "ops-note",
                Some("Ops Note"),
                vec![],
                None,
                None,
                Payload::Note(vaelguard_core::NoteBody {
                    body: SecretBytes::from_slice(b"runbook"),
                    tags: vec![],
                    custom_fields: vec![],
                }),
                None,
                None,
            )
            .await
            .unwrap();

        (vid, platform.id, staging.id, cur)
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // The visible Keys facet includes all usages; usage-specific backend filters remain supported.
    assert!(rt.accessibility_action("kind-key", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 3);
    rt.update(|s, _| {
        s.backend
            .set_filter_chip(vaelguard_desktop::EntryFilterChip::SshKeys)
    });
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key_usage, Some(KeyUsage::Ssh));

    rt.update(|s, _| {
        s.backend
            .set_filter_chip(vaelguard_desktop::EntryFilterChip::AgeKeys)
    });
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(rt.state.backend.secrets()[0].key_usage, Some(KeyUsage::Age));

    rt.update(|s, _| {
        s.backend
            .set_filter_chip(vaelguard_desktop::EntryFilterChip::OtherKeys)
    });
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(
        rt.state.backend.secrets()[0].key_usage,
        Some(KeyUsage::Symmetric)
    );

    assert!(rt.accessibility_action("kind-note", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.secrets().len(), 1);
    assert_eq!(
        rt.state.backend.secrets()[0].secret_kind,
        VaultSecretKind::Note
    );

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
            .any(|s| s.path == "root-secret")
    );
    assert!(
        !rt.state
            .backend
            .secrets()
            .iter()
            .any(|s| s.path == "platform/staging/api-token")
    );

    // 3. Depth 8 group disables `+ Subfolder` button in sidebar!
    assert!(rt.accessibility_action(&format!("group-{depth8_id}"), Ak::Click, None));
    rt.frame(0.0);
    let tree_d8 = rt.accessibility_json();
    assert!(has_a11y_state(
        find_a11y_node(&tree_d8, "sidebar-add-group-btn").unwrap(),
        "disabled"
    ));
    assert!(has_a11y_state(
        find_a11y_node(&tree_d8, &format!("group-add-sub-{depth8_id}")).unwrap(),
        "disabled"
    ));

    // 4. Derived canonical path preview in Entry Editor (NO raw path field!).
    assert!(rt.accessibility_action(&format!("group-{staging_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.title_edit.replace_text("Billing Webhook");
    });
    rt.frame(0.0);
    let tree_ed = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&tree_ed, "editor-derived-path-preview").unwrap()["name"],
        "platform/staging/billing-webhook"
    );

    // Root-level derived path preview omits prefix.
    rt.update(|s, _| s.editor.folder_id = None);
    rt.frame(0.0);
    let tree_ed_root = rt.accessibility_json();
    assert_eq!(
        find_a11y_node(&tree_ed_root, "editor-derived-path-preview").unwrap()["name"],
        "billing-webhook"
    );
    assert!(rt.accessibility_action("cancel-entry-btn", Ak::Click, None));
    rt.frame(0.0);

    // 5. Rename "Platform" -> "Infra" via GroupRenameMove modal and verify atomic path cascade!
    assert!(rt.accessibility_action(&format!("group-{platform_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action(&format!("group-edit-{platform_id}"), Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| s.group_modal.name_edit.replace_text("Infra"));
    assert!(rt.accessibility_action("modal-group-rename-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    assert!(rt.accessibility_action("group-all", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .any(|s| s.path == "infra/staging/api-token"),
        "group rename must cascade paths cleanly: {:?}",
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .map(|s| &s.path)
            .collect::<Vec<_>>()
    );
    let _ = vid;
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
    let vid = rt_tokio.block_on(async {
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

    // 1. Open Create Secret: verify NO dummy pre-filled title/secret!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.editor.title_edit.text.is_empty());
    assert!(rt.state.editor.secret_value_edit.text.is_empty());

    // 2. Add structured KV tag rows (add 2, remove 1), custom fields (Hidden + Text), URLs, Notes.
    assert!(rt.accessibility_action("editor-add-tag-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-tag-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-custom-field-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-custom-field-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-secret-url-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-secret-url-btn", Ak::Click, None));
    rt.frame(0.0);

    rt.update(|s, _| {
        s.editor.tags[0].key.replace_text("env");
        s.editor.tags[0].value.replace_text("prod");
        s.editor.tags[1].key.replace_text("dropme");
        s.editor.tags[1].value.replace_text("x");
        s.editor.custom_fields[0].name.replace_text("api-key-id");
        s.editor.custom_fields[0].value.replace_text("AKIA-HIDDEN");
        s.editor.custom_fields[0].hidden = true;
        s.editor.custom_fields[1].name.replace_text("owner");
        s.editor.custom_fields[1]
            .value
            .replace_text("platform-team");
        s.editor.custom_fields[1].hidden = false;
        s.editor.secret_urls[0].replace_text("https://a.example.com");
        s.editor.secret_urls[1].replace_text("https://b.example.com");
        s.editor.secret_notes_edit.replace_text("rotate every 90d");
    });
    assert!(rt.accessibility_action("editor-tag-rm-1", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.editor.tags.len(), 1);

    // 3. Open inline Password Generator modal from Secret editor -> generate -> Use Password!
    assert!(rt.accessibility_action("editor-generate-secret-btn", Ak::Click, None));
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

    // Generated password filled WITHOUT wiping tags, custom fields, URLs, or notes!
    assert_eq!(rt.state.editor.secret_value_edit.text, generated_pw);
    assert_eq!(rt.state.editor.tags[0].key.text, "env");
    assert_eq!(rt.state.editor.custom_fields.len(), 2);
    assert_eq!(rt.state.editor.secret_urls.len(), 2);
    assert_eq!(rt.state.editor.secret_notes_edit.text, "rotate every 90d");

    // 4. Submit with BLANK title -> inline validation error MUST preserve all draft buffers!
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.editor.validation_error.is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-validation-error").is_some());
    assert_eq!(rt.state.editor.secret_value_edit.text, generated_pw);
    assert_eq!(rt.state.editor.secret_notes_edit.text, "rotate every 90d");

    // 5. Fill Title and submit -> verify CODEC_VERSION_V3 URLs, Notes, CustomFields, and KV Tags persisted!
    rt.update(|s, _| s.editor.title_edit.replace_text("Stripe Gateway"));
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);

    let sec_id = rt.state.backend.selected_detail().unwrap().secret.id;
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    let rev = rt.state.backend.revealed().unwrap();
    assert_eq!(rev.secret_urls.len(), 2);
    assert_eq!(rev.secret_urls[0].as_str(), "https://a.example.com");
    assert_eq!(rev.secret_notes.as_str(), "rotate every 90d");
    assert_eq!(rev.custom_fields.len(), 2);
    assert_eq!(rev.custom_fields[0].kind, CustomFieldKind::Hidden);
    assert_eq!(rev.custom_fields[1].kind, CustomFieldKind::Text);
    assert_eq!(rt.state.backend.selected_secret_tags()[0].tag_key, "env");
    assert_eq!(
        rt.state.backend.selected_secret_tags()[0]
            .tag_value
            .as_deref(),
        Some("prod")
    );
    let _ = (vid, sec_id);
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
    rt.update(|s, _| s.open_create_editor(VaultSecretKind::Login));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.title_edit.replace_text("GitHub Prod");
        s.editor.login_username_edit.replace_text("   ");
        s.editor
            .login_otp_uri_edit
            .replace_text("otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1");
    });
    assert!(rt.accessibility_action("editor-generate-login-pw-btn", Ak::Click, None));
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
    assert_eq!(rt.state.editor.login_password_edit.text, gen_pw);

    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .editor
            .validation_error
            .as_deref()
            .is_some_and(|m| m.to_ascii_lowercase().contains("username"))
    );
    assert_eq!(
        rt.state.editor.login_password_edit.text, gen_pw,
        "failed username validation must preserve generated password"
    );

    // 2. Fix username & submit Login + CustomField + URL + Notes.
    assert!(rt.accessibility_action("editor-add-custom-field-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-add-login-url-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor
            .login_username_edit
            .replace_text("alice@github.com");
        s.editor.login_urls[0].replace_text("https://github.com/login");
        s.editor
            .login_notes_edit
            .replace_text("hardware 2fa backup");
        s.editor.custom_fields[0].name.replace_text("backup-pin");
        s.editor.custom_fields[0].value.replace_text("7391");
        s.editor.custom_fields[0].hidden = true;
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);

    let login_detail = rt.state.backend.selected_detail().unwrap().clone();
    assert_eq!(login_detail.secret.secret_kind, VaultSecretKind::Login);

    // 3. Compute live TOTP!
    assert!(rt.accessibility_action("compute-totp-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.backend.totp_code().unwrap().code.as_str().len(), 6);

    // 4. Create & Link Passkey directly inside Login Detail!
    assert!(rt.accessibility_action("create-link-passkey-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.passkey_modal.rp_id_edit.replace_text("github.com");
        s.passkey_modal.rp_name_edit.replace_text("GitHub");
        s.passkey_modal
            .user_name_edit
            .replace_text("alice@github.com");
    });
    assert!(rt.accessibility_action("modal-create-passkey-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    let updated_detail = rt.state.backend.selected_detail().unwrap();
    let linked_pks = rt.state.backend.linked_login_passkey_ids(updated_detail);
    assert_eq!(linked_pks.len(), 1);
    let pk_id = linked_pks[0];
    assert!(find_a11y_node(&rt.accessibility_json(), &format!("linked-passkey-{pk_id}")).is_some());

    // Unlink passkey from Login Detail
    assert!(rt.accessibility_action(&format!("unlink-passkey-{pk_id}"), Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .linked_login_passkey_ids(rt.state.backend.selected_detail().unwrap())
            .is_empty()
    );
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
    let vid = rt_tokio.block_on(async {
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
        backend.selected_vault_id().unwrap()
    });

    let app = DesktopApp::with_runtime(Arc::clone(&rt_tokio), backend);
    let mut rt = Runtime::new(app, view, (1280.0, 820.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. KeyGen modal -> generate Ed25519 SSH key -> Public Key visible WITHOUT reveal, Private Key masked until Reveal!
    click_tools_item(&mut rt, "header-keygen-btn");
    rt.update(|s, _| {
        s.keygen_modal.title_edit.replace_text("Bastion SSH");
        s.keygen_modal.usage = KeyUsage::Ssh;
        s.keygen_modal.key_kind = vaelguard_core::KeyKind::Ed25519;
        s.keygen_modal.comment_edit.replace_text("ops@bastion");
    });
    assert!(rt.accessibility_action("modal-keygen-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    let ssh_id = rt.state.backend.selected_detail().unwrap().secret.id;
    let tree_ssh = rt.accessibility_json();
    let pub_txt = find_a11y_node(&tree_ssh, "public-key-text").unwrap()["name"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(pub_txt.starts_with("ssh-ed25519 "));
    assert!(find_a11y_node(&tree_ssh, "masked-secret-placeholder").is_some());
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .revealed()
            .unwrap()
            .private_key_display()
            .is_some()
    );

    // 2. Encrypted PFX Certificate import WITHOUT linked secret -> auto-creates `<title>-secret` + Cert + Key!
    let gen_ec_body =
        vaelguard_seal::generate_key(vaelguard_core::KeyKind::EcP256, KeyUsage::Tls, "", false)
            .unwrap();
    let KeyBodyFormat::Unified(ref gen_ec) = gen_ec_body.format else {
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
    assert!(find_a11y_node(&rt.accessibility_json(), "modal-import-preview-box").is_some());

    rt.update(|s, _| {
        s.import_modal.title_edit.replace_text("API Internal TLS");
        s.import_modal.passphrase_edit.replace_text("pfx-pass-v1");
    });
    assert!(rt.accessibility_action("modal-import-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    let cert_id = rt.state.backend.selected_detail().unwrap().secret.id;
    let cert_detail = rt.state.backend.selected_detail().unwrap().clone();
    assert_eq!(cert_detail.secret.secret_kind, VaultSecretKind::Certificate);
    let pp_secret_id = rt
        .state
        .backend
        .linked_passphrase_secret_id(&cert_detail)
        .expect("PFX ExplicitNew auto-creates and links `<title>-secret`");
    let pp_summary = rt
        .state
        .backend
        .all_vault_secrets()
        .iter()
        .find(|s| s.id == pp_secret_id)
        .unwrap();
    assert_eq!(pp_summary.title.as_deref(), Some("API Internal TLS-secret"));
    assert_eq!(pp_summary.current_version_num, 1);

    // Linked Private Key card + jump button!
    let linked_key_id = rt
        .state
        .backend
        .linked_cert_key_id(&cert_detail)
        .expect("PFX import links CertKey to private key");
    assert!(rt.accessibility_action("open-linked-private-key-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.selected_detail().unwrap().secret.id,
        linked_key_id
    );

    // 3. Re-import a second PFX selecting existing `pp_secret_id` AND overriding passphrase -> updates secret to v2!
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
        s.import_modal.linked_passphrase_secret_id = Some(pp_secret_id);
        s.import_modal
            .passphrase_edit
            .replace_text("pfx-pass-v2-override");
    });
    assert!(rt.accessibility_action("modal-import-submit-btn", Ak::Click, None));
    rt.frame(0.0);

    let pp_after = rt
        .state
        .backend
        .all_vault_secrets()
        .iter()
        .find(|s| s.id == pp_secret_id)
        .unwrap();
    assert_eq!(
        pp_after.current_version_num, 2,
        "override passphrase with linked secret must update secret to v2"
    );

    // 4. Export Certificate via ExportKeyOrCert modal -> .pfx and .pem written cleanly!
    let export_pem_path = dir.path().join("exported-api.pem");
    assert!(rt.accessibility_action("detail-export-btn", Ak::Click, None));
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

    // 5. Version History: Inspect v1 & Restore across Secret (`pp_secret_id`) and Certificate (`cert_id`)!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, pp_secret_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert_eq!(rt.state.backend.selected_versions().len(), 2);

    // Inspect v1 read-only modal -> confirm v1 text shown without mutating current v2!
    assert!(rt.accessibility_action("inspect-version-1", Ak::Click, None));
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
            .current_version_num,
        2
    );

    // Restore v1 from modal -> creates v3 with v1's content while preserving v1..v3 chain!
    assert!(rt.accessibility_action("modal-version-restore-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .secret
            .current_version_num,
        3
    );
    assert_eq!(rt.state.backend.selected_versions().len(), 3);
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(
        rt.state.backend.revealed().unwrap().as_display_text(),
        "pfx-pass-v1"
    );

    // Version history also present on Key (`ssh_id`) and Certificate (`cert_id`).
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, ssh_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "version-history-card").is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "inspect-version-1").is_some());

    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, cert_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "version-history-card").is_some());
    assert!(find_a11y_node(&rt.accessibility_json(), "inspect-version-1").is_some());

    // Compatible key kinds under FIPS exclude Ed25519 / X25519 / Symmetric? (Symmetric allowed, Ed25519/X25519 excluded!)
    assert!(
        !vaelguard_desktop::compatible_key_kinds(KeyUsage::Ssh, true)
            .contains(&vaelguard_core::KeyKind::Ed25519)
    );
    assert!(
        vaelguard_desktop::compatible_key_kinds(KeyUsage::Ssh, true)
            .contains(&vaelguard_core::KeyKind::EcP256)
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

    let (vid, infra_id, key_id, cert_id, login_id, passkey_id, unified_seed_bytes, der_bytes) =
        rt_tokio.block_on(async {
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
                .create_group(vid, None, "Infra", None, None)
                .await
                .unwrap();

            // 1. Unified Ed25519 SSH key with 2 versions + custom fields + tags for scroll & NewVersion tests.
            let (key_sum, _) = backend
                .generate_and_store_key(
                    vid,
                    Some(infra.id),
                    "Unified Deploy Key",
                    vaelguard_core::KeyKind::Ed25519,
                    KeyUsage::Ssh,
                    "deploy@prod",
                    None,
                    vec!["env=prod".to_owned(), "team=core".to_owned()],
                    None,
                )
                .await
                .unwrap();
            let (orig_kk, orig_pub, orig_priv_vec, orig_comment_str) = {
                let key_rev = backend.reveal_secret(vid, key_sum.id, None).await.unwrap();
                let orig_kk = key_rev.key_kind.expect("expected Unified KeyKind");
                let RevealedPayload::Key {
                    public_blob: Some(ref orig_pub),
                    private_material: Some(ref orig_priv),
                    comment: ref orig_comment,
                    ..
                } = key_rev.payload
                else {
                    panic!("expected Unified Key payload");
                };
                (
                    orig_kk,
                    orig_pub.clone(),
                    orig_priv.expose().to_vec(),
                    orig_comment.clone().unwrap_or_default(),
                )
            };
            let key_detail = backend.selected_detail().unwrap().clone();
            backend
                .update_secret_payload(
                    vid,
                    key_sum.id,
                    key_detail.secret.folder_id,
                    &key_detail.secret.path,
                    key_detail.secret.title.as_deref(),
                    vec!["env=prod".to_owned()],
                    Payload::Extended {
                        inner: Box::new(Payload::Key(KeyBody {
                            key_usage: KeyUsage::Ssh,
                            visibility: KeyVisibility::Private,
                            algorithm: orig_kk.as_str().to_owned(),
                            format: KeyBodyFormat::Unified(UnifiedKeyMaterial {
                                key_kind: orig_kk,
                                public_key: Some(orig_pub),
                                private_key: Some(SecretBytes::from_slice(&orig_priv_vec)),
                                comment: orig_comment_str,
                            }),
                        })),
                        custom_fields: vec![
                            CustomField {
                                name: "api_pin".to_owned(),
                                kind: CustomFieldKind::Hidden,
                                value: SecretBytes::from_slice(b"9944"),
                            },
                            CustomField {
                                name: "owner".to_owned(),
                                kind: CustomFieldKind::Text,
                                value: SecretBytes::from_slice(b"platform-sre"),
                            },
                        ],
                        hotp: None,
                        urls: Vec::new(),
                        notes: SecretBytes::new(Vec::new()),
                    },
                    None,
                    None,
                    key_detail.secret.row_version,
                )
                .await
                .unwrap();

            // 2. Binary DER certificate linked via CertKey to `key_sum.id`.
            let gen_ec_body = vaelguard_seal::generate_key(
                vaelguard_core::KeyKind::EcP256,
                KeyUsage::Tls,
                "",
                false,
            )
            .unwrap();
            let KeyBodyFormat::Unified(ref ec_u) = gen_ec_body.format else {
                panic!("expected Unified EC key");
            };
            let der_bytes = build_test_x509_cert_der(
                ec_u.public_key.as_deref().unwrap(),
                "der-svc.internal",
                &[0x0A, 0x0B],
            );
            let cert_sum = backend
                .create_secret_payload(
                    vid,
                    Some(infra.id),
                    "infra/der-svc",
                    Some("DER Service Cert"),
                    Vec::new(),
                    None,
                    None,
                    Payload::Certificate(vaelguard_core::CertificateBody {
                        encoding: CertEncoding::Der,
                        leaf: der_bytes.clone(),
                        chain: Vec::new(),
                    }),
                    None,
                    None,
                )
                .await
                .unwrap();
            backend
                .link_cert_key(vid, cert_sum.id, key_sum.id)
                .await
                .unwrap();

            // 3. Login inside `Infra` folder with recovery codes + URL + notes, plus linked Passkey!
            let login_sum = backend
                .create_secret_payload(
                    vid,
                    Some(infra.id),
                    "infra/github-login",
                    Some("GitHub Admin"),
                    Vec::new(),
                    None,
                    None,
                    Payload::Login(LoginBody {
                        username: SecretBytes::from_slice(b"alice@example.com"),
                        password: SecretBytes::from_slice(b"InitialPass#99"),
                        totp: None,
                        urls: vec![SecretText::new("https://github.com")],
                        recovery_codes: vec![
                            SecretBytes::from_slice(b"RC-1111"),
                            SecretBytes::from_slice(b"RC-2222"),
                        ],
                        custom_fields: Vec::new(),
                        notes: SecretBytes::from_slice(b"Org admin login"),
                    }),
                    None,
                    None,
                )
                .await
                .unwrap();
            let pk_sum = backend
                .create_and_link_passkey_to_login(
                    vid,
                    login_sum.id,
                    Some(infra.id),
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
                cert_sum.id,
                login_sum.id,
                pk_sum.id,
                orig_priv_vec,
                der_bytes,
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

    // Select Unified Deploy Key, reveal it, and test H2 scrolling + H4 button wrapping + M5 reverse link!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, key_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("reveal-toggle-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    // M1: Hidden custom field defaults masked until explicit Show click!
    assert!(find_a11y_node(&rt.accessibility_json(), "toggle-cf-api_pin").is_some());
    assert!(rt.accessibility_action("toggle-cf-api_pin", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.state.revealed_hidden_fields.contains("api_pin"));

    // H4: Key action buttons (Revoke Key / Trash) stay inside detail-pane bounds.
    let (revoke_rect, _) = rt.presented("revoke-key-btn").unwrap();
    let (trash_rect, _) = rt.presented("trash-entry-btn").unwrap();
    assert!(
        revoke_rect[0] + revoke_rect[2] <= dp_rect[0] + dp_rect[2] + 0.5,
        "revoke-key-btn clipped right edge: {:?} vs detail-pane {:?}",
        revoke_rect,
        dp_rect
    );
    assert!(
        trash_rect[0] + trash_rect[2] <= dp_rect[0] + dp_rect[2] + 0.5,
        "trash-entry-btn clipped right edge: {:?} vs detail-pane {:?}",
        trash_rect,
        dp_rect
    );

    // M5: Key shows reverse jump card to linked Cert (`open-linked-cert-{cert_id}`).
    assert!(
        find_a11y_node(
            &rt.accessibility_json(),
            &format!("open-linked-cert-{cert_id}")
        )
        .is_some(),
        "Key detail must show reverse Linked Certificate jump card"
    );

    // H2: `detail-body` height fits inside `detail-pane` and mouse wheel scrolls down to Version History!
    let (body_rect, _) = rt.presented("detail-body").unwrap();
    assert!(
        body_rect[3] <= dp_rect[3] + 0.5,
        "detail-body height {} exceeded detail-pane height {}",
        body_rect[3],
        dp_rect[3]
    );
    let initial_vh_y = rt.presented("version-history-card").map(|(r, _)| r[1]);
    rt.wheel(
        dp_rect[0] + dp_rect[2] * 0.5,
        dp_rect[1] + dp_rect[3] * 0.5,
        -1200.0,
    );
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let (scrolled_vh_rect, _) = rt
        .presented("version-history-card")
        .expect("version-history-card must be reachable by scrolling detail-body");
    if let Some(prev_y) = initial_vh_y {
        assert!(
            scrolled_vh_rect[1] < prev_y,
            "wheel scroll must move version-history-card upward ({} -> {})",
            prev_y,
            scrolled_vh_rect[1]
        );
    }
    assert!(
        scrolled_vh_rect[1] < dp_rect[1] + dp_rect[3],
        "version-history-card must scroll into detail-pane viewport"
    );

    // M5: Passkey detail shows linked Logins jump card, and Create & Link Passkey defaults to Login's folder!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, passkey_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(
        find_a11y_node(
            &rt.accessibility_json(),
            &format!("open-linked-login-{login_id}")
        )
        .is_some(),
        "Passkey detail must show reverse Logins Linked card"
    );
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, login_id))
            .unwrap();
        // Reset sidebar folder filter to None so Passkey folder default MUST come from Login's folder!
        s.backend
            .set_folder_scope(vaelguard_desktop::FolderScope::All);
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("create-link-passkey-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.passkey_modal
            .rp_id_edit
            .replace_text("gitlab.example.com");
        s.passkey_modal
            .user_name_edit
            .replace_text("alice@example.com");
    });
    assert!(rt.accessibility_action("modal-create-passkey-submit-btn", Ak::Click, None));
    rt.frame(0.0);
    let new_pk = rt
        .state
        .backend
        .all_vault_secrets()
        .iter()
        .find(|s| s.path.contains("gitlab"))
        .expect("newly created passkey should exist")
        .clone();
    assert_eq!(
        new_pk.folder_id,
        Some(infra_id),
        "new passkey linked from Login must default to Login's folder_id"
    );

    // H1 & H2 & M1: Entry editor side-by-side Group/Title & KeyKind bounds + Cert TextArea NOT `.secure()`!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let (ed_panel, _) = rt.presented("entry-editor-panel").unwrap();
    let (title_rect, _) = rt.presented("entry-title-input").unwrap();
    assert!(
        title_rect[0] + title_rect[2] <= ed_panel[0] + ed_panel[2] + 0.5,
        "entry-title-input overflowed entry-editor-panel: {:?} vs {:?}",
        title_rect,
        ed_panel
    );
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Certificate;
    });
    rt.frame(0.0);
    assert!(!rt.state.editor.cert_material_edit.is_secure());
    let cert_tree = rt.accessibility_json();
    let cert_input_node = find_a11y_node(&cert_tree, "editor-cert-material-input").unwrap();
    assert!(!has_a11y_state(cert_input_node, "protected"));

    // H7: Dirty editor guard preserves draft on Keep Editing & discards on Discard & Continue!
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Secret;
        s.editor.title_edit.replace_text("Unsaved Draft Secret");
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("sidebar-new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-dirty-confirm-banner").is_some());
    assert_eq!(rt.state.editor.title_edit.text, "Unsaved Draft Secret");
    assert!(rt.accessibility_action("editor-keep-editing-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(find_a11y_node(&rt.accessibility_json(), "editor-dirty-confirm-banner").is_none());
    assert_eq!(rt.state.editor.title_edit.text, "Unsaved Draft Secret");

    // H7 & M2: `fill_generated_into_entry_form` populates active Login password without clobbering draft,
    // and `check_breach_offline` inspects `login_password_edit`!
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Login;
        s.editor.title_edit.replace_text("Portal Login");
        s.editor.login_username_edit.replace_text("alice");
        s.editor
            .login_urls
            .push(rune::TextEdit::new("https://portal.internal"));
        s.backend
            .generate_password(&PasswordGenConfig::default())
            .unwrap();
        s.fill_generated_into_entry_form();
    });
    rt.frame(0.0);
    assert_eq!(rt.state.editor.title_edit.text, "Portal Login");
    assert_eq!(rt.state.editor.login_username_edit.text, "alice");
    assert_eq!(
        rt.state.editor.login_urls[0].text,
        "https://portal.internal"
    );
    assert!(!rt.state.editor.login_password_edit.text.is_empty());

    let breach_split = sha1_prefix_and_suffix(&SecretBytes::from_slice(
        rt.state.editor.login_password_edit.text.as_bytes(),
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
        "check_breach_offline must check login_password_edit"
    );
    assert!(rt.accessibility_action("cancel-entry-btn", Ak::Click, None));
    rt.frame(0.0);

    // M2 + H3 + H6: PwGen modal auto-populates on open, footer inside bounds, Escape wipes!
    rt.update(|s, _| {
        s.backend.clear_generated_secret();
    });
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("editor-generate-secret-btn", Ak::Click, None));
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

    assert!(rt.accessibility_action("cancel-entry-btn", Ak::Click, None));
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
        rt_tokio
            .block_on(s.backend.select_secret(vid, key_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("detail-export-btn", Ak::Click, None));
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

    // H8: `NewVersion` preserves `Unified` Ed25519 key, `CertEncoding::Der`, Login `recovery_codes`, AND updates `expires_at`!
    assert!(rt.accessibility_action("new-version-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.key_comment_edit.replace_text("deploy@prod-v3");
        s.editor.expires_edit.replace_text("2030-01-01T00:00:00Z");
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.pane, RightPaneView::Detail);
    let key_v3_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(vid, key_id, None))
        .unwrap();
    assert_eq!(
        key_v3_rev.key_format_kind,
        Some(vaelguard_desktop::backend::RevealedKeyFormatKind::Unified)
    );
    match &key_v3_rev.payload {
        RevealedPayload::Key {
            private_material: Some(pk),
            comment,
            ..
        } => {
            assert_eq!(pk.expose(), unified_seed_bytes.as_slice());
            assert_eq!(comment.as_deref(), Some("deploy@prod-v3"));
        }
        other => panic!("expected Unified Key after NewVersion, got {other:?}"),
    }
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

    // `NewVersion` of DER certificate preserves `CertEncoding::Der` raw bytes!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, cert_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("new-version-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| s.editor.title_edit.replace_text("DER Service Cert v2"));
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.pane, RightPaneView::Detail);
    let cert_v2_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(vid, cert_id, None))
        .unwrap();
    match &cert_v2_rev.payload {
        RevealedPayload::Certificate { encoding, leaf, .. } => {
            assert_eq!(*encoding, CertEncoding::Der);
            assert_eq!(leaf, &der_bytes);
        }
        other => panic!("expected Certificate payload, got {other:?}"),
    }

    // `NewVersion` of Login preserves `recovery_codes` AND updates `expires_at`!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, login_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("new-version-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor
            .login_password_edit
            .replace_text("RotatedPass#2027");
        s.editor.expires_edit.replace_text("2031-06-01T00:00:00Z");
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    let login_v2_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(vid, login_id, None))
        .unwrap();
    assert_eq!(login_v2_rev.recovery_codes.len(), 2);
    assert_eq!(login_v2_rev.recovery_codes[0].expose(), b"RC-1111");
    assert_eq!(login_v2_rev.recovery_codes[1].expose(), b"RC-2222");
    match &login_v2_rev.payload {
        RevealedPayload::Login { password, .. } => {
            assert_eq!(password.as_str(), "RotatedPass#2027");
        }
        other => panic!("expected Login payload, got {other:?}"),
    }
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

    // M3: Destructive confirmation required for Revoke Key, Trash Entry, and Trash Group!
    rt.update(|s, _| {
        rt_tokio
            .block_on(s.backend.select_secret(vid, key_id))
            .unwrap();
    });
    rt.frame(0.0);
    assert!(rt.accessibility_action("revoke-key-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(matches!(
        rt.state.active_modal,
        ActiveModal::ConfirmDestructive(
            vaelguard_desktop::state::DestructiveAction::RevokeKey { .. }
        )
    ));
    assert!(rt.accessibility_action("modal-cancel-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .key_meta
            .as_ref()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert!(rt.accessibility_action("revoke-key-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(rt.accessibility_action("modal-confirm-destructive-btn", Ak::Click, None));
    rt.frame(0.0);
    assert!(
        rt.state
            .backend
            .selected_detail()
            .unwrap()
            .key_meta
            .as_ref()
            .unwrap()
            .revoked_at
            .is_some()
    );

    assert!(rt.accessibility_action("trash-entry-btn", Ak::Click, None));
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
            .all(|s| s.id != key_id)
    );

    // M6: `policy-include-subfolders-chk` + `custom-icon-slug-input` + M3 `trash-group-btn`!
    click_tools_item(&mut rt, "agent-policies-btn");
    let before_sub = rt.state.policy_include_subfolders;
    assert!(rt.accessibility_action("policy-include-subfolders-chk", Ak::Click, None));
    rt.frame(0.0);
    assert_eq!(rt.state.policy_include_subfolders, !before_sub);

    click_tools_item(&mut rt, "groups-icons-btn");
    assert!(find_a11y_node(&rt.accessibility_json(), "custom-icon-slug-input").is_some());
    let mut temp_gid = None;
    rt.update(|s, _| {
        temp_gid = Some(
            rt_tokio
                .block_on(
                    s.backend
                        .create_group(vid, None, "TempTrashGroup", None, None),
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
    assert!(rt.state.backend.folders().iter().all(|f| f.id != temp_gid));
    let _ = infra_id;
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

    // Reviewer fix: Remote `generate_and_store_key` with `passphrase: Some(...)` creates & links `<title>-secret`,
    // and rejects empty passphrase `Some("")` instead of discarding it!
    let empty_pp_err = rt_tokio
        .block_on(backend.generate_and_store_key(
            vid,
            None,
            "Bad Key",
            vaelguard_core::KeyKind::Ed25519,
            KeyUsage::Ssh,
            "",
            Some(&SecretText::new("")),
            Vec::new(),
            None,
        ))
        .expect_err("empty passphrase must be rejected in Remote mode");
    assert!(matches!(empty_pp_err, ClientError::InvalidInput(_)));

    let (remote_key, remote_pp) = rt_tokio
        .block_on(backend.generate_and_store_key(
            vid,
            None,
            "Remote Deploy Key",
            vaelguard_core::KeyKind::Ed25519,
            KeyUsage::Ssh,
            "ops@remote",
            Some(&SecretText::new("remote-passphrase-2026")),
            vec!["env=remote".to_owned()],
            None,
        ))
        .unwrap();
    let remote_pp = remote_pp.expect("Remote generate_and_store_key must create <title>-secret");
    assert_eq!(remote_pp.title.as_deref(), Some("Remote Deploy Key-secret"));
    rt_tokio
        .block_on(backend.select_secret(vid, remote_key.id))
        .unwrap();
    assert_eq!(
        backend.linked_passphrase_secret_id(backend.selected_detail().unwrap()),
        Some(remote_pp.id)
    );

    // UI in Remote mode: H8 verifies TOTP Login + Key metadata forwarding AND local-only control gating!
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
        find_a11y_node(&remote_tree, "detail-export-btn").unwrap(),
        "disabled"
    ));
    assert!(has_a11y_state(
        find_a11y_node(&remote_tree, "add-kv-tag-btn").unwrap(),
        "disabled"
    ));
    assert!(has_a11y_state(
        find_a11y_node(&remote_tree, "add-custom-field-btn").unwrap(),
        "disabled"
    ));

    // Create Remote Login with TOTP via editor (`VaultPayloadDto::from_payload`) -> TOTP survives!
    assert!(rt.accessibility_action("new-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    rt.update(|s, _| {
        s.editor.kind = VaultSecretKind::Login;
        s.editor.title_edit.replace_text("Remote SSO");
        s.editor.login_username_edit.replace_text("ops@remote.test");
        s.editor.login_password_edit.replace_text("RemotePw#42");
        s.editor.login_otp_use_uri = false;
        s.editor
            .login_otp_secret_edit
            .replace_text("JBSWY3DPEHPK3PXP");
    });
    assert!(rt.accessibility_action("submit-entry-btn", Ak::Click, None));
    rt.frame(0.0);
    let sso_id = rt.state.backend.selected_detail().unwrap().secret.id;
    let sso_rev = rt_tokio
        .block_on(rt.state.backend.reveal_secret(vid, sso_id, None))
        .unwrap();
    assert!(sso_rev.has_totp);
    assert!(matches!(sso_rev.payload, RevealedPayload::Login { .. }));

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
        s.keygen_modal.key_kind = vaelguard_core::KeyKind::Ed25519;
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
    assert!(
        rt.state
            .backend
            .all_vault_secrets()
            .iter()
            .any(|s| s.title.as_deref() == Some("Async Waker Key"))
    );
}
