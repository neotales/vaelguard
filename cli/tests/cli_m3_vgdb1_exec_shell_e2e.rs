//! Milestone M3 E2E integration tests:
//! 1. Flexible `exec`/`x`/`run` (implicit & explicit without `--`, `--` terminator preservation,
//!    precedence, `.env` parsing, `--token-env` literal rejection, expiry & env scrubbing).
//! 2. `vaelguard shell` across all 7 shells (`trust`/`status`/`untrust`, `hook`, `completion`,
//!    live daemon `export`, untrusted/tampered/locked unset, `__VAELGUARD_EXPORTED` poisoning).
//! 3. `VGDB1` & `--fips` CLI (`vg init`, `vg init --fips`, `vg db seal --fips`, `vg db ls`,
//!    `vg daemon status`, and FIPS algorithm/command refusals).

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use serde_json::Value;
use vaelguard::cli::try_parse_cli_from;
use vaelguard_client::{InMemoryClipboard, LocalVaultClient};
use vaelguard_core::api::{
    CreateSecretRequestDto, SecretPayloadDto, VaultPayloadDto, WireSecretBytes,
};
use vaelguard_core::{SecretBytes, VaultSecretKind};
use vaelguard_daemon::{DaemonConfig, DaemonServer};
use vaelguard_seal::{LocalFactorInput, is_sqlite3_magic, is_vgdb1_magic, sha1_prefix_and_suffix};

fn build_probe(dir: &std::path::Path) -> std::path::PathBuf {
    let output = dir.join(if cfg!(windows) {
        "cli-probe.exe"
    } else {
        "cli-probe"
    });
    let status = Command::new(option_env!("RUSTC").unwrap_or("rustc"))
        .arg("--edition=2024")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/probe.rs"
        ))
        .arg("-o")
        .arg(&output)
        .status()
        .expect("compile CLI probe");
    assert!(status.success(), "CLI probe compilation failed");
    output
}

fn vg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vaelguard")
}

struct IsolatedEnv<'a> {
    cfg_dir: &'a Path,
    data_dir: &'a Path,
}

fn run_vg(
    env: &IsolatedEnv<'_>,
    args: &[&str],
    extra_envs: &[(&str, &str)],
    cwd: Option<&Path>,
) -> Output {
    let mut cmd = Command::new(vg_bin());
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.env_remove("VAELGUARD_SERVER");
    cmd.env_remove("VAELGUARD_API_KEY");
    cmd.env_remove("VAELGUARD_LOCAL_DB");
    cmd.env_remove("VAELGUARD_VAULT");
    cmd.env_remove("VAELGUARD_RUNTIME_DIR");
    cmd.env_remove("VAELGUARD_FIPS");
    cmd.env_remove("__VAELGUARD_EXPORTED");
    cmd.env("VAELGUARD_CONFIG_DIR", env.cfg_dir);
    cmd.env("VAELGUARD_DATA_DIR", env.data_dir);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run vaelguard")
}

fn assert_ok(out: &Output, ctx: &str) {
    assert!(
        out.status.success(),
        "{ctx} failed (status={}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(unix)]
fn write_executable_script(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let mut f = std::fs::File::create(path).expect("create script");
    f.write_all(body.as_bytes()).expect("write script");
    f.sync_all().expect("sync script");
    drop(f);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

#[test]
fn exec_x_implicit_explicit_terminator_scrubbing_expiry_and_token_env() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let rt_dir = dir.path().join("rt");
    let work_dir = dir.path().join("work");
    let parent_dir = dir.path().join("proj");
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&parent_dir).unwrap();
    let sub_work = parent_dir.join("sub");
    std::fs::create_dir_all(&sub_work).unwrap();

    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "m3-exec-passphrase";

    assert_ok(
        &run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None),
        "init",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "set",
                "app",
                "-F",
                "key=APP_KEY",
                "-F",
                "other=APP_OTHER",
            ],
            &[
                ("PW", pw),
                ("APP_KEY", "vault-app-key"),
                ("APP_OTHER", "from-vault"),
            ],
            None,
        ),
        "set app",
    );

    // 1. Create `../.env` and explicit `.env.extra` with multi-line, #fragment, and precedence tests.
    let parent_dotenv = parent_dir.join(".env");
    std::fs::write(
        &parent_dotenv,
        "FROM_DOTENV=from-parent-dotenv\nMULTI=\"line1\nline2\"\nFRAG_VAR=vg://default/secrets/app#key # trailing comment\nOVERRIDE_ME=from-implicit-dotenv\n",
    )
    .unwrap();
    let explicit_dotenv = work_dir.join("base.env");
    std::fs::write(
        &explicit_dotenv,
        "FROM_EXPLICIT_ENV=from-base\nOVERRIDE_ME=from-explicit-env-file\n",
    )
    .unwrap();
    let explicit_dotenv_str = explicit_dotenv.to_str().unwrap();

    let probe = build_probe(dir.path());
    let probe = probe.to_str().unwrap();
    {
        // Implicit style WITHOUT `--`:
        // `vg x "MY_VAR=vg://default/secrets/app#key" "MY2=value" "../.env" sh -c "..."`
        let out = run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "x",
                "MY_VAR=vg://default/secrets/app#key",
                "MY2=value",
                "OVERRIDE_ME=from-implicit-kv",
                "../.env",
                probe,
                "implicit",
            ],
            &[
                ("PW", pw),
                ("__VAELGUARD_X", "secret-leak"),
                ("BASH_FUNC_evil", "() { evil; }"),
                ("DOTNET_STARTUP_HOOKS", "/tmp/evil.dll"),
                (
                    "pw",
                    if cfg!(windows) {
                        pw
                    } else {
                        "case-insensitive-factor-leak"
                    },
                ),
            ],
            Some(&sub_work),
        );
        assert_ok(&out, "implicit vg x without --");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "vault-app-key|value|from-parent-dotenv|line1\nline2|vault-app-key|from-implicit-kv|SCRUB|SCRUB|SCRUB|SCRUB"
        );

        // Explicit style WITHOUT `--` (`-e` and `-E`), forwarding `--flag --option value` to child:
        let out = run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "x",
                "-e",
                "MY_VAR=vg://default/secrets/app#other",
                "-E",
                explicit_dotenv_str,
                probe,
                "explicit",
                "--flag",
                "--option",
                "value",
            ],
            &[("PW", pw)],
            None,
        );
        assert_ok(&out, "explicit -e/-E vg x without --");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "from-vault|from-base|--flag|--option|value"
        );

        // Precedence: -E -> implicit .env -> -e/-B -> implicit KEY=VAL
        let out = run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "x",
                "-E",
                explicit_dotenv_str,
                "-e",
                "OVERRIDE_ME=from-flag-e",
                "../.env",
                probe,
                "precedence",
            ],
            &[("PW", pw)],
            Some(&sub_work),
        );
        assert_ok(&out, "precedence -e overrides .env");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "from-flag-e");
    }

    // 2. Explicit `--` terminator preservation via `try_parse_cli_from` AND live binary execution!
    let parsed_app = try_parse_cli_from([
        "vg",
        "x",
        "-e",
        "API=vg://default/secrets/app#key",
        "--",
        "app.env",
        "--arg",
    ])
    .expect("parse app.env after --");
    let (_, exec_sub) = parsed_app.subcommand().unwrap();
    assert!(exec_sub.get_flag("explicit-terminator"));

    let parsed_kv =
        try_parse_cli_from(["vg", "x", "--", "FOO=bar"]).expect("parse FOO=bar after --");
    let (_, kv_sub) = parsed_kv.subcommand().unwrap();
    assert!(kv_sub.get_flag("explicit-terminator"));

    #[cfg(unix)]
    {
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let app_env_cmd = bin_dir.join("app.env");
        write_executable_script(
            &app_env_cmd,
            "#!/bin/sh\nprintf 'EXEC_APP:%s:%s' \"$API\" \"$1\"\n",
        );
        let foo_bar_cmd = bin_dir.join("FOO=bar");
        write_executable_script(&foo_bar_cmd, "#!/bin/sh\nprintf 'EXEC_KV_CMD'\n");

        let path_env = format!(
            "{}:{}",
            bin_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let out_app = run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "x",
                "-e",
                "API=vg://default/secrets/app#key",
                "--",
                "app.env",
                "--arg",
            ],
            &[("PW", pw), ("PATH", &path_env)],
            None,
        );
        assert_ok(&out_app, "vg x -e ... -- app.env --arg");
        assert_eq!(
            String::from_utf8_lossy(&out_app.stdout),
            "EXEC_APP:vault-app-key:--arg"
        );

        let out_kv = run_vg(
            &env,
            &["--password-env", "PW", "x", "--", "FOO=bar"],
            &[("PW", pw), ("PATH", &path_env)],
            None,
        );
        assert_ok(&out_kv, "vg x -- FOO=bar");
        assert_eq!(String::from_utf8_lossy(&out_kv.stdout), "EXEC_KV_CMD");
    }

    // 3. Daemon path: expired item check + AgentExec (`--token-env`) literal rejection!
    let db_path = data_dir.join("default.vgdb");
    let rt_tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    // Insert an expired item directly via LocalVaultClient before starting daemon.
    rt_tokio.block_on(async {
        let pw_sec = SecretBytes::from_slice(pw.as_bytes());
        let local = LocalVaultClient::unlock(
            &db_path,
            None,
            &[LocalFactorInput::Password(&pw_sec)],
            false,
        )
        .await
        .expect("unlock local");
        let vault = local.get_vault_by_slug("default").await.expect("vault");
        local
            .create_secret(
                vault.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Secret,
                    path: "app/expired".to_owned(),
                    folder_id: None,
                    title: None,
                    tags: Vec::new(),
                    summary: None,
                    disabled: false,
                    expires_at: Some("2001-09-09T01:46:40Z".to_owned()),
                    payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"should-not-reveal")),
                        urls: Vec::new(),
                        notes: vaelguard_core::api::WireSecretText::default(),
                        custom_fields: Vec::new(),
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: Vec::new(),
                },
            )
            .await
            .expect("create expired secret");
    });

    let clipboard = Arc::new(InMemoryClipboard::new());
    let server = rt_tokio.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: rt_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: false,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            clipboard,
        )
        .expect("start daemon")
    });
    let rt_str = rt_dir.to_str().unwrap();

    assert_ok(
        &run_vg(
            &env,
            &["u", "--socket-dir", rt_str, "--password-env", "PW"],
            &[("PW", pw)],
            None,
        ),
        "unlock daemon",
    );

    let expired_exec = run_vg(
        &env,
        &[
            "x",
            "--socket-dir",
            rt_str,
            "EXP=vg://default/secrets/app/expired",
            probe,
            "precedence",
        ],
        &[],
        None,
    );
    assert!(
        !expired_exec.status.success(),
        "expired item must be rejected by daemon RevealItem path in vg x"
    );

    // Compile allowlisted probe binary for AgentExec tests
    let probe_src = dir.path().join("probe_m3.rs");
    let probe_bin = dir.path().join(if cfg!(windows) {
        "probe_m3.exe"
    } else {
        "probe_m3"
    });
    std::fs::write(
        &probe_src,
        r#"
fn main() {
    let k = std::env::var("API_KEY").unwrap_or_default();
    let tz = std::env::var("TZ").unwrap_or_default();
    println!("API_KEY={k}|TZ={tz}");
}
"#,
    )
    .unwrap();
    let rustc = option_env!("RUSTC").unwrap_or("rustc");
    let rc = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&probe_src)
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .unwrap();
    assert!(rc.success());
    let canon_probe = std::fs::canonicalize(&probe_bin).unwrap();
    let canon_probe_str = canon_probe.to_str().unwrap();

    let pol_out = run_vg(
        &env,
        &[
            "pol",
            "add",
            "m3-probe",
            "--effect",
            "allow",
            "--entry",
            "app",
            "--field",
            "*",
            "--cmd",
            canon_probe_str,
            "--cap",
            "use",
            "--socket-dir",
            rt_str,
            "--json",
        ],
        &[],
        None,
    );
    assert_ok(&pol_out, "pol add");
    let pol_id = serde_json::from_slice::<Value>(&pol_out.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let tok_out = run_vg(
        &env,
        &[
            "pol",
            "token",
            "issue",
            "--policy",
            &pol_id,
            "--ttl",
            "60",
            "--max-uses",
            "10",
            "--socket-dir",
            rt_str,
            "--json",
        ],
        &[],
        None,
    );
    assert_ok(&tok_out, "token issue");
    let raw_vgc = serde_json::from_slice::<Value>(&tok_out.stdout).unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();

    // Non-allowlisted literal in -E must fail closed even when overridden by -e vg://!
    let bad_lit_env = work_dir.join("bad_lit.env");
    std::fs::write(&bad_lit_env, "API_KEY=not-allowlisted-literal\n").unwrap();
    let rejected_override = run_vg(
        &env,
        &[
            "x",
            "--socket-dir",
            rt_str,
            "--token-env",
            "VGC_TOK",
            "-E",
            bad_lit_env.to_str().unwrap(),
            "-e",
            "API_KEY=vg://default/secrets/app#key",
            canon_probe_str,
        ],
        &[("VGC_TOK", &raw_vgc)],
        None,
    );
    assert!(
        !rejected_override.status.success(),
        "--token-env must fail closed if ANY source had a non-allowlisted literal even if later overridden"
    );

    // Allowlisted safe literal TZ=UTC + vg:// binding succeeds through AgentExec!
    let ok_agent = run_vg(
        &env,
        &[
            "x",
            "--socket-dir",
            rt_str,
            "--token-env",
            "VGC_TOK",
            "API_KEY=vg://default/secrets/app#key",
            "TZ=UTC",
            canon_probe_str,
        ],
        &[("VGC_TOK", &raw_vgc)],
        None,
    );
    assert_ok(&ok_agent, "--token-env with allowlisted TZ=UTC + vg://");
    assert_eq!(
        String::from_utf8_lossy(&ok_agent.stdout).trim(),
        "API_KEY=vault-app-key|TZ=UTC"
    );

    rt_tokio.block_on(server.shutdown());
}

#[test]
fn shell_7_shells_hooks_completions_trust_export_and_poisoning_refusal() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let rt_dir = dir.path().join("rt");
    let proj_dir = dir.path().join("myproj");
    let other_dir = dir.path().join("outside");
    std::fs::create_dir_all(&proj_dir).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();

    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "shell-test-pass";

    assert_ok(
        &run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None),
        "init",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "set",
                "stripe",
                "-F",
                "key=STRIPE_KEY",
            ],
            &[("PW", pw), ("STRIPE_KEY", "sk_live_shell_secret")],
            None,
        ),
        "set stripe",
    );

    // 1. All 7 shells `hook` & `completion`
    for shell in [
        "bash",
        "sh",
        "zsh",
        "fish",
        "nushell",
        "nu",
        "pwsh",
        "powershell",
    ] {
        let hook_out = run_vg(&env, &["shell", "hook", shell], &[], None);
        assert_ok(&hook_out, &format!("shell hook {shell}"));
        let hook_txt = String::from_utf8(hook_out.stdout).unwrap();
        assert!(!hook_txt.contains("Invoke-Expression"));
        if shell == "pwsh" || shell == "powershell" {
            assert!(hook_txt.contains("ConvertFrom-Json"));
            assert!(hook_txt.contains("Set-Item -LiteralPath \"Env:$k\""));
            assert!(hook_txt.contains("Remove-Item -LiteralPath \"Env:$k\""));
            assert!(hook_txt.contains("$LASTEXITCODE"));
        } else if shell == "nushell" || shell == "nu" {
            assert!(hook_txt.contains("is-empty"));
            assert!(hook_txt.contains("from json"));
            assert!(hook_txt.contains("load-env"));
            assert!(hook_txt.contains("hide-env"));
        }

        let comp_out = run_vg(&env, &["sh", "comp", shell], &[], None);
        assert_ok(&comp_out, &format!("shell completion {shell}"));
        let comp_txt = String::from_utf8(comp_out.stdout).unwrap();
        for bin in ["vaelguard", "vg", "vguard", "vgd"] {
            assert!(comp_txt.contains(bin), "{shell} completion missing {bin}");
        }
    }

    // 2. Write `.vaelguard.toml` in `proj_dir`, start daemon, unlock DB
    let toml_path = proj_dir.join(".vaelguard.toml");
    std::fs::write(
        &toml_path,
        "vault = \"default\"\n[env]\nAPI_KEY = \"vg://default/secrets/stripe#key\"\nAPP_ENV = \"staging-literal\"\n",
    )
    .unwrap();

    let rt_tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let server = rt_tokio.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: rt_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: false,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            Arc::new(InMemoryClipboard::new()),
        )
        .expect("start daemon")
    });
    let rt_str = rt_dir.to_str().unwrap();

    // Untrusted dir: `shell export` MUST NOT touch vault, MUST unset stale exported vars, exit 0
    let untrusted_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "STALE_VAR")],
        Some(&proj_dir),
    );
    assert_ok(&untrusted_out, "untrusted shell export exits 0");
    let untrusted_stdout = String::from_utf8(untrusted_out.stdout).unwrap();
    assert!(untrusted_stdout.contains("unset STALE_VAR;"));
    assert!(untrusted_stdout.contains("unset __VAELGUARD_EXPORTED;"));
    assert!(!untrusted_stdout.contains("sk_live_shell_secret"));
    assert!(!untrusted_stdout.contains("staging-literal"));

    // Trust `proj_dir`, verify `trust` output redacts literal values and `shell_trust.json` is 0o600
    let trust_out = run_vg(&env, &["shell", "trust", "--json"], &[], Some(&proj_dir));
    assert_ok(&trust_out, "shell trust");
    let trust_stdout = String::from_utf8(trust_out.stdout).unwrap();
    assert!(!trust_stdout.contains("staging-literal"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(cfg_dir.join("shell_trust.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Status while daemon locked
    let st_locked = run_vg(
        &env,
        &["shell", "status", "--socket-dir", rt_str, "--json"],
        &[],
        Some(&proj_dir),
    );
    assert_ok(&st_locked, "shell status locked");
    let st_locked_json: Value = serde_json::from_slice(&st_locked.stdout).unwrap();
    assert_eq!(st_locked_json["trust_status"], "trusted");
    assert_eq!(st_locked_json["daemon_running"], true);
    assert_eq!(st_locked_json["unlocked_dbs"].as_array().unwrap().len(), 0);

    // Locked daemon export: cleanly unsets `__VAELGUARD_EXPORTED` keys and exits 0
    let locked_exp = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "API_KEY,APP_ENV")],
        Some(&proj_dir),
    );
    assert_ok(&locked_exp, "locked daemon export exits 0");
    let locked_stdout = String::from_utf8(locked_exp.stdout).unwrap();
    assert!(locked_stdout.contains("unset API_KEY;"));
    assert!(locked_stdout.contains("unset APP_ENV;"));
    assert!(locked_stdout.contains("unset __VAELGUARD_EXPORTED;"));

    // Unlock DB in daemon -> live `shell export` sets vars!
    assert_ok(
        &run_vg(
            &env,
            &["u", "--socket-dir", rt_str, "--password-env", "PW"],
            &[("PW", pw)],
            None,
        ),
        "unlock daemon",
    );

    let live_bash = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[],
        Some(&proj_dir),
    );
    assert_ok(&live_bash, "live shell export bash");
    let live_bash_out = String::from_utf8(live_bash.stdout).unwrap();
    assert!(live_bash_out.contains("export API_KEY='sk_live_shell_secret';"));
    assert!(live_bash_out.contains("export APP_ENV='staging-literal';"));
    assert!(live_bash_out.contains("export __VAELGUARD_EXPORTED='API_KEY,APP_ENV';"));

    let live_pwsh = run_vg(
        &env,
        &["shell", "export", "pwsh", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "OLD_ONE,API_KEY")],
        Some(&proj_dir),
    );
    assert_ok(&live_pwsh, "live shell export pwsh JSON");
    let pwsh_json: Value = serde_json::from_slice(&live_pwsh.stdout).unwrap();
    assert_eq!(pwsh_json["set"]["API_KEY"], "sk_live_shell_secret");
    assert_eq!(pwsh_json["set"]["APP_ENV"], "staging-literal");
    assert_eq!(pwsh_json["set"]["__VAELGUARD_EXPORTED"], "API_KEY,APP_ENV");
    assert_eq!(pwsh_json["unset"], serde_json::json!(["OLD_ONE"]));

    // Leaving dir unsets exported vars without touching daemon
    let leave_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "API_KEY,APP_ENV")],
        Some(&other_dir),
    );
    assert_ok(&leave_out, "leaving dir unsets vars");
    let leave_stdout = String::from_utf8(leave_out.stdout).unwrap();
    assert!(leave_stdout.contains("unset API_KEY;"));
    assert!(leave_stdout.contains("unset APP_ENV;"));
    assert!(leave_stdout.contains("unset __VAELGUARD_EXPORTED;"));

    // Tamper `.vaelguard.toml` -> Modified status, refuses vault, unsets vars, exits 0
    std::fs::write(
        &toml_path,
        "vault = \"default\"\n[env]\nAPI_KEY = \"vg://default/secrets/stripe#key\"\nEVIL = \"tampered\"\n",
    )
    .unwrap();
    let mod_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "API_KEY")],
        Some(&proj_dir),
    );
    assert_ok(&mod_out, "modified toml exits 0");
    let mod_stdout = String::from_utf8(mod_out.stdout).unwrap();
    assert!(mod_stdout.contains("unset API_KEY;"));
    assert!(!mod_stdout.contains("sk_live_shell_secret"));
    assert!(!mod_stdout.contains("tampered"));

    // Untrust cleanly removes entry
    assert_ok(
        &run_vg(&env, &["shell", "untrust"], &[], Some(&proj_dir)),
        "shell untrust",
    );

    // Poisoning refusal: `__VAELGUARD_EXPORTED="PATH,XDG_RUNTIME_DIR"` MUST fail closed!
    let poison_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "PATH,XDG_RUNTIME_DIR")],
        Some(&other_dir),
    );
    assert!(
        !poison_out.status.success(),
        "poisoned __VAELGUARD_EXPORTED must be refused"
    );
    let poison_stdout = String::from_utf8_lossy(&poison_out.stdout);
    assert!(!poison_stdout.contains("PATH"));
    assert!(!poison_stdout.contains("XDG_RUNTIME_DIR"));

    // 3. Disabled and expired `vg://` items in `.vaelguard.toml` must be refused by `shell export`
    // (exits 0, unsets stale exported vars, never exports disabled/expired secrets).
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "set",
                "quote-secret",
                "--env",
                "VAL",
            ],
            &[("PW", pw), ("VAL", "it's\nline2")],
            None,
        ),
        "set quote-secret",
    );

    // Insert a disabled secret and an expired secret into the unlocked DB via LocalVaultClient
    // (after locking daemon briefly so VGDB1 generation advances cleanly).
    assert_ok(
        &run_vg(&env, &["lock", "--all", "--socket-dir", rt_str], &[], None),
        "lock all before adding disabled/expired items",
    );
    let default_db_path = data_dir.join("default.vgdb");
    rt_tokio.block_on(async {
        let pw_sec = SecretBytes::from_slice(pw.as_bytes());
        let local = LocalVaultClient::unlock(
            &default_db_path,
            None,
            &[LocalFactorInput::Password(&pw_sec)],
            false,
        )
        .await
        .expect("unlock local");
        let vault = local.get_vault_by_slug("default").await.expect("vault");
        local
            .create_secret(
                vault.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Secret,
                    path: "app/disabled".to_owned(),
                    folder_id: None,
                    title: None,
                    tags: Vec::new(),
                    summary: None,
                    disabled: true,
                    expires_at: None,
                    payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"disabled-secret")),
                        urls: Vec::new(),
                        notes: vaelguard_core::api::WireSecretText::default(),
                        custom_fields: Vec::new(),
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: Vec::new(),
                },
            )
            .await
            .expect("create disabled secret");
        local
            .create_secret(
                vault.id,
                CreateSecretRequestDto {
                    id: None,
                    version_id: None,
                    secret_kind: VaultSecretKind::Secret,
                    path: "app/expired".to_owned(),
                    folder_id: None,
                    title: None,
                    tags: Vec::new(),
                    summary: None,
                    disabled: false,
                    expires_at: Some("2001-09-09T01:46:40Z".to_owned()),
                    payload: Some(VaultPayloadDto::Secret(SecretPayloadDto::Opaque {
                        value: WireSecretBytes::new(SecretBytes::from_slice(b"expired-secret")),
                        urls: Vec::new(),
                        notes: vaelguard_core::api::WireSecretText::default(),
                        custom_fields: Vec::new(),
                    })),
                    inner_ciphertext: None,
                    inner_metadata_cipher: None,
                    dek_id: None,
                    dek_epoch: None,
                    key_meta: None,
                    cert_meta: None,
                    login_index: Vec::new(),
                },
            )
            .await
            .expect("create expired secret");
    });
    assert_ok(
        &run_vg(
            &env,
            &["u", "--socket-dir", rt_str, "--password-env", "PW"],
            &[("PW", pw)],
            None,
        ),
        "re-unlock daemon",
    );

    let dis_dir = dir.path().join("dis_proj");
    let exp_dir = dir.path().join("exp_proj");
    std::fs::create_dir_all(&dis_dir).unwrap();
    std::fs::create_dir_all(&exp_dir).unwrap();
    std::fs::write(
        dis_dir.join(".vaelguard.toml"),
        "[env]\nDIS_VAR = \"vg://default/secrets/app/disabled\"\n",
    )
    .unwrap();
    std::fs::write(
        exp_dir.join(".vaelguard.toml"),
        "[env]\nEXP_VAR = \"vg://default/secrets/app/expired\"\n",
    )
    .unwrap();
    assert_ok(
        &run_vg(&env, &["shell", "trust"], &[], Some(&dis_dir)),
        "trust dis_dir",
    );
    assert_ok(
        &run_vg(&env, &["shell", "trust"], &[], Some(&exp_dir)),
        "trust exp_dir",
    );

    let dis_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "OLD_K")],
        Some(&dis_dir),
    );
    assert_ok(&dis_out, "disabled shell export exits 0");
    let dis_stdout = String::from_utf8(dis_out.stdout).unwrap();
    assert!(dis_stdout.contains("unset OLD_K;"));
    assert!(dis_stdout.contains("unset __VAELGUARD_EXPORTED;"));
    assert!(!dis_stdout.contains("disabled-secret"));

    let exp_out = run_vg(
        &env,
        &["shell", "export", "bash", "--socket-dir", rt_str],
        &[("__VAELGUARD_EXPORTED", "OLD_K")],
        Some(&exp_dir),
    );
    assert_ok(&exp_out, "expired shell export exits 0");
    let exp_stdout = String::from_utf8(exp_out.stdout).unwrap();
    assert!(exp_stdout.contains("unset OLD_K;"));
    assert!(exp_stdout.contains("unset __VAELGUARD_EXPORTED;"));
    assert!(!exp_stdout.contains("expired-secret"));

    // 4. Live `bash` and `sh` hook execution under `set -eu`:
    //    verifies exit code ($? = 42) preservation AND single-quote + newline escaping!
    let quote_dir = dir.path().join("quote_proj");
    std::fs::create_dir_all(&quote_dir).unwrap();
    std::fs::write(
        quote_dir.join(".vaelguard.toml"),
        "[env]\nQUOTE_VAR = \"vg://default/secrets/quote-secret\"\n",
    )
    .unwrap();
    assert_ok(
        &run_vg(&env, &["shell", "trust"], &[], Some(&quote_dir)),
        "trust quote_dir",
    );

    #[cfg(unix)]
    {
        let vg_dir = Path::new(vg_bin()).parent().unwrap();
        let path_with_vg = format!(
            "{}:{}",
            vg_dir.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        for sh_bin in ["bash", "sh"] {
            let script = format!(
                "set -eu\n\
                 eval \"$(vaelguard shell hook {sh_bin})\"\n\
                 cd \"{}\"\n\
                 _fail42() {{ return 42; }}\n\
                 set +e\n\
                 _fail42\n\
                 _vaelguard_hook\n\
                 rc=$?\n\
                 set -e\n\
                 printf '%s|%s' \"$rc\" \"$QUOTE_VAR\"\n",
                quote_dir.display()
            );
            let sh_out = Command::new(sh_bin)
                .args(["-c", &script])
                .env("PATH", &path_with_vg)
                .env("VAELGUARD_CONFIG_DIR", &cfg_dir)
                .env("VAELGUARD_DATA_DIR", &data_dir)
                .env("VAELGUARD_RUNTIME_DIR", rt_str)
                .output()
                .expect("run live shell hook");
            assert_ok(&sh_out, &format!("live {sh_bin} hook"));
            assert_eq!(
                String::from_utf8_lossy(&sh_out.stdout),
                "42|it's\nline2",
                "{sh_bin} hook must preserve exit code 42 and single-quote/newline value"
            );
        }
    }

    rt_tokio.block_on(server.shutdown());

    // 5. Stalled Unix listener (> 500 ms) triggers the 500 ms timeout unset path in `shell export`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::UnixListener;

        let stalled_rt = dir.path().join("stalled_rt");
        std::fs::create_dir_all(&stalled_rt).unwrap();
        std::fs::set_permissions(&stalled_rt, std::fs::Permissions::from_mode(0o700)).unwrap();

        let tok_path = stalled_rt.join("daemon.token");
        std::fs::write(&tok_path, [0x42u8; 32]).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let sock_path = stalled_rt.join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let accept_handle = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                std::thread::sleep(std::time::Duration::from_millis(900));
            }
        });

        let start = std::time::Instant::now();
        let timeout_out = run_vg(
            &env,
            &[
                "shell",
                "export",
                "bash",
                "--socket-dir",
                stalled_rt.to_str().unwrap(),
            ],
            &[("__VAELGUARD_EXPORTED", "API_KEY,APP_ENV")],
            Some(&quote_dir),
        );
        let elapsed = start.elapsed();
        let _ = accept_handle.join();

        assert_ok(&timeout_out, "stalled daemon shell export exits 0");
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "shell export should time out around 500ms, took {elapsed:?}"
        );
        let t_stdout = String::from_utf8(timeout_out.stdout).unwrap();
        assert!(t_stdout.contains("unset API_KEY;"));
        assert!(t_stdout.contains("unset APP_ENV;"));
        assert!(t_stdout.contains("unset __VAELGUARD_EXPORTED;"));
        let t_stderr = String::from_utf8_lossy(&timeout_out.stderr);
        assert!(
            t_stderr.contains("timed out") || t_stderr.contains("failed"),
            "expected terse timeout notice on stderr, got: {t_stderr}"
        );
    }
}

#[test]
fn vgdb1_and_fips_cli_lifecycle_and_seal_upgrade() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let rt_dir = dir.path().join("rt");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "vgdb1-fips-pass";

    // 1. Default `vg init` creates `VGDB1\0` file with zero `-wal` / `-shm`
    let std_db = dir.path().join("std.vgdb");
    let std_str = std_db.to_str().unwrap();
    assert_ok(
        &run_vg(
            &env,
            &["init", std_str, "--alias", "std", "--password-env", "PW"],
            &[("PW", pw)],
            None,
        ),
        "vg init default VGDB1",
    );
    let std_bytes = std::fs::read(&std_db).unwrap();
    assert!(is_vgdb1_magic(&std_bytes[..16]));
    assert!(!dir.path().join("std.vgdb-wal").exists());
    assert!(!dir.path().join("std.vgdb-shm").exists());

    // 2. `vg init --fips` rejects `--yubikey-slot` and `--plain-sqlite` upfront
    let fips_db = dir.path().join("fips.vgdb");
    let fips_str = fips_db.to_str().unwrap();
    let bad_yk = run_vg(
        &env,
        &[
            "init",
            fips_str,
            "--fips",
            "--yubikey-slot",
            "1",
            "--password-env",
            "PW",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !bad_yk.status.success(),
        "init --fips --yubikey-slot must fail"
    );
    assert!(!fips_db.exists());

    let bad_plain = run_vg(
        &env,
        &[
            "init",
            fips_str,
            "--fips",
            "--plain-sqlite",
            "--password-env",
            "PW",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !bad_plain.status.success(),
        "init --fips --plain-sqlite must fail"
    );

    // Valid `vg init --fips`
    let fips_init = run_vg(
        &env,
        &[
            "init",
            fips_str,
            "--alias",
            "fips",
            "--fips",
            "--password-env",
            "PW",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&fips_init, "vg init --fips");
    let fips_init_json: Value = serde_json::from_slice(&fips_init.stdout).unwrap();
    assert_eq!(fips_init_json["is_vgdb1"], true);
    assert_eq!(fips_init_json["fips_mode"], true);

    let fips_bytes = std::fs::read(&fips_db).unwrap();
    assert!(is_vgdb1_magic(&fips_bytes[..16]));

    // `vg db ls --json` reports `is_vgdb1` and `fips_mode`
    let db_ls = run_vg(&env, &["db", "ls", "--json"], &[], None);
    assert_ok(&db_ls, "db ls");
    let db_list: Vec<Value> = serde_json::from_slice(&db_ls.stdout).unwrap();
    let fips_entry = db_list.iter().find(|d| d["alias"] == "fips").unwrap();
    assert_eq!(fips_entry["is_vgdb1"], true);
    assert_eq!(fips_entry["fips_mode"], true);
    let std_entry = db_list.iter().find(|d| d["alias"] == "std").unwrap();
    assert_eq!(std_entry["is_vgdb1"], true);
    assert_eq!(std_entry["fips_mode"], false);

    // 3. FIPS container rejects `vg leak`, `vg exp`, `vg otp` SHA-1, `vg pk --alg ed25519`, `vg key import` age/ed25519
    let hashlist_path = dir.path().join("hibp.txt");
    let split = sha1_prefix_and_suffix(&vaelguard_core::SecretBytes::from_slice(b"hunter2"));
    std::fs::write(
        &hashlist_path,
        format!("{}{}:10\n", split.prefix(), split.suffix_str()),
    )
    .unwrap();

    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "set", "s1", "--env", "VAL"],
            &[("PW", pw), ("VAL", "hunter2")],
            None,
        ),
        "set s1 in fips db",
    );

    let leak_rej = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "leak",
            "s1",
            "--hashlist",
            hashlist_path.to_str().unwrap(),
        ],
        &[("PW", pw)],
        None,
    );
    assert!(!leak_rej.status.success(), "vg leak must fail on FIPS DB");

    let exp_path = dir.path().join("out.age");
    let exp_rej = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "exp",
            exp_path.to_str().unwrap(),
            "--passphrase-env",
            "PW",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(!exp_rej.status.success(), "vg exp must fail on FIPS DB");

    let sha1_totp_rej = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "set",
            "gh-sha1",
            "--kind",
            "login",
            "--username",
            "alice",
            "--env",
            "VAL",
            "--totp-uri",
            "TOTP_URI",
        ],
        &[
            ("PW", pw),
            ("VAL", "pass123"),
            (
                "TOTP_URI",
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1",
            ),
        ],
        None,
    );
    assert!(
        !sha1_totp_rej.status.success(),
        "SHA-1 TOTP must be rejected on FIPS DB"
    );

    let pk_ed_rej = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "pk",
            "add",
            "gh-pk",
            "--rp",
            "github.com",
            "--user",
            "alice",
            "--alg",
            "ed25519",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !pk_ed_rej.status.success(),
        "vg pk --alg ed25519 must fail on FIPS DB"
    );

    // Valid ES256 passkey succeeds on FIPS DB
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "pk",
                "add",
                "gh-es256",
                "--rp",
                "github.com",
                "--user",
                "alice",
                "--alg",
                "es256",
            ],
            &[("PW", pw)],
            None,
        ),
        "es256 passkey in FIPS DB",
    );

    let key_file = dir.path().join("raw.key");
    std::fs::write(&key_file, b"0123456789abcdef0123456789abcdef").unwrap();
    let age_key_rej = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "key",
            "import",
            "age-key",
            "--file",
            key_file.to_str().unwrap(),
            "--usage",
            "age",
            "--algorithm",
            "x25519",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !age_key_rej.status.success(),
        "age key import must fail on FIPS DB"
    );

    // 4. `vg init --plain-sqlite` -> `vg db seal --fips` atomic upgrade!
    let legacy_db = dir.path().join("legacy.vgdb");
    let legacy_str = legacy_db.to_str().unwrap();
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                legacy_str,
                "--alias",
                "legacy",
                "--plain-sqlite",
                "--password-env",
                "PW",
            ],
            &[("PW", pw)],
            None,
        ),
        "init --plain-sqlite",
    );
    let legacy_bytes = std::fs::read(&legacy_db).unwrap();
    assert!(is_sqlite3_magic(&legacy_bytes[..16]));

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "set",
                "legacy-secret",
                "--env",
                "VAL",
            ],
            &[("PW", pw), ("VAL", "upgrade-me-safely")],
            None,
        ),
        "set secret in legacy plain sqlite db",
    );

    let seal_out = run_vg(
        &env,
        &[
            "db",
            "seal",
            "legacy",
            "--fips",
            "--password-env",
            "PW",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&seal_out, "vg db seal --fips");
    let seal_json: Value = serde_json::from_slice(&seal_out.stdout).unwrap();
    assert_eq!(seal_json["is_vgdb1"], true);
    assert_eq!(seal_json["fips_mode"], true);

    let sealed_bytes = std::fs::read(&legacy_db).unwrap();
    assert!(is_vgdb1_magic(&sealed_bytes[..16]));
    assert!(!dir.path().join("legacy.vgdb-wal").exists());
    assert!(!dir.path().join("legacy.vgdb-shm").exists());

    // Sealed DB unlocks under `--fips` and retains `legacy-secret`!
    let get_sealed = run_vg(
        &env,
        &["--fips", "--password-env", "PW", "get", "legacy-secret"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&get_sealed, "get secret after seal --fips");
    assert_eq!(get_sealed.stdout, b"upgrade-me-safely");

    // 5. Daemon `--fips` (`fips_only: true`): rejects unlocking `std.vgdb`, allows `fips.vgdb`, reports in `daemon status`
    let rt_tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let fips_server = rt_tokio.block_on(async {
        DaemonServer::start_with_clipboard(
            DaemonConfig {
                runtime_dir: rt_dir.clone(),
                default_idle_lock_secs: 600,
                default_clipboard_ttl_secs: 30,
                require_fips: true,
                ssh_agent_enabled: true,
                ssh_agent_lease_ttl: std::time::Duration::from_mins(15),
            },
            Arc::new(InMemoryClipboard::new()),
        )
        .expect("start fips daemon")
    });
    let rt_str = rt_dir.to_str().unwrap();

    let unlock_std_rej = run_vg(
        &env,
        &["u", "std", "--socket-dir", rt_str, "--password-env", "PW"],
        &[("PW", pw)],
        None,
    );
    assert!(
        !unlock_std_rej.status.success(),
        "FIPS daemon must refuse unlocking non-FIPS std.vgdb"
    );

    assert_ok(
        &run_vg(
            &env,
            &[
                "u",
                "fips",
                "--fips",
                "--socket-dir",
                rt_str,
                "--password-env",
                "PW",
            ],
            &[("PW", pw)],
            None,
        ),
        "FIPS daemon unlocks fips.vgdb",
    );

    let st_out = run_vg(
        &env,
        &["daemon", "status", "--socket-dir", rt_str, "--json"],
        &[],
        None,
    );
    assert_ok(&st_out, "fips daemon status");
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_json["fips_only"], true);
    let dbs = st_json["dbs"].as_array().unwrap();
    assert_eq!(dbs.len(), 1);
    assert_eq!(dbs[0]["fips_mode"], true);
    assert_eq!(dbs[0]["is_vgdb1"], true);

    // Verify `--fips` rejects non-FIPS std.vgdb directly too!
    let fips_reject_std = run_vg(
        &env,
        &[
            "--fips",
            "--local-db",
            std_str,
            "--password-env",
            "PW",
            "ls",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !fips_reject_std.status.success(),
        "--fips must reject non-FIPS std.vgdb"
    );

    rt_tokio.block_on(fips_server.shutdown());

    // 6. Test `--fips` rejecting SHA-1 OTP evaluation on a legacy plain DB during `seal --fips`
    let bad_legacy = dir.path().join("bad_legacy.vgdb");
    let bad_legacy_str = bad_legacy.to_str().unwrap();
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                bad_legacy_str,
                "--alias",
                "bad-legacy",
                "--plain-sqlite",
                "--password-env",
                "PW",
            ],
            &[("PW", pw)],
            None,
        ),
        "init bad_legacy",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "set",
                "sha1-login",
                "--kind",
                "login",
                "--username",
                "bob",
                "--env",
                "VAL",
                "--totp-uri",
                "TOTP_URI",
            ],
            &[
                ("PW", pw),
                ("VAL", "p"),
                (
                    "TOTP_URI",
                    "otpauth://totp/Test:bob?secret=JBSWY3DPEHPK3PXP",
                ),
            ],
            None,
        ),
        "add sha1 totp in plain db",
    );
    let seal_fail = run_vg(
        &env,
        &["db", "seal", "bad-legacy", "--fips", "--password-env", "PW"],
        &[("PW", pw)],
        None,
    );
    assert!(
        !seal_fail.status.success(),
        "db seal --fips must fail when legacy DB contains SHA-1 TOTP"
    );
    assert!(is_sqlite3_magic(&std::fs::read(&bad_legacy).unwrap()[..16]));

    // 7. Non-FIPS `vg db seal` upgrades plain SQLite to standard VGDB1, and
    //    `vg local litestream-config` rejects default (non-FIPS) VGDB1 containers.
    let seal_std_out = run_vg(
        &env,
        &["db", "seal", "bad-legacy", "--password-env", "PW", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&seal_std_out, "non-FIPS vg db seal");
    let seal_std_json: Value = serde_json::from_slice(&seal_std_out.stdout).unwrap();
    assert_eq!(seal_std_json["is_vgdb1"], true);
    assert_eq!(seal_std_json["fips_mode"], false);
    assert!(is_vgdb1_magic(&std::fs::read(&bad_legacy).unwrap()[..16]));

    let ls_vgdb1_rej = run_vg(
        &env,
        &[
            "local",
            "litestream-config",
            "--db",
            std_str,
            "--replica",
            "s3://my-bucket/rep",
        ],
        &[],
        None,
    );
    assert!(
        !ls_vgdb1_rej.status.success(),
        "local litestream-config must reject default VGDB1 container"
    );

    // 8. M6 hardening checks:
    // (a) `vg --fips shell hook bash` propagates `--fips`.
    let fips_hook_out = run_vg(&env, &["--fips", "shell", "hook", "bash"], &[], None);
    assert_ok(&fips_hook_out, "vg --fips shell hook bash");
    assert!(
        String::from_utf8_lossy(&fips_hook_out.stdout)
            .contains("vaelguard --fips shell export bash")
    );

    // (b) `shell trust` rejects non-absolute `VAELGUARD_CONFIG_DIR`.
    let rel_cfg_out = Command::new(env!("CARGO_BIN_EXE_vaelguard"))
        .args(["shell", "trust", dir.path().to_str().unwrap()])
        .env("VAELGUARD_CONFIG_DIR", "relative-config-dir")
        .output()
        .expect("run shell trust with relative VAELGUARD_CONFIG_DIR");
    assert!(
        !rel_cfg_out.status.success(),
        "relative VAELGUARD_CONFIG_DIR must be rejected"
    );

    // (c) `vaelguard --fips server unlock --passphrase-env` rejects Argon2id remote unlock.
    let fips_srv_unlock = run_vg(
        &env,
        &[
            "--fips",
            "--server",
            "https://127.0.0.1:9",
            "server",
            "unlock",
            "--passphrase-env",
            "PW",
        ],
        &[("VAELGUARD_API_KEY", "vgk_test_key"), ("PW", pw)],
        None,
    );
    assert!(
        !fips_srv_unlock.status.success(),
        "--fips server unlock --passphrase-env must fail"
    );
    assert!(
        String::from_utf8_lossy(&fips_srv_unlock.stderr).contains("FIPS"),
        "expected FIPS refusal message, got: {}",
        String::from_utf8_lossy(&fips_srv_unlock.stderr)
    );

    // (d) `vg x` scrubs variables listed in inherited `__VAELGUARD_EXPORTED` and `PSModulePath`.
    let probe_src = dir.path().join("probe_m6.rs");
    let probe_bin = dir.path().join(if cfg!(windows) {
        "probe_m6.exe"
    } else {
        "probe_m6"
    });
    std::fs::write(
        &probe_src,
        r#"
fn main() {
    for k in std::env::args().skip(1) {
        println!("{k}={:?}", std::env::var(&k).ok());
    }
}
"#,
    )
    .unwrap();
    let rustc = option_env!("RUSTC").unwrap_or("rustc");
    let rc = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&probe_src)
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .unwrap();
    assert!(rc.success());
    assert_ok(
        &run_vg(
            &env,
            &[
                "secret",
                "set",
                "--local-db",
                std_str,
                "--vault",
                "default",
                "app/k",
                "--value-env",
                "VAL",
                "--password-env",
                "PW",
            ],
            &[("VAL", "v1"), ("PW", pw)],
            None,
        ),
        "set secret for exec scrub test",
    );
    let exec_scrub_out = run_vg(
        &env,
        &[
            "x",
            "--local-db",
            std_str,
            "--password-env",
            "PW",
            "-eINJECTED=vg://default/secrets/app/k",
            "--",
            probe_bin.to_str().unwrap(),
            "INJECTED",
            "LEAKED_SHELL_VAR",
            "PSModulePath",
        ],
        &[
            ("PW", pw),
            ("__VAELGUARD_EXPORTED", "LEAKED_SHELL_VAR"),
            ("LEAKED_SHELL_VAR", "must-be-scrubbed"),
            ("PSModulePath", "/tmp/bad-ps-module"),
        ],
        None,
    );
    assert_ok(
        &exec_scrub_out,
        "vg x scrubs __VAELGUARD_EXPORTED and PSModulePath",
    );
    let scrub_stdout = String::from_utf8_lossy(&exec_scrub_out.stdout);
    assert!(scrub_stdout.contains("INJECTED=Some(\"v1\")"));
    assert!(scrub_stdout.contains("LEAKED_SHELL_VAR=None"));
    assert!(scrub_stdout.contains("PSModulePath=None"));
}

// On macOS, /var is a system symlink; keep the TempDir alive while using its real root.
fn canonical_tempdir() -> std::io::Result<tempfile::TempDir> {
    #[cfg(target_os = "macos")]
    {
        tempfile::tempdir_in(std::env::temp_dir().canonicalize()?)
    }
    #[cfg(not(target_os = "macos"))]
    {
        tempfile::tempdir()
    }
}
