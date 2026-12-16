//! End-to-end integration tests for Milestone L3A succinct local-first `vaelguard` CLI.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use neotales_age::AgeKey;
use serde_json::Value;
use vaelguard_client::{ClipboardBackend as _, InMemoryClipboard};
use vaelguard_core::{KeyBodyFormat, KeyKind, KeyUsage, SecretBytes};
use vaelguard_daemon::{DaemonConfig, DaemonServer};
use vaelguard_seal::{create_pfx_with_iterations, generate_key, open_pfx, sha1_prefix_and_suffix};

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
    stdin_bytes: Option<&[u8]>,
) -> Output {
    let mut cmd = Command::new(vg_bin());
    cmd.args(args);
    cmd.env_remove("VAELGUARD_SERVER");
    cmd.env_remove("VAELGUARD_API_KEY");
    cmd.env_remove("VAELGUARD_LOCAL_DB");
    cmd.env_remove("VAELGUARD_VAULT");
    cmd.env_remove("VAELGUARD_RUNTIME_DIR");
    cmd.env("VAELGUARD_CONFIG_DIR", env.cfg_dir);
    cmd.env("VAELGUARD_DATA_DIR", env.data_dir);
    for (k, v) in extra_envs {
        cmd.env(k, v);
    }
    if let Some(input) = stdin_bytes {
        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn vaelguard");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input)
            .expect("write stdin");
        child.wait_with_output().expect("wait vaelguard")
    } else {
        cmd.output().expect("run vaelguard")
    }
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

fn make_1x1_png(rgba: [u8; 4]) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }
    fn adler32(data: &[u8]) -> u32 {
        let (mut s1, mut s2) = (1u32, 0u32);
        for &b in data {
            s1 = (s1 + u32::from(b)) % 65_521;
            s2 = (s2 + s1) % 65_521;
        }
        (s2 << 16) | s1
    }
    fn push_chunk(out: &mut Vec<u8>, tag: [u8; 4], data: &[u8]) {
        let len_u32 = u32::try_from(data.len()).expect("png chunk len");
        out.extend_from_slice(&len_u32.to_be_bytes());
        out.extend_from_slice(&tag);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(&tag);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    }

    let mut png = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.extend_from_slice(&1u32.to_be_bytes());
    ihdr.push(8);
    ihdr.push(6);
    ihdr.push(0);
    ihdr.push(0);
    ihdr.push(0);
    push_chunk(&mut png, *b"IHDR", &ihdr);

    let raw_scanline = [0u8, rgba[0], rgba[1], rgba[2], rgba[3]];
    let mut zlib = Vec::new();
    zlib.push(0x78);
    zlib.push(0x01);
    zlib.push(0x01);
    let len = u16::try_from(raw_scanline.len()).expect("scanline u16");
    zlib.extend_from_slice(&len.to_le_bytes());
    zlib.extend_from_slice(&(!len).to_le_bytes());
    zlib.extend_from_slice(&raw_scanline);
    zlib.extend_from_slice(&adler32(&raw_scanline).to_be_bytes());
    push_chunk(&mut png, *b"IDAT", &zlib);
    push_chunk(&mut png, *b"IEND", &[]);
    png
}

#[test]
fn zero_typing_init_profiles_and_short_aliases() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw1 = "master-passphrase-1";
    let pw2 = "work-passphrase-2";

    // 1. `vg init` creates default.vgdb + "default" vault + config.json
    let out = run_vg(
        &env,
        &["init", "--password-env", "PW", "--json"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "init default");
    let init_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(init_json["alias"], "default");
    assert_eq!(init_json["active_vault"], "default");
    assert!(data_dir.join("default.vgdb").is_file());
    assert!(cfg_dir.join("config.json").is_file());

    // 2. Zero-typing `s`, `ls`, `show`, `g` without --local-db or --vault
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "s",
            "db/prod",
            "--env",
            "SEC_VAL",
            "--title",
            "Prod DB",
            "--json",
        ],
        &[("PW", pw1), ("SEC_VAL", "s3cr3t-db-value")],
        None,
    );
    assert_ok(&out, "vg s");

    let out = run_vg(
        &env,
        &["--password-env", "PW", "ls", "--json"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "vg ls");
    let list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["key"], "db/prod");

    let out = run_vg(
        &env,
        &["--password-env", "PW", "show", "db/prod", "--json"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "vg show");
    let show_str = String::from_utf8_lossy(&out.stdout);
    assert!(show_str.contains("db/prod"));
    assert!(
        !show_str.contains("s3cr3t-db-value"),
        "vg show must NEVER print secret bytes"
    );

    let out = run_vg(
        &env,
        &["--password-env", "PW", "g", "db/prod"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "vg g");
    assert_eq!(out.stdout, b"s3cr3t-db-value");

    // 3. Multi-.vgdb profile management (`init <file>`, `db ls/add/use`, `use`).
    // Mark 2 local `.vgdb` files hold exactly one vault ("default"), so vault
    // management here verifies the singleton instead of creating new vaults.
    let work_db = dir.path().join("work.vgdb");
    let out = run_vg(
        &env,
        &[
            "init",
            work_db.to_str().unwrap(),
            "--alias",
            "work",
            "--password-env",
            "PW2",
            "--json",
        ],
        &[("PW2", pw2)],
        None,
    );
    assert_ok(&out, "init work.vgdb");

    let out = run_vg(&env, &["db", "ls", "--json"], &[], None);
    assert_ok(&out, "db ls");
    let dbs: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dbs.len(), 2);
    assert!(
        dbs.iter()
            .any(|d| d["alias"] == "work" && d["active"] == true)
    );

    let out = run_vg(
        &env,
        &["d", "add", "mirror", work_db.to_str().unwrap()],
        &[],
        None,
    );
    assert_ok(&out, "d add");
    let out = run_vg(&env, &["d", "use", "mirror"], &[], None);
    assert_ok(&out, "d use");
    let out = run_vg(&env, &["use", "default"], &[], None);
    assert_ok(&out, "use default");

    let out = run_vg(
        &env,
        &["--password-env", "PW", "v", "ls", "--json"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "v ls (singleton default vault)");
    let vaults: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0]["slug"], "default");

    let out = run_vg(&env, &["v", "use", "default"], &[], None);
    assert_ok(&out, "v use default");
    let out = run_vg(
        &env,
        &["--password-env", "PW", "s", "team/key", "--env", "TEAM_VAL"],
        &[("PW", pw1), ("TEAM_VAL", "team-secret")],
        None,
    );
    assert_ok(&out, "s in default vault");
    let out = run_vg(
        &env,
        &["--password-env", "PW", "g", "team/key"],
        &[("PW", pw1)],
        None,
    );
    assert_ok(&out, "g in default vault");
    assert_eq!(out.stdout, b"team-secret");

    // 4. `vg rm` (trash & --purge)
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "rm", "team/key", "-y"],
            &[("PW", pw1)],
            None,
        ),
        "vg rm trash",
    );
    let gone_out = run_vg(
        &env,
        &["--password-env", "PW", "g", "team/key"],
        &[("PW", pw1)],
        None,
    );
    assert!(!gone_out.status.success(), "trashed item should not reveal");
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "rm", "team/key", "-y", "--purge"],
            &[("PW", pw1)],
            None,
        ),
        "vg rm --purge",
    );

    // 5. Anti-collapse `--keyring` rejection & fail-closed `--fido2` without PRF must leave NO orphan .vgdb!
    let orphan_kr_db = dir.path().join("orphan-kr.vgdb");
    let rejected_kr = run_vg(
        &env,
        &[
            "init",
            orphan_kr_db.to_str().unwrap(),
            "--password-env",
            "PW",
            "--keyring-key-env",
            "KRHEX",
            "--keyring",
        ],
        &[
            ("PW", pw1),
            (
                "KRHEX",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ),
        ],
        None,
    );
    assert!(
        !rejected_kr.status.success(),
        "anti-collapse --keyring with --keyring-key-env must fail"
    );
    assert!(
        !orphan_kr_db.exists(),
        "rejected init --keyring must not leave orphan .vgdb"
    );

    let orphan_fido_db = dir.path().join("orphan-fido.vgdb");
    let rejected_fido = run_vg(
        &env,
        &[
            "init",
            orphan_fido_db.to_str().unwrap(),
            "--password-env",
            "PW",
            "--fido2",
        ],
        &[("PW", pw1)],
        None,
    );
    assert!(
        !rejected_fido.status.success(),
        "init --fido2 without --fido2-prf-env must fail closed"
    );
    assert!(
        !orphan_fido_db.exists(),
        "rejected init --fido2 must not leave orphan .vgdb"
    );
}

#[test]
fn gen_otp_and_offline_leak() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "otp-master-passphrase";

    let out = run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None);
    assert_ok(&out, "init");

    // 1. `vg gen` password & diceware
    let out = run_vg(
        &env,
        &[
            "gen",
            "-l",
            "20",
            "-U",
            "-L",
            "-D",
            "--no-ambiguous",
            "--json",
        ],
        &[],
        None,
    );
    assert_ok(&out, "vg gen password");
    let gen_pw: Value = serde_json::from_slice(&out.stdout).unwrap();
    let pw_str = gen_pw["secret"].as_str().unwrap();
    assert_eq!(pw_str.len(), 20);
    assert!(!pw_str.chars().any(|c| "0O1lI|".contains(c)));
    assert!(gen_pw["entropy_bits"].as_f64().unwrap() > 80.0);

    let out = run_vg(
        &env,
        &["gpw", "--words", "5", "--sep", "_", "--json"],
        &[],
        None,
    );
    assert_ok(&out, "vg gpw diceware");
    let gen_phrase: Value = serde_json::from_slice(&out.stdout).unwrap();
    let phrase_str = gen_phrase["secret"].as_str().unwrap();
    assert_eq!(phrase_str.split('_').count(), 5);

    // 2. TOTP & atomic HOTP
    let leaked_pw = "hunter2-leaked-in-hibp";
    let clean_pw = "unbreached-strong-passphrase-99";
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "s",
            "logins/totp",
            "--kind",
            "login",
            "--username",
            "alice",
            "--env",
            "LPW",
            "--totp-uri",
            "TURI",
        ],
        &[
            ("PW", pw),
            ("LPW", leaked_pw),
            (
                "TURI",
                "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
            ),
        ],
        None,
    );
    assert_ok(&out, "set totp login");

    let out = run_vg(
        &env,
        &["--password-env", "PW", "otp", "logins/totp", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "otp totp");
    let totp_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(totp_json["kind"], "totp");
    assert_eq!(totp_json["code"].as_str().unwrap().len(), 6);
    assert!(totp_json["remaining_secs"].as_u64().unwrap() >= 1);

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "s",
            "logins/hotp",
            "--kind",
            "login",
            "--username",
            "bob",
            "--env",
            "CPW",
            "--totp-uri",
            "HURI",
        ],
        &[
            ("PW", pw),
            ("CPW", clean_pw),
            (
                "HURI",
                "otpauth://hotp/Example:bob@example.com?secret=JBSWY3DPEHPK3PXP&counter=0",
            ),
        ],
        None,
    );
    assert_ok(&out, "set hotp login");

    let out1 = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "otp",
            "logins/hotp",
            "--hotp",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out1, "hotp 1");
    let h1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    let out2 = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "otp",
            "logins/hotp",
            "--hotp",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out2, "hotp 2");
    let h2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_ne!(
        h1["code"], h2["code"],
        "HOTP counter must advance atomically"
    );
    assert_eq!(h1["code"], "282760");
    assert_eq!(h2["code"], "996554");

    // 3. Offline breach check (`vg leak --all --hashlist`)
    let split = sha1_prefix_and_suffix(&SecretBytes::from_slice(leaked_pw.as_bytes()));
    let hashlist_path = dir.path().join("hibp.txt");
    std::fs::write(
        &hashlist_path,
        format!("{}{}:42\n", split.prefix(), split.suffix_str()),
    )
    .unwrap();

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "leak",
            "--all",
            "--hashlist",
            hashlist_path.to_str().unwrap(),
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "vg leak --all");
    let leak_res: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    let totp_res = leak_res.iter().find(|r| r["key"] == "logins/totp").unwrap();
    let hotp_res = leak_res.iter().find(|r| r["key"] == "logins/hotp").unwrap();
    assert_eq!(totp_res["compromised"], true);
    assert_eq!(totp_res["count"], 42);
    assert_eq!(hotp_res["compromised"], false);
}

#[test]
fn groups_tags_fields_files_icons_and_passkeys() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "rich-vault-passphrase";

    assert_ok(
        &run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None),
        "init",
    );

    // 1. Nested groups
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "grp", "add", "infra/prod"],
            &[("PW", pw)],
            None,
        ),
        "grp add",
    );
    let out = run_vg(
        &env,
        &["--password-env", "PW", "grp", "ls", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "grp ls");
    let groups: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert!(groups.iter().any(|g| g["path"] == "infra/prod"));

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "s",
                "infra/prod/token",
                "--env",
                "TOK",
            ],
            &[("PW", pw), ("TOK", "app-secret-token")],
            None,
        ),
        "set in group",
    );
    let out = run_vg(
        &env,
        &["--password-env", "PW", "ls", "-g", "infra/prod", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "ls -g");
    let filtered: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0]["key"], "infra/prod/token");

    // 2. KV tags
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "tag",
                "set",
                "infra/prod/token",
                "env=prod",
                "tier=1",
            ],
            &[("PW", pw)],
            None,
        ),
        "tag set",
    );
    let out = run_vg(
        &env,
        &["--password-env", "PW", "ls", "-t", "env=prod", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "ls -t");
    let tagged: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(tagged.len(), 1);
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "tag",
                "rm",
                "infra/prod/token",
                "tier",
            ],
            &[("PW", pw)],
            None,
        ),
        "tag rm",
    );

    // 3. Encrypted custom fields
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "f",
                "set",
                "infra/prod/token",
                "api_secret",
                "--env",
                "FVAL",
                "--protected",
            ],
            &[("PW", pw), ("FVAL", "hidden-custom-val")],
            None,
        ),
        "f set",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "f",
            "ls",
            "infra/prod/token",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "f ls");
    let fls_str = String::from_utf8_lossy(&out.stdout);
    assert!(fls_str.contains("api_secret"));
    assert!(!fls_str.contains("hidden-custom-val"));

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "f",
            "get",
            "infra/prod/token",
            "api_secret",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "f get");
    assert_eq!(out.stdout, b"hidden-custom-val");

    // 4. Encrypted attachment round-trip
    let att_src = dir.path().join("cert.bin");
    let att_bytes = b"\x00\x01\x02binary-attachment-payload\xFF";
    std::fs::write(&att_src, att_bytes).unwrap();
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "files",
                "add",
                "infra/prod/token",
                att_src.to_str().unwrap(),
                "-n",
                "bundle.bin",
            ],
            &[("PW", pw)],
            None,
        ),
        "files add",
    );
    let att_out = dir.path().join("bundle-out.bin");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "files",
                "get",
                "infra/prod/token",
                "bundle.bin",
                "-o",
                att_out.to_str().unwrap(),
            ],
            &[("PW", pw)],
            None,
        ),
        "files get",
    );
    assert_eq!(std::fs::read(&att_out).unwrap(), att_bytes);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&att_out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "files get output must have 0600 permissions");

        let sym_target = dir.path().join("sym-dst.bin");
        let real_target = dir.path().join("real-dst.bin");
        std::fs::write(&real_target, b"keep-me").unwrap();
        std::os::unix::fs::symlink(&real_target, &sym_target).unwrap();
        let sym_out = run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "files",
                "get",
                "infra/prod/token",
                "bundle.bin",
                "-o",
                sym_target.to_str().unwrap(),
            ],
            &[("PW", pw)],
            None,
        );
        assert!(
            !sym_out.status.success(),
            "files get must refuse symlink destination"
        );
        assert_eq!(std::fs::read(&real_target).unwrap(), b"keep-me");
    }
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "files",
                "rm",
                "infra/prod/token",
                "bundle.bin",
            ],
            &[("PW", pw)],
            None,
        ),
        "files rm",
    );

    // 5. Built-in + custom PNG icons
    let out = run_vg(
        &env,
        &["--password-env", "PW", "icon", "ls", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "icon ls");
    let icons_list: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert!(icons_list.iter().any(|i| i["id"] == "dragon"));

    let png_path = dir.path().join("logo.png");
    std::fs::write(&png_path, make_1x1_png([0x10, 0x80, 0xF0, 0xFF])).unwrap();
    let icon_add_out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "icon",
            "add",
            "mylogo",
            png_path.to_str().unwrap(),
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&icon_add_out, "icon add");
    let custom_icon: Value = serde_json::from_slice(&icon_add_out.stdout).unwrap();
    let custom_icon_id = custom_icon["id"].as_str().unwrap().to_owned();
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "icon",
                "set",
                "infra/prod/token",
                custom_icon_id.as_str(),
            ],
            &[("PW", pw)],
            None,
        ),
        "icon set item",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "icon",
                "set",
                "infra/prod",
                custom_icon_id.as_str(),
                "--group",
            ],
            &[("PW", pw)],
            None,
        ),
        "icon set group",
    );

    let out = run_vg(
        &env,
        &["--password-env", "PW", "show", "infra/prod/token", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "show with icon/group/tags/fields");
    let show_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(show_json["icon_id"].is_string());
    assert_eq!(show_json["group"], "infra/prod");

    // 6. Passkey CRUD
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "pk",
                "add",
                "passkeys/github",
                "--rp",
                "github.com",
                "--user",
                "octocat",
                "--alg",
                "ed25519",
                "--json",
            ],
            &[("PW", pw)],
            None,
        ),
        "pk add",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "pk",
            "ls",
            "--rp",
            "github.com",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "pk ls --rp");
    let pks: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pks.len(), 1);
    assert_eq!(pks[0]["key"], "github");

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "pk",
            "show",
            "passkeys/github",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "pk show");
    let pk_meta: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pk_meta["rp_id"], "github.com");
    assert_eq!(pk_meta["user_name"], "octocat");
    assert!(pk_meta.get("private_key").is_none());

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "pk",
                "rm",
                "passkeys/github",
                "--purge",
            ],
            &[("PW", pw)],
            None,
        ),
        "pk rm",
    );
}

#[test]
fn age_export_import_and_vgdb_merge() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let src_pw = "source-archive-pass";
    let dst_pw = "dest-archive-pass";

    let src_db = dir.path().join("src.vgdb");
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                src_db.to_str().unwrap(),
                "--alias",
                "src",
                "--password-env",
                "PW",
            ],
            &[("PW", src_pw)],
            None,
        ),
        "init src",
    );
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "s", "shared/api", "--env", "VAL"],
            &[("PW", src_pw), ("VAL", "from-src")],
            None,
        ),
        "set src item",
    );

    // 1. Export with X25519 recipient + Export with passphrase
    let x_id = AgeKey::generate().expect("generate age key");
    let x_recip = x_id.public_key.clone();
    let x_id_file = dir.path().join("age.key");
    std::fs::write(&x_id_file, format!("{}\n", x_id.private_key)).unwrap();

    let age_x_path = dir.path().join("vault-x25519.age");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "exp",
                age_x_path.to_str().unwrap(),
                "-r",
                &x_recip,
                "--armor",
            ],
            &[("PW", src_pw)],
            None,
        ),
        "exp x25519",
    );

    let age_pw_path = dir.path().join("vault-pw.age");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "exp",
                age_pw_path.to_str().unwrap(),
                "--passphrase-env",
                "AGE_PW",
            ],
            &[("PW", src_pw), ("AGE_PW", "archive-secret-pass")],
            None,
        ),
        "exp passphrase",
    );

    // 2. Import X25519 into fresh dst1.vgdb
    let dst1_db = dir.path().join("dst1.vgdb");
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                dst1_db.to_str().unwrap(),
                "--alias",
                "dst1",
                "--password-env",
                "DPW",
            ],
            &[("DPW", dst_pw)],
            None,
        ),
        "init dst1",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "DPW",
                "imp",
                age_x_path.to_str().unwrap(),
                "-i",
                x_id_file.to_str().unwrap(),
            ],
            &[("DPW", dst_pw)],
            None,
        ),
        "imp x25519",
    );
    let out = run_vg(
        &env,
        &["--password-env", "DPW", "g", "shared/api"],
        &[("DPW", dst_pw)],
        None,
    );
    assert_ok(&out, "g imported x25519");
    assert_eq!(out.stdout, b"from-src");

    // 3. Import passphrase into fresh dst2.vgdb
    let dst2_db = dir.path().join("dst2.vgdb");
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                dst2_db.to_str().unwrap(),
                "--alias",
                "dst2",
                "--password-env",
                "DPW",
            ],
            &[("DPW", dst_pw)],
            None,
        ),
        "init dst2",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "DPW",
                "imp",
                age_pw_path.to_str().unwrap(),
                "--passphrase-env",
                "AGE_PW",
            ],
            &[("DPW", dst_pw), ("AGE_PW", "archive-secret-pass")],
            None,
        ),
        "imp passphrase",
    );
    let out = run_vg(
        &env,
        &["--password-env", "DPW", "g", "shared/api"],
        &[("DPW", dst_pw)],
        None,
    );
    assert_ok(&out, "g imported passphrase");
    assert_eq!(out.stdout, b"from-src");

    // 4. `.vgdb` merge with conflict preservation (`keep-both`)
    let dst3_db = dir.path().join("dst3.vgdb");
    assert_ok(
        &run_vg(
            &env,
            &[
                "init",
                dst3_db.to_str().unwrap(),
                "--alias",
                "dst3",
                "--password-env",
                "DPW",
            ],
            &[("DPW", dst_pw)],
            None,
        ),
        "init dst3",
    );
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "DPW", "s", "shared/api", "--env", "VAL"],
            &[("DPW", dst_pw), ("VAL", "from-dst3")],
            None,
        ),
        "set diverging dst3 item",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "DPW",
            "merge",
            src_db.to_str().unwrap(),
            "--other-password-env",
            "SPW",
            "--strategy",
            "keep-both",
            "--json",
        ],
        &[("DPW", dst_pw), ("SPW", src_pw)],
        None,
    );
    assert_ok(&out, "vg merge");
    let merge_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(merge_json["conflicts"].as_array().unwrap().len(), 1);
    let out = run_vg(
        &env,
        &["--password-env", "DPW", "g", "shared/api"],
        &[("DPW", dst_pw)],
        None,
    );
    assert_ok(&out, "g local kept");
    assert_eq!(out.stdout, b"from-dst3");
}

#[test]
fn daemon_unlock_passwordless_agent_exec_and_lock() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let rt_dir = dir.path().join("rt");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "daemon-master-passphrase";

    assert_ok(
        &run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None),
        "init",
    );
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "s", "db/pass", "--env", "VAL"],
            &[("PW", pw), ("VAL", "super-secret-db-pass")],
            None,
        ),
        "set db/pass",
    );

    let rt_tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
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
            Arc::clone(&clipboard) as Arc<dyn vaelguard_client::ClipboardBackend>,
        )
        .expect("start daemon")
    });
    let rt_str = rt_dir.to_str().unwrap();

    // 1. `vg u` unlocks into daemon
    assert_ok(
        &run_vg(
            &env,
            &[
                "u",
                "--socket-dir",
                rt_str,
                "--password-env",
                "PW",
                "--json",
            ],
            &[("PW", pw)],
            None,
        ),
        "vg u",
    );

    // 2. Passwordless `vg ls` and `vg g` routed transparently through daemon
    let out = run_vg(&env, &["ls", "--socket-dir", rt_str, "--json"], &[], None);
    assert_ok(&out, "passwordless vg ls");
    let items: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(items.len(), 1);

    let out = run_vg(&env, &["g", "db/pass", "--socket-dir", rt_str], &[], None);
    assert_ok(&out, "passwordless vg g");
    assert_eq!(out.stdout, b"super-secret-db-pass");

    // 3. Timed clipboard via daemon
    assert_ok(
        &run_vg(
            &env,
            &["g", "db/pass", "-c", "--ttl", "15", "--socket-dir", rt_str],
            &[],
            None,
        ),
        "vg g -c",
    );
    let cb_val = rt_tokio
        .block_on(clipboard.get_text())
        .unwrap()
        .expect("clipboard populated");
    assert_eq!(cb_val.as_str(), "super-secret-db-pass");

    // `daemon status` and `daemon clip-clear`
    let st_out = run_vg(
        &env,
        &["daemon", "status", "--socket-dir", rt_str, "--json"],
        &[],
        None,
    );
    assert_ok(&st_out, "daemon status");
    let st_json: Value = serde_json::from_slice(&st_out.stdout).unwrap();
    assert_eq!(st_json["unlocked_dbs"].as_array().unwrap().len(), 1);
    assert_eq!(st_json["clipboard_armed"], true);

    assert_ok(
        &run_vg(
            &env,
            &["daemon", "clip-clear", "--socket-dir", rt_str],
            &[],
            None,
        ),
        "daemon clip-clear",
    );
    assert!(rt_tokio.block_on(clipboard.get_text()).unwrap().is_none());

    // 4. `vg pol add` + `vg pol token issue` + `vg x -B ... --token-env ...` over agent.sock
    let probe_src = dir.path().join("probe.rs");
    let probe_bin = dir.path().join(if cfg!(windows) {
        "db-probe.exe"
    } else {
        "db-probe"
    });
    std::fs::write(
        &probe_src,
        r#"
fn main() {
    let pass = std::env::var("DB_PASS").unwrap_or_default();
    let tok = std::env::var("AGENT_TOK").is_ok();
    println!("DB_PASS={pass}|AGENT_TOK={tok}");
}
"#,
    )
    .expect("write probe.rs");
    let rustc = option_env!("RUSTC").unwrap_or("rustc");
    let status = Command::new(rustc)
        .arg("--edition=2024")
        .arg(&probe_src)
        .arg("-o")
        .arg(&probe_bin)
        .status()
        .expect("invoke rustc for probe binary");
    assert!(status.success(), "rustc failed compiling probe binary");
    let canon_probe = std::fs::canonicalize(&probe_bin).expect("canonical probe");
    let canon_probe_str = canon_probe.to_str().unwrap();

    let out = run_vg(
        &env,
        &[
            "pol",
            "add",
            "db-probe-runner",
            "--effect",
            "allow",
            "--entry",
            "db/*",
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
    assert_ok(&out, "vg pol add");
    let pol_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let pol_id = pol_json["id"].as_str().unwrap();

    let out = run_vg(
        &env,
        &[
            "pol",
            "token",
            "issue",
            "--policy",
            pol_id,
            "--ttl",
            "60",
            "--max-uses",
            "2",
            "--socket-dir",
            rt_str,
            "--json",
        ],
        &[],
        None,
    );
    assert_ok(&out, "vg pol token issue");
    let tok_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let raw_vgc = tok_json["token"].as_str().unwrap();
    assert!(raw_vgc.starts_with("vgc_"));

    let out = run_vg(
        &env,
        &[
            "x",
            "-B",
            "DB_PASS=vg://default/db/pass",
            "--token-env",
            "AGENT_TOK",
            "--socket-dir",
            rt_str,
            "--",
            canon_probe_str,
        ],
        &[("AGENT_TOK", raw_vgc)],
        None,
    );
    assert_ok(&out, "vg x via agent.sock");
    let exec_stdout = String::from_utf8_lossy(&out.stdout);
    assert!(exec_stdout.contains("DB_PASS=super-secret-db-pass|AGENT_TOK=false"));

    // Negative AgentExec denials: disallowed shell & cross-vault URI
    let denied_shell = run_vg(
        &env,
        &[
            "x",
            "-B",
            "DB_PASS=vg://default/db/pass",
            "--token-env",
            "AGENT_TOK",
            "--socket-dir",
            rt_str,
            "--",
            "/bin/sh",
            "-c",
            "true",
        ],
        &[("AGENT_TOK", raw_vgc)],
        None,
    );
    assert!(
        !denied_shell.status.success(),
        "disallowed shell must be denied by AgentExec"
    );

    let denied_xvault = run_vg(
        &env,
        &[
            "x",
            "-B",
            "DB_PASS=vg://othervault/db/pass",
            "--token-env",
            "AGENT_TOK",
            "--socket-dir",
            rt_str,
            "--",
            canon_probe_str,
        ],
        &[("AGENT_TOK", raw_vgc)],
        None,
    );
    assert!(
        !denied_xvault.status.success(),
        "cross-vault URI must be denied by AgentExec"
    );

    // Exhausted max_uses token (issue max-uses=1, use once -> ok, use again -> fail)
    let out = run_vg(
        &env,
        &[
            "pol",
            "token",
            "issue",
            "--policy",
            pol_id,
            "--ttl",
            "60",
            "--max-uses",
            "1",
            "--socket-dir",
            rt_str,
            "--json",
        ],
        &[],
        None,
    );
    assert_ok(&out, "issue max-uses=1 token");
    let once_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let once_tok = once_json["token"].as_str().unwrap();
    let once_tok_id = once_json["token_id"].as_str().unwrap();

    assert_ok(
        &run_vg(
            &env,
            &[
                "x",
                "-B",
                "DB_PASS=vg://default/db/pass",
                "--token-env",
                "ONCE_TOK",
                "--socket-dir",
                rt_str,
                "--",
                canon_probe_str,
            ],
            &[("ONCE_TOK", once_tok)],
            None,
        ),
        "max-uses=1 first use",
    );
    let exhausted_out = run_vg(
        &env,
        &[
            "x",
            "-B",
            "DB_PASS=vg://default/db/pass",
            "--token-env",
            "ONCE_TOK",
            "--socket-dir",
            rt_str,
            "--",
            canon_probe_str,
        ],
        &[("ONCE_TOK", once_tok)],
        None,
    );
    assert!(
        !exhausted_out.status.success(),
        "exhausted max-uses token must fail"
    );

    // `pol ls`, `pol rm`, `pol token ls`, `pol token revoke`
    let pol_ls_out = run_vg(
        &env,
        &["pol", "ls", "--socket-dir", rt_str, "--json"],
        &[],
        None,
    );
    assert_ok(&pol_ls_out, "pol ls");
    let pol_list: Vec<Value> = serde_json::from_slice(&pol_ls_out.stdout).unwrap();
    assert_eq!(pol_list.len(), 1);

    assert_ok(
        &run_vg(
            &env,
            &["pol", "rm", pol_id, "--socket-dir", rt_str],
            &[],
            None,
        ),
        "pol rm",
    );

    let tok_ls_out = run_vg(
        &env,
        &["--password-env", "PW", "pol", "token", "ls", "--json"],
        &[("PW", pw)],
        None,
    );
    assert_ok(&tok_ls_out, "pol token ls");
    let tok_list: Vec<Value> = serde_json::from_slice(&tok_ls_out.stdout).unwrap();
    assert!(tok_list.len() >= 2);

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "pol",
                "token",
                "revoke",
                once_tok_id,
            ],
            &[("PW", pw)],
            None,
        ),
        "pol token revoke",
    );

    // 5. `vg l` locks and wipes unlocked session in daemon
    assert_ok(
        &run_vg(&env, &["l", "--socket-dir", rt_str], &[], None),
        "vg l",
    );
    let unlocked = rt_tokio.block_on(server.unlocked_db_paths());
    assert!(unlocked.is_empty(), "lock must wipe session");

    // Passwordless `vg ls` must now fail without daemon session or password
    let locked_out = run_vg(&env, &["ls", "--socket-dir", rt_str], &[], None);
    assert!(!locked_out.status.success());

    // Stop daemon cleanly
    assert_ok(
        &run_vg(&env, &["daemon", "stop", "--socket-dir", rt_str], &[], None),
        "daemon stop",
    );
    drop(server);
}

fn der_tlv_test(tag: u8, content: &[u8]) -> Vec<u8> {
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

fn build_x509_cert_der_test(spki_der: &[u8], cn: &str, serial_bytes: &[u8]) -> Vec<u8> {
    let sig_alg = [
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
    ];
    let mut atv = Vec::new();
    atv.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
    atv.extend_from_slice(&der_tlv_test(0x0c, cn.as_bytes()));
    let name = der_tlv_test(0x30, &der_tlv_test(0x31, &der_tlv_test(0x30, &atv)));

    let mut validity_inner = Vec::new();
    validity_inner.extend_from_slice(&der_tlv_test(0x17, b"260101000000Z"));
    validity_inner.extend_from_slice(&der_tlv_test(0x17, b"360101000000Z"));
    let validity = der_tlv_test(0x30, &validity_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    tbs_inner.extend_from_slice(&der_tlv_test(0x02, serial_bytes));
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(spki_der);
    let tbs = der_tlv_test(0x30, &tbs_inner);

    let mut sig_bits = vec![0x00u8];
    sig_bits.extend_from_slice(&[0x30u8; 64]);
    let sig_val = der_tlv_test(0x03, &sig_bits);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&sig_val);
    der_tlv_test(0x30, &cert_inner)
}

#[test]
fn m3_keygen_pfx_pem_links_paths_and_version_restore() {
    let dir = canonical_tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let data_dir = dir.path().join("data");
    let env = IsolatedEnv {
        cfg_dir: &cfg_dir,
        data_dir: &data_dir,
    };
    let pw = "m3-cli-master-pass";

    assert_ok(
        &run_vg(&env, &["init", "--password-env", "PW"], &[("PW", pw)], None),
        "init",
    );

    // 1. Nested group + canonical path derivation + Secret urls/notes
    assert_ok(
        &run_vg(
            &env,
            &["--password-env", "PW", "group", "add", "infra/prod"],
            &[("PW", pw)],
            None,
        ),
        "group add infra/prod",
    );

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "set",
            "--title",
            "stripe-api-key",
            "-g",
            "infra/prod",
            "--value-env",
            "SEC_V1",
            "--url",
            "https://dashboard.stripe.com",
            "--note",
            "ITEM_NOTES",
            "--json",
        ],
        &[
            ("PW", pw),
            ("SEC_V1", "sk_live_v1"),
            ("ITEM_NOTES", "primary prod key"),
        ],
        None,
    );
    assert_ok(&out, "secret set derived path");
    let sec_v1: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sec_v1["key"], "infra/prod/stripe-api-key");

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/stripe-api-key",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret reveal v1");
    let sec_rev: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sec_rev["utf8"], "sk_live_v1");
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/stripe-api-key",
            "--field",
            "url",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret reveal --field url");
    assert_eq!(out.stdout, b"https://dashboard.stripe.com");
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/stripe-api-key",
            "--field",
            "notes",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret reveal --field notes");
    assert_eq!(out.stdout, b"primary prod key");

    // 2. Secret version history & restore
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "secret",
                "set",
                "infra/prod/stripe-api-key",
                "--value-env",
                "SEC_V2",
                "--note",
                "ITEM_NOTES",
            ],
            &[
                ("PW", pw),
                ("SEC_V2", "sk_live_v2"),
                ("ITEM_NOTES", "rotated v2"),
            ],
            None,
        ),
        "secret set v2",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "versions",
            "infra/prod/stripe-api-key",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret versions");
    let sec_vers: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sec_vers.len(), 2);

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "version-get",
            "infra/prod/stripe-api-key",
            "1",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret version-get 1");
    let ver1_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(ver1_json["utf8"], "sk_live_v1");

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "secret",
                "version-restore",
                "infra/prod/stripe-api-key",
                "1",
            ],
            &[("PW", pw)],
            None,
        ),
        "secret version-restore 1",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/stripe-api-key",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret reveal after restore");
    assert_eq!(out.stdout, b"sk_live_v1");
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/stripe-api-key",
            "--field",
            "notes",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "secret reveal --field notes after restore");
    assert_eq!(out.stdout, b"primary prod key");

    // 3. Login non-empty username validation + derived path + version restore
    let bad_login = run_vg(
        &env,
        &[
            "--unlock-password-env",
            "PW",
            "login",
            "set",
            "--title",
            "Empty User",
            "-g",
            "infra/prod",
            "--username",
            "   ",
            "--password-env",
            "LPW",
        ],
        &[("PW", pw), ("LPW", "pw1")],
        None,
    );
    assert!(
        !bad_login.status.success(),
        "blank login username must be rejected"
    );

    let out = run_vg(
        &env,
        &[
            "--unlock-password-env",
            "PW",
            "login",
            "set",
            "--title",
            "deploy-account",
            "-g",
            "infra/prod",
            "--username",
            "deploy-v1",
            "--password-env",
            "LPW",
            "--json",
        ],
        &[("PW", pw), ("LPW", "login-pw-1")],
        None,
    );
    assert_ok(&out, "login set v1");
    let login_v1: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(login_v1["key"], "infra/prod/deploy-account");

    assert_ok(
        &run_vg(
            &env,
            &[
                "--unlock-password-env",
                "PW",
                "login",
                "set",
                "infra/prod/deploy-account",
                "--username",
                "deploy-v2",
                "--password-env",
                "LPW2",
            ],
            &[("PW", pw), ("LPW2", "login-pw-2")],
            None,
        ),
        "login set v2",
    );
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "login",
                "version-restore",
                "infra/prod/deploy-account",
                "1",
            ],
            &[("PW", pw)],
            None,
        ),
        "login version-restore 1",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "login",
            "reveal",
            "infra/prod/deploy-account",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "login reveal restored");
    let login_rev: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(login_rev["utf8"], "login-pw-1");
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "login",
            "reveal",
            "infra/prod/deploy-account",
            "--field",
            "username",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "login reveal --field username after restore");
    assert_eq!(out.stdout, b"deploy-v1");

    // 4. Local keygen (`key generate` & `key import --generate`) + auto `<title>-secret` + `key export`
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "key",
            "generate",
            "--title",
            "Deploy SSH",
            "-g",
            "infra/prod",
            "--key-kind",
            "ed25519",
            "--usage",
            "ssh",
            "--comment",
            "ops@prod",
            "--passphrase",
            "SSH_PP",
            "--json",
        ],
        &[("PW", pw), ("SSH_PP", "ssh-pp-1")],
        None,
    );
    assert_ok(&out, "key generate ed25519");
    let kg_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(kg_json["name"], "Deploy SSH");
    assert_eq!(kg_json["key_kind"], "ed25519");
    let deploy_key_id = kg_json["id"].as_str().unwrap().to_owned();

    let ssh_pub_path = dir.path().join("deploy.pub");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "key",
                "export",
                deploy_key_id.as_str(),
                "--export-file",
                ssh_pub_path.to_str().unwrap(),
                "--format",
                "openssh-public",
            ],
            &[("PW", pw)],
            None,
        ),
        "key export openssh pub",
    );
    let ssh_pub_text = std::fs::read_to_string(&ssh_pub_path).unwrap();
    assert!(ssh_pub_text.starts_with("ssh-ed25519 "));

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "key",
            "import",
            "--generate",
            "--title",
            "Backup Age",
            "-g",
            "infra/prod",
            "--key-kind",
            "x25519",
            "--usage",
            "age",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "key import --generate x25519");
    let age_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(age_json["name"], "Backup Age");
    assert_eq!(age_json["key_usage"], "age");

    // 5. PFX import/export and `--passphrase-secret` linkage
    let ec_body = generate_key(KeyKind::EcP256, KeyUsage::Tls, "", false).unwrap();
    let KeyBodyFormat::Unified(ec_u) = ec_body.format else {
        panic!("expected unified EC key");
    };
    let cert_der = build_x509_cert_der_test(
        ec_u.public_key.as_deref().unwrap(),
        "edge.example.com",
        &[0x01, 0x23, 0x45],
    );
    let pfx_bytes = create_pfx_with_iterations(
        ec_u.private_key.as_ref().unwrap().expose(),
        &cert_der,
        &[],
        b"pfx-pass-1",
        2048,
        false,
    )
    .unwrap();
    let pfx_path = dir.path().join("edge.pfx");
    std::fs::write(&pfx_path, pfx_bytes.as_slice()).unwrap();

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "cert",
            "import",
            "--import-file",
            pfx_path.to_str().unwrap(),
            "--title",
            "Edge TLS",
            "-g",
            "infra/prod",
            "--passphrase",
            "PFX_PP",
            "--json",
        ],
        &[("PW", pw), ("PFX_PP", "pfx-pass-1")],
        None,
    );
    assert_ok(&out, "cert import pfx");
    let pfx_imp: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pfx_imp["name"], "Edge TLS");
    let edge_cert_id = pfx_imp["id"].as_str().unwrap().to_owned();

    let reexported_pfx = dir.path().join("edge-out.pfx");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "cert",
                "export",
                edge_cert_id.as_str(),
                "--export-file",
                reexported_pfx.to_str().unwrap(),
                "--format",
                "pfx",
                "--passphrase",
                "PFX_PP",
            ],
            &[("PW", pw), ("PFX_PP", "pfx-pass-2")],
            None,
        ),
        "cert export pfx",
    );
    let reexported_bytes = std::fs::read(&reexported_pfx).unwrap();
    let opened = open_pfx(&reexported_bytes, b"pfx-pass-2", false).unwrap();
    assert_eq!(opened.leaf_cert_der, Some(cert_der));

    let cert_pem_out = dir.path().join("edge.pem");
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "cert",
                "export",
                edge_cert_id.as_str(),
                "--export-file",
                cert_pem_out.to_str().unwrap(),
                "--format",
                "pem",
            ],
            &[("PW", pw)],
            None,
        ),
        "cert export pem",
    );
    let cert_pem_txt = std::fs::read_to_string(&cert_pem_out).unwrap();
    assert!(cert_pem_txt.contains("-----BEGIN CERTIFICATE-----"));

    // `--passphrase-secret` override on PFX import
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "set",
            "infra/prod/custom-pp",
            "--value-env",
            "CPP",
            "--json",
        ],
        &[("PW", pw), ("CPP", "stale-pp")],
        None,
    );
    assert_ok(&out, "create custom-pp");

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "cert",
            "import",
            "--import-file",
            reexported_pfx.to_str().unwrap(),
            "--title",
            "Edge TLS Custom",
            "-g",
            "infra/prod",
            "--passphrase-secret",
            "infra/prod/custom-pp",
            "--passphrase",
            "PFX_PP",
            "--json",
        ],
        &[("PW", pw), ("PFX_PP", "pfx-pass-2")],
        None,
    );
    assert_ok(&out, "cert import --passphrase-secret");
    let pfx_custom: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(pfx_custom["name"], "Edge TLS Custom");

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/prod/custom-pp",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "reveal updated custom-pp");
    assert_eq!(out.stdout, b"pfx-pass-2");

    // 6. Passkey creation + Mark 2 version-history refusals + `group rename` cascade.
    // (Mark 2 CLI has no `link` command; `cert link-key` covers key linking.)
    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "passkey",
                "add",
                "infra/prod/example-pk",
                "--rp",
                "example.com",
                "--user",
                "deploy-v1",
            ],
            &[("PW", pw)],
            None,
        ),
        "passkey add",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "passkey",
            "ls",
            "--rp",
            "example.com",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "passkey ls --rp example.com");
    let example_pks: Vec<Value> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(example_pks.len(), 1);
    assert_eq!(example_pks[0]["rp_id"], "example.com");

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "cert",
            "versions",
            edge_cert_id.as_str(),
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !out.status.success(),
        "standalone certificates have no version history in Mark 2"
    );

    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "key",
            "version-restore",
            deploy_key_id.as_str(),
            "1",
            "--json",
        ],
        &[("PW", pw)],
        None,
    );
    assert!(
        !out.status.success(),
        "standalone keys have no version history in Mark 2"
    );

    assert_ok(
        &run_vg(
            &env,
            &[
                "--password-env",
                "PW",
                "group",
                "rename",
                "infra/prod",
                "staging",
            ],
            &[("PW", pw)],
            None,
        ),
        "group rename cascade",
    );
    let out = run_vg(
        &env,
        &[
            "--password-env",
            "PW",
            "secret",
            "reveal",
            "infra/staging/stripe-api-key",
        ],
        &[("PW", pw)],
        None,
    );
    assert_ok(&out, "reveal cascaded secret path");
    assert_eq!(out.stdout, b"sk_live_v1");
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
