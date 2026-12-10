//! End-to-end CLI tests for `vaelguard inject` (script/template `{{ vg://... }}` secret injection).

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_lines
)]

use std::path::Path;
use std::process::{Command, Output};

fn vg_bin() -> &'static str {
    env!("CARGO_BIN_EXE_vaelguard")
}

fn run_vg(cfg_dir: &Path, data_dir: &Path, args: &[&str], pw: &str) -> Output {
    Command::new(vg_bin())
        .args(args)
        .env("VAELGUARD_CONFIG_DIR", cfg_dir)
        .env("VAELGUARD_DATA_DIR", data_dir)
        .env("PW", pw)
        .env("SCRIPT_PASS", "s3cr3t-script-pass!")
        .env_remove("VAELGUARD_SERVER")
        .env_remove("VAELGUARD_API_KEY")
        .env_remove("VAELGUARD_LOCAL_DB")
        .env_remove("VAELGUARD_VAULT")
        .env_remove("VAELGUARD_RUNTIME_DIR")
        .output()
        .expect("run vaelguard")
}

#[test]
fn cli_inject_renders_script_atomically_with_permissions_and_overwrite_guard() {
    let tmp = canonical_tempdir().expect("tempdir");
    let cfg_dir = tmp.path().join("cfg");
    let data_dir = tmp.path().join("data");
    let pw = "InjectTestPassphrase!42";

    let init = run_vg(&cfg_dir, &data_dir, &["init", "--password-env", "PW"], pw);
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let set = run_vg(
        &cfg_dir,
        &data_dir,
        &[
            "--password-env",
            "PW",
            "set",
            "db",
            "-F",
            "password=SCRIPT_PASS",
        ],
        pw,
    );
    assert!(
        set.status.success(),
        "set failed: {}",
        String::from_utf8_lossy(&set.stderr)
    );

    let tpl_path = tmp.path().join("deploy.sh.tpl");
    std::fs::write(
        &tpl_path,
        "#!/usr/bin/env bash\nset -euo pipefail\necho \"PASS={{ vg://default/secrets/db#password }} LITERAL=\\{{keep}}\"\n",
    )
    .expect("write template");
    let out_path = tmp.path().join("deploy.sh");

    let run = run_vg(
        &cfg_dir,
        &data_dir,
        &[
            "--password-env",
            "PW",
            "inject",
            "--in",
            tpl_path.to_str().expect("tpl str"),
            "--out",
            out_path.to_str().expect("out str"),
            "--file-mode",
            "0700",
        ],
        pw,
    );
    assert!(
        run.status.success(),
        "inject failed: stderr={}",
        String::from_utf8_lossy(&run.stderr)
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&out_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "rendered script must have 0700 mode");
    }

    // Execute rendered script and verify injected secret + escaped literal braces!
    #[cfg(unix)]
    {
        let exec_out = Command::new(&out_path)
            .output()
            .expect("exec rendered script");
        assert!(exec_out.status.success());
        let stdout = String::from_utf8(exec_out.stdout).expect("utf8");
        assert_eq!(stdout.trim(), "PASS=s3cr3t-script-pass! LITERAL={{keep}}");
    }

    // Without --force, overwriting an existing file MUST fail closed.
    let no_force = run_vg(
        &cfg_dir,
        &data_dir,
        &[
            "--password-env",
            "PW",
            "inject",
            "--in",
            tpl_path.to_str().expect("tpl str"),
            "--out",
            out_path.to_str().expect("out str"),
        ],
        pw,
    );
    assert!(!no_force.status.success());

    // With --force, overwriting succeeds.
    let with_force = run_vg(
        &cfg_dir,
        &data_dir,
        &[
            "--password-env",
            "PW",
            "inject",
            "--in",
            tpl_path.to_str().expect("tpl str"),
            "--out",
            out_path.to_str().expect("out str"),
            "--force",
        ],
        pw,
    );
    assert!(with_force.status.success());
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
