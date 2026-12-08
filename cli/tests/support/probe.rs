//! Portable child process used to verify CLI argument and environment handling.
use std::io::{self, Write as _};

fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().expect("probe mode");
    let value =
        |key: &str, fallback: &str| std::env::var(key).unwrap_or_else(|_| fallback.to_owned());
    let keys: &[&str] = match mode.as_str() {
        "lifecycle" => &[
            "INJECTED_SECRET",
            "INJECTED_USER",
            "VAELGUARD_API_KEY",
            "VAELGUARD_TEST_PASS",
            "CUSTOM_UNLOCK_PASS",
            "VG_SECRET",
            "vg_lower",
            "VGC_TOKEN",
            "vgc_lower",
        ],
        "dangerous" => &[
            "APP_TOK",
            "LD_PRELOAD",
            "RUSTC_WORKSPACE_WRAPPER",
            "PYTHONSTARTUP",
            "NODE_OPTIONS",
            "BASH_ENV",
            "GIT_SSH_COMMAND",
        ],
        "implicit" => &[
            "MY_VAR",
            "MY2",
            "FROM_DOTENV",
            "MULTI",
            "FRAG_VAR",
            "OVERRIDE_ME",
            "__VAELGUARD_X",
            "BASH_FUNC_evil",
            "DOTNET_STARTUP_HOOKS",
            "pw",
        ],
        "explicit" => &["MY_VAR", "FROM_EXPLICIT_ENV"],
        "precedence" => &["OVERRIDE_ME"],
        "exit" => std::process::exit(42),
        _ => panic!("unknown mode"),
    };
    let fallback = if mode == "implicit" {
        "SCRUB"
    } else {
        "SCRUBBED"
    };
    let mut parts: Vec<String> = keys.iter().map(|key| value(key, fallback)).collect();
    if mode == "explicit" {
        parts.extend(args);
    }
    print!("{}", parts.join("|"));
    io::stdout().flush().expect("flush");
}
