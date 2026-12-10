//! `vaelguard inject` — inject resolved `{{ vg://... }}` secrets into scripts and config files.

use std::collections::HashMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

use clap::ArgMatches;
use vaelguard::error::CliError;
use vaelguard::inject::{
    MAX_TEMPLATE_BYTES, TemplateSegment, parse_template_segments, render_template_with,
};
use vaelguard_client::{ClientError, extract_vg_field_from_payload};
use vaelguard_core::{
    PayloadCodec, SecretBytes, Timestamp, VgUri, floor_micros, parse_rfc3339_micros,
};
use vaelguard_daemon::{DaemonRequest, DaemonResponse};
use zeroize::Zeroizing;

use crate::commands::{
    LocalOrDaemon, TargetClient, TargetMode, open_local_or_daemon, open_target, resolve_target_mode,
};
use crate::factors::UnlockPasswordOverride;

fn read_template_input(in_path: Option<&Path>) -> Result<String, CliError> {
    let mut buf = Vec::new();
    if let Some(path) = in_path {
        let f = std::fs::File::open(path).map_err(|e| {
            CliError::Io(format!(
                "failed opening template '{}': {}",
                path.display(),
                e.kind()
            ))
        })?;
        f.take((MAX_TEMPLATE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("failed reading template: {}", e.kind())))?;
    } else {
        std::io::stdin()
            .take((MAX_TEMPLATE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| CliError::Io(format!("failed reading stdin: {}", e.kind())))?;
    }
    if buf.len() > MAX_TEMPLATE_BYTES {
        return Err(CliError::InvalidArgs(format!(
            "template exceeds maximum size ({MAX_TEMPLATE_BYTES} bytes)"
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| CliError::InvalidArgs("template input must be valid UTF-8".to_owned()))
}

fn parse_octal_mode(raw: &str) -> Result<u32, CliError> {
    let trimmed = raw.trim().trim_start_matches('0');
    let parsed = if trimmed.is_empty() {
        0
    } else {
        u32::from_str_radix(trimmed, 8)
            .map_err(|_| CliError::InvalidArgs(format!("invalid octal --file-mode '{raw}'")))?
    };
    if parsed > 0o777 {
        return Err(CliError::InvalidArgs(format!(
            "--file-mode '{raw}' must be within 0000..=0777"
        )));
    }
    Ok(parsed)
}

fn write_output_atomic(
    out_path: &Path,
    data: &[u8],
    force: bool,
    mode: u32,
) -> Result<(), CliError> {
    if let Ok(meta) = std::fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(CliError::InvalidArgs(format!(
                "refusing to write through symlink '{}'",
                out_path.display()
            )));
        }
        if !force {
            return Err(CliError::InvalidArgs(format!(
                "output file '{}' already exists (pass --force to overwrite)",
                out_path.display()
            )));
        }
    }

    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| CliError::Io("CSPRNG failure".to_owned()))?;
    let mut suffix = String::with_capacity(16);
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}");
    }
    let tmp_path = parent.join(format!(".vg-inject-{suffix}.tmp"));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp_path)
            .map_err(|e| CliError::Io(format!("failed creating temp output: {}", e.kind())))?
    };
    #[cfg(not(unix))]
    let mut file = {
        let _ = mode;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| CliError::Io(format!("failed creating temp output: {}", e.kind())))?
    };

    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!("failed writing output: {}", e.kind())));
    }
    drop(file);

    if let Err(e) = std::fs::rename(&tmp_path, out_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CliError::Io(format!(
            "failed moving output into place: {}",
            e.kind()
        )));
    }
    Ok(())
}

/// Handle `vaelguard inject`.
#[allow(clippy::too_many_lines)]
pub async fn handle_inject(root: &ArgMatches, sub: &ArgMatches) -> Result<(), CliError> {
    let in_path = sub.get_one::<PathBuf>("in").map(PathBuf::as_path);
    let out_path = sub.get_one::<PathBuf>("out").map(PathBuf::as_path);
    let force = sub.get_flag("force");
    let mode_raw = sub
        .get_one::<String>("file-mode")
        .map_or("0600", String::as_str);
    let mode = parse_octal_mode(mode_raw)?;

    let raw_template = read_template_input(in_path)?;
    let segments =
        parse_template_segments(&raw_template).map_err(|e| CliError::InvalidArgs(e.to_string()))?;

    // Collect deduplicated canonical vg:// URIs in template order.
    let mut unique_uris: Vec<(String, VgUri)> = Vec::new();
    for seg in &segments {
        if let TemplateSegment::SecretRef { uri, .. } = seg {
            let key = uri.to_string();
            if !unique_uris.iter().any(|(k, _)| k == &key) {
                unique_uris.push((key, uri.clone()));
            }
        }
    }

    let mut resolved_map: HashMap<String, SecretBytes> = HashMap::with_capacity(unique_uris.len());
    if !unique_uris.is_empty() {
        if resolve_target_mode(root)? == TargetMode::Local {
            match open_local_or_daemon(root, &UnlockPasswordOverride::UseGlobalFlags).await? {
                LocalOrDaemon::Daemon {
                    mut client,
                    db_path,
                } => {
                    let now = floor_micros(Timestamp::now_utc())?;
                    for (raw, uri) in unique_uris {
                        let vault_slug = uri.vault_slug.as_str().to_owned();
                        let detail = crate::commands::resolve_any_daemon_secret(
                            &mut client,
                            &db_path,
                            &vault_slug,
                            uri.path.as_str(),
                            Some(uri.kind),
                        )
                        .await?;
                        if detail.secret.disabled {
                            return Err(CliError::Client(ClientError::Forbidden));
                        }
                        if let Some(ref exp_str) = detail.secret.expires_at
                            && parse_rfc3339_micros(exp_str)? <= now
                        {
                            return Err(CliError::Client(ClientError::Forbidden));
                        }
                        let DaemonResponse::RevealedPayload { payload_bytes, .. } = client
                            .request(&DaemonRequest::RevealSecret {
                                db_path: db_path.clone(),
                                vault_slug,
                                secret_id: detail.secret.id,
                                version_num: None,
                            })
                            .await?
                        else {
                            return Err(CliError::Io(
                                "unexpected daemon RevealSecret response".to_owned(),
                            ));
                        };
                        let payload = PayloadCodec::decode(payload_bytes.expose())?;
                        let sec = extract_vg_field_from_payload(payload, uri.field.as_deref())?;
                        resolved_map.insert(raw, sec);
                    }
                }
                LocalOrDaemon::Local(local) => {
                    for (raw, uri) in unique_uris {
                        let sec = local.resolve_vg_uri(&uri).await?;
                        resolved_map.insert(raw, sec);
                    }
                }
            }
        } else {
            let mut target = open_target(root, &UnlockPasswordOverride::UseGlobalFlags).await?;
            match &mut target {
                TargetClient::Local(local) => {
                    for (raw, uri) in unique_uris {
                        let sec = local.resolve_vg_uri(&uri).await?;
                        resolved_map.insert(raw, sec);
                    }
                }
                TargetClient::Remote(remote) => {
                    for (raw, uri) in unique_uris {
                        let sec = remote.resolve_vg_uri(&uri).await?;
                        resolved_map.insert(raw, sec);
                    }
                }
            }
        }
    }

    let rendered: Zeroizing<Vec<u8>> = render_template_with(&segments, |uri| {
        let key = uri.to_string();
        resolved_map
            .get(&key)
            .map(|s| SecretBytes::new(s.expose().to_vec()))
            .ok_or_else(|| CliError::InvalidArgs("unresolved vg:// reference".to_owned()))
    })?;

    if let Some(path) = out_path {
        write_output_atomic(path, rendered.as_slice(), force, mode)?;
        if root.get_flag("json") {
            crate::output::emit(
                true,
                &serde_json::json!({"out":path,"written":true}),
                |_| {},
            )?;
        }
    } else if root.get_flag("json") {
        #[derive(serde::Serialize)]
        struct Rendered {
            base64: vaelguard_core::api::WireSecretBytes,
        }
        crate::output::emit(
            true,
            &Rendered {
                base64: vaelguard_core::api::WireSecretBytes::new(SecretBytes::from_zeroizing(
                    rendered,
                )),
            },
            |_| {},
        )?;
    } else {
        let mut stdout = std::io::stdout().lock();
        stdout
            .write_all(rendered.as_slice())
            .and_then(|()| stdout.flush())
            .map_err(|e| CliError::Io(format!("failed writing stdout: {}", e.kind())))?;
    }

    Ok(())
}
