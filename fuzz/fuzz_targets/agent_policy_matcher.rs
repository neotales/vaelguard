//! Fuzz agent policy JSON parsers, path globbing, command validation, `hint_json`, and evaluator.

#![no_main]

use libfuzzer_sys::fuzz_target;
use vaelsguard_core::{
    AgentCapability, AgentPolicyEvalContext, AgentPolicyMatcher, GrantEffect, Id, KeyBytes,
    LocalFactorKind, VaultAgentPolicy, VaultAgentToken, VaultPath, evaluate_agent_policies,
    parse_agent_allowed_commands, parse_agent_allowed_fields, parse_agent_policy_ids,
    parse_rfc3339_micros, validate_local_factor_hint_json,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let _ = AgentPolicyMatcher::validate_command_path(raw);

    if let Ok(fields) = parse_agent_allowed_fields(raw) {
        assert!(fields.len() <= 64);
    }
    if let Ok(cmds) = parse_agent_allowed_commands(raw) {
        assert!(cmds.len() <= 64);
        for cmd in &cmds {
            assert!(cmd.starts_with('/'));
            assert!(!cmd.contains(['*', '?', '\0']));
            assert!(AgentPolicyMatcher::validate_command_path(cmd).is_ok());
        }
    }
    let _ = parse_agent_policy_ids(raw);

    for kind in [
        LocalFactorKind::Fido2HmacSecret,
        LocalFactorKind::YubiKeyChallenge,
        LocalFactorKind::OsKeyring,
    ] {
        let _ = validate_local_factor_hint_json(kind, raw);
    }

    if let Ok(path) = VaultPath::parse("prod/db/passkey") {
        let _ = AgentPolicyMatcher::matches_path(raw, &path);
    }

    // Verify ReadSecret can NEVER be granted solely by a UseSecret-only policy, even with fuzzed
    // path/command/field inputs.
    let tid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1]);
    let vid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 2]);
    let pid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 3]);
    let iid = Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 4]);
    let now = parse_rfc3339_micros("2026-01-01T00:00:00.000000000Z").expect("ts");
    let policy = VaultAgentPolicy {
        id: pid,
        tenant_id: tid,
        vault_id: vid,
        name: "use-only".to_owned(),
        description: None,
        effect: GrantEffect::Allow,
        folder_id: None,
        include_subfolders: true,
        secret_id: None,
        path_pattern: Some("**".to_owned()),
        tag_key: None,
        tag_value: None,
        allowed_fields: vec!["*".to_owned()],
        can_use: true,
        can_read_meta: false,
        can_reveal: false,
        can_write: false,
        allowed_commands: vec!["/usr/bin/psql".to_owned()],
        priority: 0,
        disabled: false,
        created_at: now,
        updated_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let token = VaultAgentToken {
        id: Id::from_bytes([0x01, 0x90, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 5]),
        tenant_id: tid,
        vault_id: vid,
        label: "fuzz-token".to_owned(),
        token_prefix: "vgc_aaaaaaaaaaaa".to_owned(),
        token_hash: KeyBytes::new([0x22; 32]),
        policy_ids: vec![pid],
        expires_at: None,
        max_uses: None,
        used_count: 0,
        last_used_at: None,
        created_at: now,
        revoked_at: None,
        row_version: 0,
    };
    let path = VaultPath::parse("prod/db/key").expect("valid path");
    let ctx_reveal = AgentPolicyEvalContext {
        tenant_id: tid,
        vault_id: vid,
        secret_id: Some(iid),
        secret_path: Some(&path),
        folder_ancestors: &[],
        tags: &[],
        capability: AgentCapability::ReadSecret,
        field_name: Some(raw),
        command: None,
    };
    assert_eq!(
        evaluate_agent_policies(&token, &[policy.clone()], &ctx_reveal).effect,
        GrantEffect::Deny
    );

    // Wildcard `"*"` must never grant `private_key` even if `can_reveal` is true.
    let mut reveal_all = policy;
    reveal_all.can_reveal = true;
    let ctx_pk = AgentPolicyEvalContext {
        tenant_id: tid,
        vault_id: vid,
        secret_id: Some(iid),
        secret_path: Some(&path),
        folder_ancestors: &[],
        tags: &[],
        capability: AgentCapability::ReadSecret,
        field_name: Some("private_key"),
        command: None,
    };
    assert_eq!(
        evaluate_agent_policies(&token, &[reveal_all], &ctx_pk).effect,
        GrantEffect::Deny
    );
});
