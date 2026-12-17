/**
 * Typed HTTP client for the Mark 2 `/api/v1/**` routes served by
 * `vaelguard-server`.
 *
 * Every route, method, and DTO field below mirrors
 * `server/src/vault_api/mod.rs` (and its per-module routers) plus
 * `crates/core/src/api.rs` exactly. All calls use
 * `credentials: 'same-origin'` and send `x-csrf-token` on unsafe methods.
 * Optimistic-concurrency writes send `expected_row_version` in the JSON body
 * together with a matching `If-Match` header, as the server resolves either
 * source and rejects conflicts between them.
 *
 * Secret material crosses this boundary only as wipeable
 * {@link SecretBuffer} values: reveal, member-share, wrap, and resolve
 * helpers wrap wire strings into buffers immediately and never cache or log
 * the raw values. Wire encodings follow the server DTOs: `WireSecretBytes`
 * fields are standard base64 strings, while `WireSecretText` fields are
 * plain UTF-8 strings.
 */

import { CSRF_HEADER, ContractError, ensureCsrfToken } from './api.ts';
import { parseTagPair, type FieldTypeHint } from './hierarchy.ts';
import { buildSearchQuery, type SearchQueryDto } from './search-helpers.ts';
import {
	SecretBuffer,
	decodeBase64ToBytes,
	encodeBytesToBase64,
	encodeUtf8ToBase64,
	wipeBuffers
} from './secret-buffer.ts';
import { remoteItemRoute } from './workflow.ts';

export { buildSearchQuery } from './search-helpers.ts';
export type { SearchQueryDto } from './search-helpers.ts';
export { isMandatorySealedTypeHint, MANDATORY_SEALED_TYPE_HINTS } from './hierarchy.ts';
export type { FieldTypeHint } from './hierarchy.ts';

// ---------------------------------------------------------------------------
// Domain vocabularies (crates/core/src/types.rs, crates/access/src/lib.rs)
// ---------------------------------------------------------------------------

export type DbModeDto = 'shared' | 'separate';
export type StoreFormat = 'local_sqlite' | 'remote_server';
export type InstanceFlavor = 'user' | 'family' | 'business';
export type ScopeStatus = 'active' | 'suspended';
export type MemberRole = 'owner' | 'admin' | 'member';
export type MemberState = 'active' | 'suspended' | 'revoked';
export type ActorKind = 'user' | 'service_account' | 'system' | 'anonymous';
export type AuthChannelKind = 'session' | 'api_key';
export type VaultKind = 'personal' | 'shared' | 'service';
export type EncryptionMode = 'server_sealed' | 'client_e2ee_double';
export type PrincipalKind =
	'user' | 'service_account' | 'system' | 'org_escrow' | 'server_kek' | 'recovery' | 'local_mk';
export type AccessPrincipalKind = 'user' | 'service_account' | 'group' | 'agent_token';

export type KeyUsage = 'ssh' | 'tls' | 'signing' | 'symmetric' | 'age' | 'pgp';
/** Canonical kebab-case key kinds on the wire (`rsa-2048`, `ec-p256`, ...). */
export type KeyKind =
	| 'rsa-2048'
	| 'rsa-3072'
	| 'rsa-4096'
	| 'ec-p256'
	| 'ec-p384'
	| 'ec-p521'
	| 'ed25519'
	| 'x25519'
	| 'symmetric-128'
	| 'symmetric-192'
	| 'symmetric-256';
export type KeyVisibility = 'public' | 'private';
export type CertEncoding = 'pem' | 'der' | 'openssh_cert';

export type GrantScopeKind = 'vault' | 'group' | 'secret';
export type GrantPrincipalKind = 'user' | 'group' | 'service_account';
export type GrantEffect = 'allow' | 'deny';
export type AuditOutcome = 'ok' | 'denied' | 'error';
export type ShareDomain = 'secret' | 'cert' | 'key';
export type FieldStorage = 'plain' | 'sealed';
export type TemplateFieldTarget = 'value' | 'username' | 'url' | 'notes' | 'custom';
export type TemplateState = 'published' | 'retired';
export type FieldValueRule = 'date_month_only' | { integer_range: { min: number; max: number } };

export const API_KEY_SCOPES = [
	'vault:read',
	'vault:reveal',
	'vault:write',
	'vault:delete',
	'vault:admin',
	'vault:ssh-sign',
	'audit:read',
	'keys:manage',
	'*'
] as const;
export type ApiKeyScope = (typeof API_KEY_SCOPES)[number];

/** Canonical `vault_grant.permissions` capabilities (`VaultCapability`). */
export const VAULT_CAPABILITIES = [
	'read_metadata',
	'reveal_field',
	'download_attachment',
	'write',
	'read_history',
	'ssh_sign',
	'manage_access_tags',
	'share',
	'manage_vault',
	'manage_members',
	'manage_policies',
	'manage_templates',
	'manage_certs',
	'manage_keys',
	'manage_pki',
	'manage_jit',
	'admin'
] as const;
export type VaultCapability = (typeof VAULT_CAPABILITIES)[number];

/** Canonical access-policy capabilities (`AccessCapability` in `crates/access`). */
export const ACCESS_CAPABILITIES = [
	'read_metadata',
	'reveal_field',
	'download_attachment',
	'write',
	'read_history',
	'ssh_sign',
	'manage_access_tags',
	'share',
	'delete',
	'use',
	'sign',
	'issue_cert',
	'revoke_cert',
	'jit_request',
	'jit_approve',
	'jit_revoke',
	'admin'
] as const;
export type AccessCapabilityName = (typeof ACCESS_CAPABILITIES)[number];

// ---------------------------------------------------------------------------
// Wire DTOs (crates/core/src/api.rs; snake_case field names are the contract)
// ---------------------------------------------------------------------------

export type SystemStatusDto = {
	locked: boolean;
	kek_id: string | null;
	db_mode: DbModeDto;
};

/** Wire form: `kek_hex` and `passphrase` are `WireSecretText` (plain strings). */
export type UnlockRequestDto = {
	kek_hex?: string;
	passphrase?: string;
	kek_id?: string;
};

export type CapabilitiesDto = {
	store_format: StoreFormat;
	scope_id?: string;
	flavor?: InstanceFlavor;
	certs_enabled: boolean;
	keys_enabled: boolean;
	multi_vault: boolean;
	multi_tenant: boolean;
	sharing_enabled: boolean;
	encryption_modes: EncryptionMode[];
	auth_sources: string[];
};

/**
 * Effective Certs/Keys UI visibility from server capabilities. The server
 * exposes no capabilities-update route (`GET /api/v1/capabilities` only in
 * `identity.rs`); `certs_enabled` / `keys_enabled` reflect the deployment's
 * configured `cert_key_ui_enabled` value and are read-only here.
 */
export function certKeyUiEnabled(capabilities: CapabilitiesDto): boolean {
	return capabilities.certs_enabled && capabilities.keys_enabled;
}

export type MeDto = {
	scope_id: string;
	principal_id: string;
	principal_kind: ActorKind;
	role?: MemberRole;
	state?: MemberState;
	group_ids: string[];
	token_id?: string;
	is_admin: boolean;
	channel: AuthChannelKind;
	// Fields the server injects beside the core DTO on `GET /api/v1/me`.
	auth_source?: string;
	roles?: string[];
	groups?: string[];
	tenant_id?: string;
	user_id?: string;
	email?: string | null;
	org?: unknown;
	actor?: unknown;
	flavor?: InstanceFlavor | null;
	[key: string]: unknown;
};
export type MeResponseDto = MeDto;

export type ApiKeyMetaDto = {
	id: string;
	tenant_id: string;
	scope_id?: string;
	user_id: string | null;
	service_account_id: string | null;
	name: string;
	prefix: string;
	scopes: string[];
	expires_at: string;
	last_used_at: string | null;
	revoked_at: string | null;
	created_at: string;
};

export type CreateApiKeyRequestDto = {
	name: string;
	user_id?: string;
	scopes: string[];
	expires_at?: string;
};

/** Wire form of `POST /api/v1/api-keys`; `key` is the one-time raw secret. */
export type CreateApiKeyResponseDto = {
	api_key: ApiKeyMetaDto;
	key: string;
};

/** Buffered form of {@link CreateApiKeyResponseDto}: wipe `key` after display. */
export type CreateApiKeyResult = {
	api_key: ApiKeyMetaDto;
	key: SecretBuffer;
};

export function wrapCreateApiKeyResponse(dto: CreateApiKeyResponseDto): CreateApiKeyResult {
	const key = SecretBuffer.fromUtf8(dto.key);
	dto.key = '';
	return { api_key: dto.api_key, key };
}

export type RoleDto = {
	id: string;
	name: string;
};

/** Auth membership entry returned by `GET /api/v1/members` (not a vault member). */
export type MembershipDto = {
	membership_id: string;
	user_id: string;
	email: string;
	status: string;
	roles: string[];
};

/** Scope vault member (`vault_member` row) from `GET /api/v1/vault-members`. */
export type MemberDto = {
	scope_id: string;
	principal_id: string;
	role: MemberRole;
	state: MemberState;
	created_at: string;
	updated_at: string;
	row_version: number;
};

export type CreateVaultMemberDto = {
	principal_id: string;
	role?: MemberRole;
	state?: MemberState;
};

export type UpdateVaultMemberDto = {
	role?: MemberRole;
	state?: MemberState;
	expected_row_version?: number;
};

export type MemberGroupDto = {
	scope_id: string;
	id: string;
	name: string;
	created_at: string;
	updated_at: string;
	row_version: number;
};

export type CreateVaultMemberGroupDto = {
	id?: string;
	name: string;
};

export type UpdateVaultMemberGroupDto = {
	name?: string;
	expected_row_version?: number;
};

export type VaultDto = {
	id: string;
	scope_id: string;
	slug: string;
	name: string;
	description: string | null;
	vault_kind: VaultKind;
	encryption_mode: EncryptionMode;
	current_inner_key_id: string;
	current_outer_key_id: string | null;
	rekey_required: boolean;
	sync_seq: number;
	created_at: string;
	updated_at: string;
	deleted_at: string | null;
	row_version: number;
};

export type CreateKeySlotDto = {
	id?: string;
	principal_kind: PrincipalKind;
	principal_id: string;
	recipient_key_id?: string;
	/** Client-wrapped DEK bytes (standard base64 on the wire). */
	wrapped_key: string;
};

export type CreateVaultDto = {
	id?: string;
	slug: string;
	name: string;
	description?: string;
	vault_kind?: VaultKind;
	encryption_mode?: EncryptionMode;
	current_inner_key_id?: string;
	initial_slots: CreateKeySlotDto[];
};
export type CreateVaultRequestDto = CreateVaultDto;

export type UpdateVaultDto = {
	expected_row_version: number;
	slug?: string;
	name?: string;
	description?: string;
	vault_kind?: VaultKind;
	encryption_mode?: EncryptionMode;
	rekey_required?: boolean;
};

export type GroupDto = {
	id: string;
	vault_id: string;
	parent_id: string | null;
	name: string;
	slug: string;
	icon_id: string | null;
	sort_order: number;
	full_prefix: string;
	created_at: string;
	updated_at: string;
	row_version: number;
};

export type CreateGroupDto = {
	id?: string;
	parent_id?: string;
	name: string;
	slug?: string;
	icon_id?: string;
	sort_order?: number;
};

/**
 * `PATCH` group body. `parent_id` is tri-state: omitted keeps the parent,
 * `null` moves to the root, and a UUID moves under that group.
 */
export type UpdateGroupDto = {
	expected_row_version: number;
	parent_id?: string | null;
	name?: string;
	slug?: string;
	icon_id?: string;
	sort_order?: number;
};

export type ReorderRequest = {
	ordered_ids: string[];
};
export type GroupReorderRequest = ReorderRequest;
export type SecretReorderRequest = ReorderRequest;

export type SecretTagDto = {
	key: string;
	value: string;
};

/**
 * Unified custom-field wire DTO. `value` is `WireSecretText` (plain string):
 * the plaintext for plain storage, or the revealed plaintext for sealed
 * fields on `server_sealed`. Base64 `sealed_value` is used only for
 * pre-sealed `client_e2ee_double` inputs.
 */
export type SecretFieldDto = {
	field_id?: string;
	name: string;
	label?: string;
	type_hint: FieldTypeHint;
	encrypted: boolean;
	sort_order: number;
	value?: string;
	sealed_value?: string;
	seal_id?: string;
	key_id?: string;
	outer_key_id?: string;
};

/** Caller-side field input: `value` may be a string, sealed bytes, or a buffer. */
export type SecretFieldInput = Omit<SecretFieldDto, 'value'> & {
	value?: string | Uint8Array | SecretBuffer;
};

/** Adjacently tagged field patch entry (`{"action":"keep","field":{...}}`). */
export type SecretFieldUpdateDto =
	| { action: 'keep'; field: { field_key: string } }
	| { action: 'set'; field: SecretFieldDto }
	| { action: 'clear'; field: { field_key: string } };

export type SecretFieldUpdateInput =
	| { action: 'keep'; field: { field_key: string } }
	| { action: 'set'; field: SecretFieldInput }
	| { action: 'clear'; field: { field_key: string } };

export type SecretSummaryDto = {
	id: string;
	vault_id: string;
	group_id: string | null;
	leaf_key: string;
	key: string;
	secret_type: string;
	template_revision: number;
	url: string | null;
	url_origin: string | null;
	username: string | null;
	icon_id: string | null;
	sort_order: number;
	tags: SecretTagDto[];
	disabled: boolean;
	expires_at: string | null;
	deleted_at: string | null;
	created_at: string;
	updated_at: string;
	row_version: number;
};

export type AttachmentMetaDto = {
	secret_id: string;
	attachment_id: string;
	name: string;
	filename: string | null;
	media_type: string | null;
	sort_order: number;
	byte_len: number;
	seal_id: string;
};

export type SecretDetailDto = {
	secret: SecretSummaryDto;
	fields: SecretFieldDto[];
	attachments: AttachmentMetaDto[];
};

/**
 * Secret creation addressing is mutually exclusive: either
 * `{group_id, leaf_key}` (Tree view) or `{key, create_missing_groups}`
 * (Flat view). `value` is `WireSecretBytes` (base64) on the wire; `notes`
 * is `WireSecretText`.
 */
export type CreateSecretDto = {
	id?: string;
	group_id?: string;
	leaf_key?: string;
	key?: string;
	create_missing_groups?: boolean;
	secret_type?: string;
	template_revision?: number;
	url?: string;
	username?: string;
	icon_id?: string;
	sort_order?: number;
	disabled?: boolean;
	expires_at?: string;
	value?: string;
	notes?: string;
	fields?: SecretFieldDto[];
	tags?: SecretTagDto[];
	value_cipher?: string;
	value_seal_id?: string;
	value_key_id?: string;
	value_outer_key_id?: string;
	notes_cipher?: string;
	notes_seal_id?: string;
	notes_key_id?: string;
	notes_outer_key_id?: string;
};

export type CreateSecretInput = Omit<CreateSecretDto, 'value' | 'notes' | 'fields' | 'tags'> & {
	value?: string | Uint8Array | SecretBuffer;
	notes?: string | Uint8Array | SecretBuffer;
	fields?: SecretFieldInput[];
	tags?: Array<string | SecretTagDto>;
};

/**
 * Secret update (`PUT`, CAS on `expected_row_version` / `If-Match`). Patch
 * fields (`url`, `username`, `icon_id`, `expires_at`, `notes`) are tri-state:
 * omitted keeps the stored value, `null` clears it, and a value sets it.
 */
export type UpdateSecretDto = {
	expected_row_version: number;
	group_id?: string;
	leaf_key?: string;
	key?: string;
	create_missing_groups?: boolean;
	secret_type?: string;
	template_revision?: number;
	url?: string | null;
	username?: string | null;
	icon_id?: string | null;
	sort_order?: number;
	disabled?: boolean;
	expires_at?: string | null;
	value?: string;
	notes?: string | null;
	fields?: SecretFieldUpdateDto[];
	tags?: SecretTagDto[];
	value_cipher?: string;
	value_seal_id?: string;
	value_key_id?: string;
	value_outer_key_id?: string;
	notes_cipher?: string;
	notes_seal_id?: string;
	notes_key_id?: string;
	notes_outer_key_id?: string;
};
export type UpdateSecretRequestDto = UpdateSecretDto;

export type UpdateSecretInput = Omit<UpdateSecretDto, 'value' | 'notes' | 'fields' | 'tags'> & {
	value?: string | Uint8Array | SecretBuffer;
	notes?: string | Uint8Array | SecretBuffer | null;
	fields?: SecretFieldUpdateInput[];
	tags?: Array<string | SecretTagDto>;
};

export type SecretVersionSummaryDto = {
	secret_id: string;
	row_version: number;
	secret_type: string;
	template_revision: number;
	group_id: string | null;
	leaf_key: string;
	disabled: boolean;
	deleted_at: string | null;
	recorded_at: string;
};
export type SecretVersionMetaDto = SecretVersionSummaryDto;

/** Version detail: the summary fields are flattened onto the wire object. */
export type SecretVersionDetailDto = SecretVersionSummaryDto & {
	fields: SecretFieldDto[];
};

export type RevealSecretRequestDto = {
	row_version?: number;
};

/** Wire reveal form: `value` is base64 `WireSecretBytes`, `notes` is text. */
export type RevealedSecretDto = {
	secret_id: string;
	row_version: number;
	value: string;
	notes?: string;
	fields: SecretFieldDto[];
};
export type RevealSecretResponseDto = RevealedSecretDto;

/** A revealed custom field with its plaintext held in a wipeable buffer. */
export type RevealedSecretFieldDto = Omit<SecretFieldDto, 'value'> & {
	value: SecretBuffer | null;
};

/** Buffered reveal result: wipe every buffer when done (see {@link wipeRevealedSecret}). */
export type RevealedSecret = {
	secret_id: string;
	row_version: number;
	value: SecretBuffer;
	notes: SecretBuffer | null;
	fields: RevealedSecretFieldDto[];
};

export function wrapRevealedSecret(dto: RevealedSecretDto): RevealedSecret {
	const value = SecretBuffer.fromBase64(dto.value);
	dto.value = '';
	const notes = dto.notes === undefined ? null : SecretBuffer.fromUtf8(dto.notes);
	if (dto.notes !== undefined) dto.notes = '';
	const fields = dto.fields.map((field) => {
		const revealed: RevealedSecretFieldDto = {
			...field,
			value: field.value === undefined ? null : SecretBuffer.fromUtf8(field.value)
		};
		field.value = undefined;
		return revealed;
	});
	return { secret_id: dto.secret_id, row_version: dto.row_version, value, notes, fields };
}

export function wipeRevealedSecret(revealed: RevealedSecret): void {
	wipeBuffers([revealed.value, revealed.notes, ...revealed.fields.map((field) => field.value)]);
}

export type RowVersionRequestDto = {
	expected_row_version: number;
};

export type SyncSeqResponseDto = {
	sync_seq: number;
};

/** Wire form: `data` is `Base64Bytes` (standard base64). */
export type SshSignRequestDto = {
	data: string;
};

export type SshSignResponseDto = {
	signature: string;
	public_key: string;
};

/** Single-field reveal wire forms (text value, base64 bytes value, stateful codes). */
export type FieldRevealTextDto = {
	field_key: string;
	type_hint: string;
	value: string;
};
export type FieldRevealBytesDto = {
	field_key: string;
	type_hint: string;
	value: string;
};
export type TotpRevealDto = {
	field_key: string;
	type_hint: 'totp';
	code: string;
	remaining_secs: number;
	period: number;
};
export type HotpRevealDto = {
	field_key: string;
	type_hint: 'hotp';
	code: string;
	counter: number;
};
export type RecoveryRevealDto = {
	field_key: string;
	type_hint: 'recovery_codes';
	code: string;
	remaining: number;
};
export type RevealSecretFieldResponseDto =
	FieldRevealTextDto | FieldRevealBytesDto | TotpRevealDto | HotpRevealDto | RecoveryRevealDto;

/** Buffered field reveal: codes and values are wipeable buffers. */
export type RevealedSecretField =
	| { kind: 'text'; field_key: string; type_hint: string; value: SecretBuffer }
	| { kind: 'bytes'; field_key: string; type_hint: string; value: SecretBuffer }
	| {
			kind: 'totp';
			field_key: string;
			type_hint: 'totp';
			code: SecretBuffer;
			remaining_secs: number;
			period: number;
	  }
	| { kind: 'hotp'; field_key: string; type_hint: 'hotp'; code: SecretBuffer; counter: number }
	| {
			kind: 'recovery_codes';
			field_key: string;
			type_hint: 'recovery_codes';
			code: SecretBuffer;
			remaining: number;
	  };

export type RevealSecretFieldOptions = {
	/** Stateful consume semantics for HOTP / recovery-code fields. */
	consume?: boolean;
	/** Specific recovery code to consume (text input; never logged). */
	code?: string | SecretBuffer;
	/**
	 * Force value decoding. The server returns base64 bytes only for the
	 * canonical primary `value` target; everything else is text. Defaults to
	 * template-assisted classification (see {@link classifyRevealFieldValueKind}).
	 */
	valueKind?: 'text' | 'bytes';
};

/**
 * Classify a field reveal as base64-bytes or text from the pinned template:
 * only a selector resolving to the template `value` target is bytes.
 */
export function classifyRevealFieldValueKind(
	fieldKey: string,
	template: TemplateDto | null
): 'text' | 'bytes' {
	if (fieldKey === 'value') return 'bytes';
	if (!template) return 'text';
	const byKey = template.fields.find((field) => field.field_key === fieldKey);
	if (byKey) return byKey.target === 'value' ? 'bytes' : 'text';
	const alias = template.aliases.find((entry) => entry.alias === fieldKey);
	if (alias) {
		const target = template.fields.find((field) => field.field_key === alias.field_key);
		return target?.target === 'value' ? 'bytes' : 'text';
	}
	return 'text';
}

export function wrapRevealedSecretField(
	raw: RevealSecretFieldResponseDto,
	valueKind: 'text' | 'bytes' = 'text'
): RevealedSecretField {
	if ('code' in raw) {
		const code = SecretBuffer.fromUtf8(raw.code);
		const hint: string = raw.type_hint;
		const codeFieldKey: string = raw.field_key;
		raw.code = '';
		if (raw.type_hint === 'totp') {
			return {
				kind: 'totp',
				field_key: raw.field_key,
				type_hint: 'totp',
				code,
				remaining_secs: raw.remaining_secs,
				period: raw.period
			};
		}
		if (raw.type_hint === 'hotp') {
			return {
				kind: 'hotp',
				field_key: raw.field_key,
				type_hint: 'hotp',
				code,
				counter: raw.counter
			};
		}
		if (raw.type_hint === 'recovery_codes') {
			return {
				kind: 'recovery_codes',
				field_key: raw.field_key,
				type_hint: 'recovery_codes',
				code,
				remaining: raw.remaining
			};
		}
		return { kind: 'text', field_key: codeFieldKey, type_hint: hint, value: code };
	}
	if (valueKind === 'bytes') {
		const value = SecretBuffer.fromBase64(raw.value);
		raw.value = '';
		return { kind: 'bytes', field_key: raw.field_key, type_hint: raw.type_hint, value };
	}
	const value = SecretBuffer.fromUtf8(raw.value);
	raw.value = '';
	return { kind: 'text', field_key: raw.field_key, type_hint: raw.type_hint, value };
}

export function wipeRevealedSecretField(revealed: RevealedSecretField): void {
	if (revealed.kind === 'text' || revealed.kind === 'bytes') revealed.value.wipe();
	else revealed.code.wipe();
}

export type UploadSecretAttachmentDto = {
	name: string;
	filename?: string;
	media_type?: string;
	/** Attachment plaintext bytes, or a pre-encoded standard base64 string. */
	data: string | Uint8Array | SecretBuffer;
	sort_order?: number;
	id?: string;
	attachment_id?: string;
	expected_row_version?: number;
};

export type CertSummaryDto = {
	id: string;
	vault_id: string;
	name: string;
	description: string | null;
	encoding: CertEncoding;
	fingerprint: string;
	subject: string;
	issuer: string;
	serial: string;
	not_before: string;
	not_after: string;
	key_id: string | null;
	disabled: boolean;
	expires_at: string | null;
	deleted_at: string | null;
	created_at: string;
	updated_at: string;
	row_version: number;
};

/** Cert detail: public leaf/chain (`server_sealed`) or the sealed envelope. Never private keys. */
export type CertDetailDto = {
	cert: CertSummaryDto;
	leaf?: string;
	chain: string[];
	cert_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
};

export type CreateCertDto = {
	id?: string;
	name: string;
	description?: string;
	encoding: CertEncoding;
	fingerprint?: string;
	subject: string;
	issuer: string;
	serial: string;
	not_before: string;
	not_after: string;
	key_id?: string;
	leaf?: string;
	chain?: string[];
	cert_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
	disabled?: boolean;
	expires_at?: string;
};

export type UpdateCertDto = {
	expected_row_version: number;
	name?: string;
	description?: string;
	encoding?: CertEncoding;
	fingerprint?: string;
	subject?: string;
	issuer?: string;
	serial?: string;
	not_before?: string;
	not_after?: string;
	key_id?: string;
	leaf?: string;
	chain?: string[];
	cert_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
	disabled?: boolean;
	expires_at?: string;
};

export type KeySummaryDto = {
	id: string;
	vault_id: string;
	name: string;
	description: string | null;
	key_usage: KeyUsage;
	key_kind: KeyKind | null;
	visibility: KeyVisibility;
	algorithm: string;
	fingerprint: string;
	public_blob: string | null;
	comment: string | null;
	disabled: boolean;
	revoked_at: string | null;
	expires_at: string | null;
	deleted_at: string | null;
	created_at: string;
	updated_at: string;
	row_version: number;
};

/** Key detail wire form: `private_key` is base64 `WireSecretBytes` when revealed. */
export type KeyDetailDto = {
	key: KeySummaryDto;
	private_key?: string;
	private_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
};

/** Buffered key reveal: `private_key` (when present) is a wipeable buffer. */
export type RevealedKey = Omit<KeyDetailDto, 'private_key'> & {
	private_key: SecretBuffer | null;
};

export function wrapRevealedKey(dto: KeyDetailDto): RevealedKey {
	const privateKey =
		dto.private_key === undefined ? null : SecretBuffer.fromBase64(dto.private_key);
	if (dto.private_key !== undefined) dto.private_key = '';
	return { ...dto, private_key: privateKey };
}

export type CreateKeyDto = {
	id?: string;
	name: string;
	description?: string;
	key_usage: KeyUsage;
	key_kind?: KeyKind;
	visibility: KeyVisibility;
	algorithm: string;
	fingerprint?: string;
	public_blob?: string;
	comment?: string;
	/** Plaintext private bytes as standard base64 on the wire. */
	private_key?: string;
	private_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
	disabled?: boolean;
	expires_at?: string;
};

export type CreateKeyInput = Omit<CreateKeyDto, 'private_key'> & {
	private_key?: string | Uint8Array | SecretBuffer;
};

export type UpdateKeyDto = {
	expected_row_version: number;
	name?: string;
	description?: string;
	key_usage?: KeyUsage;
	key_kind?: KeyKind;
	visibility?: KeyVisibility;
	algorithm?: string;
	fingerprint?: string;
	public_blob?: string;
	comment?: string;
	private_key?: string;
	private_cipher?: string;
	seal_id?: string;
	key_id_dek?: string;
	outer_key_id?: string;
	disabled?: boolean;
	expires_at?: string;
};

export type UpdateKeyInput = Omit<UpdateKeyDto, 'private_key'> & {
	private_key?: string | Uint8Array | SecretBuffer;
};

export type TemplateFieldDto = {
	field_key: string;
	target: TemplateFieldTarget;
	label: string;
	type_hint: FieldTypeHint;
	storage: FieldStorage;
	required: boolean;
	featured: boolean;
	sort_order: number;
	value_rule?: FieldValueRule | null;
};

export type TemplateAliasDto = {
	alias: string;
	field_key: string;
};

export type TemplateDto = {
	secret_type: string;
	revision: number;
	owner_scope_id: string | null;
	display_name: string;
	leaf_label: string;
	value_label: string;
	state: TemplateState;
	fields: TemplateFieldDto[];
	aliases: TemplateAliasDto[];
};

export type RetiredTemplateDto = {
	secret_type: string;
	revision: number;
	state: string;
};

export type IconMetaDto = {
	id: string;
	kind: string;
	width: number | null;
	height: number | null;
	sha256: string | null;
};

export type GrantDto = {
	id: string;
	scope_id: string;
	vault_id: string;
	grant_scope: GrantScopeKind;
	group_id: string | null;
	secret_id: string | null;
	principal_kind: GrantPrincipalKind;
	principal_id: string;
	effect: GrantEffect;
	permissions: VaultCapability[];
	expires_at: string | null;
	created_at: string;
	revoked_at: string | null;
	row_version: number;
};

export type CreateGrantDto = {
	grant_scope: GrantScopeKind;
	group_id?: string;
	secret_id?: string;
	principal_kind: GrantPrincipalKind;
	principal_id: string;
	effect: GrantEffect;
	permissions: VaultCapability[];
	expires_at?: string;
};
export type CreateGrantRequestDto = CreateGrantDto;

export type MemberShareCreateDto = {
	recipient_principal_id: string;
	vault_id: string;
	domain: ShareDomain;
	item_id: string;
	pinned_row_version: number;
	projection?: string[];
	ttl_secs?: number;
	max_views?: number;
	expires_at?: string;
};

/** Wire share creation response; `token` is shown once. */
export type MemberShareCreatedDto = {
	share_id: string;
	token: string;
	expires_at: string;
	max_views: number | null;
	pinned_row_version: number;
	projection: string[];
};

/** Buffered share creation result: wipe `token` after copying the link. */
export type CreatedMemberShare = Omit<MemberShareCreatedDto, 'token'> & {
	token: SecretBuffer;
};

export function wrapCreatedMemberShare(dto: MemberShareCreatedDto): CreatedMemberShare {
	const token = SecretBuffer.fromUtf8(dto.token);
	dto.token = '';
	return { ...dto, token };
}

export type MemberShareSummaryDto = {
	share_id: string;
	issuer_principal_id: string;
	recipient_principal_id: string;
	vault_id: string;
	domain: ShareDomain;
	item_id: string;
	pinned_row_version: number;
	projection: string[];
	created_at: string;
	expires_at: string;
	max_views: number | null;
	view_count: number;
	revoked_at: string | null;
};

/** Wire redeem response: `value` is base64 `WireSecretBytes` (secret domain only). */
export type MemberShareRedeemResponseDto = {
	share_id: string;
	vault_id: string;
	domain: ShareDomain;
	item_id: string;
	pinned_row_version: number;
	projection: string[];
	value?: string;
	fields: SecretFieldDto[];
	leaf?: string;
	public_blob?: string;
};

/** Buffered redeem result: wipe `value` and field values when done. */
export type RevealedMemberShare = Omit<MemberShareRedeemResponseDto, 'value' | 'fields'> & {
	value: SecretBuffer | null;
	fields: RevealedSecretFieldDto[];
};

/** Decode a base64 wire text field (PEM/OpenSSH) to readable UTF-8, falling back to `raw` on failure. */
export function decodeBase64Text(raw: string): string {
	try {
		const buffer = SecretBuffer.fromBase64(raw);
		try {
			return buffer.toUtf8();
		} finally {
			buffer.wipe();
		}
	} catch {
		return raw;
	}
}

export function wrapRevealedMemberShare(dto: MemberShareRedeemResponseDto): RevealedMemberShare {
	const value = dto.value === undefined ? null : SecretBuffer.fromBase64(dto.value);
	if (dto.value !== undefined) dto.value = '';
	const fields = dto.fields.map((field) => {
		const revealed: RevealedSecretFieldDto = {
			...field,
			value: field.value === undefined ? null : SecretBuffer.fromUtf8(field.value)
		};
		field.value = undefined;
		return revealed;
	});
	return {
		...dto,
		value,
		fields,
		leaf: dto.leaf === undefined ? undefined : decodeBase64Text(dto.leaf),
		public_blob: dto.public_blob === undefined ? undefined : decodeBase64Text(dto.public_blob)
	};
}

export function wipeRevealedMemberShare(revealed: RevealedMemberShare): void {
	wipeBuffers([revealed.value, ...revealed.fields.map((field) => field.value)]);
}

export type ChangeEntityKind =
	| 'vault'
	| 'group'
	| 'secret'
	| 'secret_version'
	| 'key_slot'
	| 'cert'
	| 'key'
	| 'grant'
	| 'attachment'
	| 'icon'
	| 'tag'
	| 'agent_policy'
	| 'member'
	| 'template';
export type ChangeOp = 'upsert' | 'trash' | 'restore' | 'delete';

export type ChangeLogEntryDto = {
	sync_seq: number;
	scope_id: string;
	group_id: string | null;
	entity_kind: ChangeEntityKind;
	entity_id: string;
	op: ChangeOp;
	created_at: string;
};

export type ListChangesResponseDto = {
	vault_id: string;
	sync_seq: number;
	changes: ChangeLogEntryDto[];
};

export type AuditEntryDto = {
	id: string;
	chain_seq: number;
	scope_id: string | null;
	vault_id: string | null;
	actor_kind: ActorKind;
	actor_id: string | null;
	token_id: string | null;
	action: string;
	subject_kind: string | null;
	subject_id: string | null;
	outcome: AuditOutcome;
	detail_code: string | null;
	created_at: string;
};

/** One authorized search hit (metadata only; Mark 2 `SearchHitDto`). */
export type SearchHitDto = {
	secret_id: string;
	vault_id: string | null;
	key: string;
	leaf_key: string;
	group_id: string | null;
	secret_type: string;
	tags: SecretTagDto[];
	username: string | null;
	url_origin: string | null;
	matched_fields: string[];
};

export type SearchFacetsDto = {
	secret_types: Record<string, number>;
	tags: Record<string, number>;
	vaults: Record<string, number>;
	kinds: Record<string, number>;
};

export type SearchResponseDto = {
	hits: SearchHitDto[];
	facets: SearchFacetsDto;
	total: number;
	incomplete?: boolean;
};

export type VgResolveRequest = {
	uri: string;
};

/** Wire resolve response: exactly one of `value_bytes` / `value_text` / `attachment` is set. */
export type VgResolveResponse = {
	uri: string;
	canonical_target: string;
	secret_id?: string;
	vault_id?: string;
	key: string;
	value_bytes?: string;
	value_text?: string;
	attachment?: AttachmentMetaDto;
};

/** Buffered resolve result: wipe `value` when done. Attachments carry metadata only. */
export type ResolvedVgUri = Omit<VgResolveResponse, 'value_bytes' | 'value_text'> & {
	value: SecretBuffer | null;
};

export function wrapVgResolveResponse(dto: VgResolveResponse): ResolvedVgUri {
	let value: SecretBuffer | null = null;
	if (dto.value_bytes !== undefined) {
		value = SecretBuffer.fromBase64(dto.value_bytes);
		dto.value_bytes = '';
	} else if (dto.value_text !== undefined) {
		value = SecretBuffer.fromUtf8(dto.value_text);
		dto.value_text = '';
	}
	const rest: VgResolveResponse = { ...dto };
	delete rest.value_bytes;
	delete rest.value_text;
	return { ...rest, value };
}

export function wipeResolvedVgUri(resolved: ResolvedVgUri): void {
	resolved.value?.wipe();
}

// ---------------------------------------------------------------------------
// Secret input encoding helpers
// ---------------------------------------------------------------------------

/** Encode a bytes input for a `WireSecretBytes` field (strings are taken as pre-encoded base64). */
export function encodeWireSecretBytes(input: string | Uint8Array | SecretBuffer): string {
	if (typeof input === 'string') return input;
	if (input instanceof SecretBuffer) return input.toBase64();
	return encodeBytesToBase64(input);
}

/** Encode a text input for a `WireSecretText` field. */
export function encodeWireSecretText(input: string | Uint8Array | SecretBuffer): string {
	if (typeof input === 'string') return input;
	if (input instanceof SecretBuffer) return input.toUtf8();
	return new TextDecoder('utf-8').decode(input);
}

function toTagDto(tag: string | SecretTagDto): SecretTagDto {
	if (typeof tag === 'string') {
		const parsed = parseTagPair(tag);
		if (parsed === null) throw new Error('Invalid tag: expected strict key=value');
		return { key: parsed.key, value: parsed.value };
	}
	const parsed = parseTagPair(`${tag.key}=${tag.value}`);
	if (parsed === null) throw new Error('Invalid tag: expected strict key=value');
	return { key: parsed.key, value: parsed.value };
}

function toFieldWire(field: SecretFieldInput): SecretFieldDto {
	const wire: SecretFieldDto = {
		name: field.name,
		type_hint: field.type_hint,
		encrypted: field.encrypted,
		sort_order: field.sort_order
	};
	if (field.field_id !== undefined) wire.field_id = field.field_id;
	if (field.label !== undefined) wire.label = field.label;
	if (field.value !== undefined) wire.value = encodeWireSecretText(field.value);
	if (field.sealed_value !== undefined) wire.sealed_value = field.sealed_value;
	if (field.seal_id !== undefined) wire.seal_id = field.seal_id;
	if (field.key_id !== undefined) wire.key_id = field.key_id;
	if (field.outer_key_id !== undefined) wire.outer_key_id = field.outer_key_id;
	return wire;
}

function toFieldUpdateWire(update: SecretFieldUpdateInput): SecretFieldUpdateDto {
	if (update.action === 'set') return { action: 'set', field: toFieldWire(update.field) };
	return { action: update.action, field: { field_key: update.field.field_key } };
}

function toCreateSecretWire(input: CreateSecretInput): CreateSecretDto {
	const wire: CreateSecretDto = {
		create_missing_groups: input.create_missing_groups ?? false,
		secret_type: input.secret_type ?? 'login',
		template_revision: input.template_revision ?? 1,
		sort_order: input.sort_order ?? 0,
		disabled: input.disabled ?? false,
		fields: (input.fields ?? []).map(toFieldWire),
		tags: (input.tags ?? []).map(toTagDto)
	};
	if (input.id !== undefined) wire.id = input.id;
	if (input.group_id !== undefined) wire.group_id = input.group_id;
	if (input.leaf_key !== undefined) wire.leaf_key = input.leaf_key;
	if (input.key !== undefined) wire.key = input.key;
	if (input.url !== undefined) wire.url = input.url;
	if (input.username !== undefined) wire.username = input.username;
	if (input.icon_id !== undefined) wire.icon_id = input.icon_id;
	if (input.expires_at !== undefined) wire.expires_at = input.expires_at;
	if (input.value !== undefined) wire.value = encodeWireSecretBytes(input.value);
	if (input.notes !== undefined) wire.notes = encodeWireSecretText(input.notes);
	if (input.value_cipher !== undefined) wire.value_cipher = input.value_cipher;
	if (input.value_seal_id !== undefined) wire.value_seal_id = input.value_seal_id;
	if (input.value_key_id !== undefined) wire.value_key_id = input.value_key_id;
	if (input.value_outer_key_id !== undefined) wire.value_outer_key_id = input.value_outer_key_id;
	if (input.notes_cipher !== undefined) wire.notes_cipher = input.notes_cipher;
	if (input.notes_seal_id !== undefined) wire.notes_seal_id = input.notes_seal_id;
	if (input.notes_key_id !== undefined) wire.notes_key_id = input.notes_key_id;
	if (input.notes_outer_key_id !== undefined) wire.notes_outer_key_id = input.notes_outer_key_id;
	return wire;
}

function toUpdateSecretWire(input: UpdateSecretInput): UpdateSecretDto {
	const wire: UpdateSecretDto = {
		expected_row_version: input.expected_row_version,
		create_missing_groups: input.create_missing_groups ?? false
	};
	if (input.group_id !== undefined) wire.group_id = input.group_id;
	if (input.leaf_key !== undefined) wire.leaf_key = input.leaf_key;
	if (input.key !== undefined) wire.key = input.key;
	if (input.secret_type !== undefined) wire.secret_type = input.secret_type;
	if (input.template_revision !== undefined) wire.template_revision = input.template_revision;
	if (input.url !== undefined) wire.url = input.url;
	if (input.username !== undefined) wire.username = input.username;
	if (input.icon_id !== undefined) wire.icon_id = input.icon_id;
	if (input.sort_order !== undefined) wire.sort_order = input.sort_order;
	if (input.disabled !== undefined) wire.disabled = input.disabled;
	if (input.expires_at !== undefined) wire.expires_at = input.expires_at;
	if (input.value !== undefined) wire.value = encodeWireSecretBytes(input.value);
	if (input.notes !== undefined)
		wire.notes = input.notes === null ? null : encodeWireSecretText(input.notes);
	if (input.fields !== undefined) wire.fields = input.fields.map(toFieldUpdateWire);
	if (input.tags !== undefined) wire.tags = input.tags.map(toTagDto);
	if (input.value_cipher !== undefined) wire.value_cipher = input.value_cipher;
	if (input.value_seal_id !== undefined) wire.value_seal_id = input.value_seal_id;
	if (input.value_key_id !== undefined) wire.value_key_id = input.value_key_id;
	if (input.value_outer_key_id !== undefined) wire.value_outer_key_id = input.value_outer_key_id;
	if (input.notes_cipher !== undefined) wire.notes_cipher = input.notes_cipher;
	if (input.notes_seal_id !== undefined) wire.notes_seal_id = input.notes_seal_id;
	if (input.notes_key_id !== undefined) wire.notes_key_id = input.notes_key_id;
	if (input.notes_outer_key_id !== undefined) wire.notes_outer_key_id = input.notes_outer_key_id;
	return wire;
}

// ---------------------------------------------------------------------------
// Error & fetch plumbing
// ---------------------------------------------------------------------------

/** Typed HTTP error returned by `/api/v1/**` endpoints. */
export class VaultApiError extends Error {
	readonly status: number;
	readonly code: string | null;

	constructor(status: number, code: string | null = null) {
		super(code ? `Request failed (${status}: ${code}).` : `Request failed (${status}).`);
		this.name = 'VaultApiError';
		this.status = status;
		this.code = code;
	}
}

export function isLockedError(error: unknown): boolean {
	return error instanceof VaultApiError && (error.status === 503 || error.code === 'vault_locked');
}

export function isUnauthorizedError(error: unknown): boolean {
	return error instanceof VaultApiError && error.status === 401;
}

function isNotFoundError(error: unknown): boolean {
	return error instanceof VaultApiError && error.status === 404;
}

const ERROR_MESSAGES: Record<string, string> = {
	vault_locked: 'Vault is locked. An administrator must unlock the server before accessing vaults.',
	unauthorized: 'Your session has expired. Please sign in again.',
	forbidden: 'You do not have permission to perform this action.',
	csrf_unavailable: 'Session protection is unavailable. Refresh the page before retrying.',
	insufficient_scope: 'Your session or API key lacks the required scope.',
	not_found: 'The requested item was not found.',
	conflict: 'The item changed concurrently (row version conflict). Refresh and try again.',
	invalid_if_match: 'The optimistic-concurrency header was malformed. Refresh and try again.',
	conflicting_expected_row_version:
		'The expected row version was supplied inconsistently. Refresh and try again.',
	key_revoked: 'This key has been revoked and its private material can no longer be revealed.',
	invalid_unlock_key: 'The passphrase or KEK did not match existing vault key slots.',
	invalid_kek_hex: 'KEK must be exactly 64 hexadecimal characters (32 bytes).',
	invalid_passphrase: 'Passphrase could not be used for KEK derivation.',
	provide_kek_hex_or_passphrase: 'Provide either a passphrase or a 64-hex KEK.',
	invalid_slug: 'Slug must be 1-64 lowercase letters, digits, or hyphens.',
	invalid_path: 'Path must be 1-1024 bytes without empty, dot, or parent segments.',
	invalid_uri: 'The vg address was malformed.',
	invalid_field_key: 'The field key is not valid for this secret.',
	invalid_field_value: 'A field value is not valid for this type.',
	invalid_address: 'The address is not valid.',
	invalid_url: 'The URL is not valid.',
	invalid_username: 'The username is not valid.',
	invalid_tag: 'A tag is not valid. Use key=value form.',
	invalid_name: 'The name is not valid.',
	invalid_description: 'The description is not valid.',
	invalid_ssh_private_key: 'The SSH private key is not valid.',
	ssh_public_key_mismatch: 'The public key does not match the private key.',
	template_retired: 'This type is retired and cannot be used for new items.',
	invalid_attachment_name: 'The attachment name is not valid.',
	invalid_attachment_size: 'The attachment exceeds the allowed size.',
	invalid_template: 'The template definition is invalid.',
	invalid_fingerprint: 'The fingerprint must be 64 lowercase hex characters.',
	invalid_cert_window: 'Certificate validity end must not precede its start.',
	invalid_not_before: 'Certificate "not before" timestamp must be valid RFC3339.',
	invalid_not_after: 'Certificate "not after" timestamp must be valid RFC3339.',
	invalid_otp_secret: 'The one-time-code secret could not be decoded.',
	invalid_otp_uri: 'The one-time-code configuration URI is invalid.',
	invalid_recovery_codes: 'The recovery codes value is malformed.',
	no_unused_recovery_codes: 'No unused recovery codes remain.',
	recovery_code_not_found: 'That recovery code was not found among the unused codes.',
	not_ssh_secret: 'Only ssh-type secrets can sign.',
	ssh_sign_requires_server_sealed: 'Server-side SSH signing requires a server-sealed vault.',
	ssh_sign_failed: 'SSH signing failed for this secret.',
	e2ee_share_unsupported: 'Member links support server-sealed items only.',
	admin_lockout: 'The change was refused because it would lock out administrators.',
	encryption_mode_immutable: 'A vault encryption mode cannot be changed in place.',
	auth_mode_disabled: 'This operation is disabled for the active auth mode.',
	cannot_remove_last_owner: 'Cannot remove the last active owner from the scope.',
	empty_permissions: 'Select at least one capability for the grant.',
	invalid_scope: 'One or more requested API key scopes are invalid.',
	invalid_role: 'The role name is invalid.',
	role_not_found: 'The specified role does not exist in this scope.',
	invalid_expiry: 'The expiration timestamp must be a valid RFC3339 date/time.',
	invalid_max_views: 'Maximum views must be between 1 and 1000.',
	inactive_membership: 'The target user does not have an active membership.',
	refused: 'The operation was refused by server policy.',
	invalid_input: 'One or more submitted fields are invalid or exceed allowed bounds.',
	policy_violation: 'The requested action violates server policy.',
	rekey_required: 'This vault requires key rotation before new writes are allowed.',
	invalid_query: 'The search or filter query is invalid.',
	invalid_version: 'The requested version is invalid.',
	wrap_not_found_or_expired: 'The wrapped response was not found or has expired.',
	invalid_token: 'The wrap token was malformed.',
	invalid_ttl: 'The wrap lifetime is outside the allowed range.',
	unsupported_kdbx_entry: 'This KDBX entry cannot be represented in Mark 2 form.',
	server_sealed_required: 'This transfer requires a server-sealed vault.',
	unsupported: 'This operation is not supported by the backend.',
	backend_unavailable: 'The remote backend is unavailable.',
	plaintext_forbidden_in_client_e2ee_double:
		'Client E2EE vaults require client-side envelope sealing (use CLI/desktop).'
};

/** Safe user-facing error description without echoing inputs or raw response bodies. */
export function describeVaultError(error: unknown): string {
	if (error instanceof VaultApiError) {
		if (error.code !== null && error.code in ERROR_MESSAGES) {
			return ERROR_MESSAGES[error.code];
		}
		if (error.status === 401) return ERROR_MESSAGES.unauthorized;
		if (error.status === 403) return ERROR_MESSAGES.forbidden;
		if (error.status === 410) return ERROR_MESSAGES.key_revoked;
		if (error.status === 503) return ERROR_MESSAGES.vault_locked;
		return error.code ? `Request failed (${error.status}: ${error.code}).` : error.message;
	}
	if (error instanceof ContractError) return error.message;
	if (error instanceof DOMException && error.name === 'TimeoutError') {
		return 'The server did not respond in time.';
	}
	return 'The server could not be reached.';
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function readErrorCode(response: Response): Promise<string | null> {
	try {
		const body: unknown = await response.clone().json();
		if (isRecord(body) && typeof body.error === 'string' && /^[a-z0-9_]{1,64}$/.test(body.error)) {
			return body.error;
		}
	} catch {
		// Ignore non-JSON error responses.
	}
	return null;
}

export type VaultRequestOptions = {
	ifMatch?: number;
	accept?: string;
	contentType?: string;
	timeoutMs?: number;
	noStore?: boolean;
};

type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

async function request(
	method: HttpMethod,
	path: string,
	body?: unknown,
	opts: VaultRequestOptions = {}
): Promise<Response> {
	const headers: Record<string, string> = {
		accept: opts.accept ?? 'application/json'
	};
	if (method !== 'GET') {
		const token = await ensureCsrfToken();
		if (token === null) throw new VaultApiError(403, 'csrf_unavailable');
		headers[CSRF_HEADER] = token;
	}
	if (opts.ifMatch !== undefined) headers['if-match'] = `"${opts.ifMatch}"`;

	let payload: BodyInit | undefined;
	if (body instanceof Blob) {
		payload = body;
		headers['content-type'] = opts.contentType ?? (body.type || 'application/octet-stream');
	} else if (body instanceof Uint8Array) {
		payload = new Uint8Array(body);
		headers['content-type'] = opts.contentType ?? 'application/octet-stream';
	} else if (body !== undefined) {
		headers['content-type'] = opts.contentType ?? 'application/json';
		payload = typeof body === 'string' ? body : JSON.stringify(body);
	}

	const init: RequestInit = {
		method,
		credentials: 'same-origin',
		headers,
		redirect: 'error',
		signal: AbortSignal.timeout(opts.timeoutMs ?? 10_000)
	};
	if (payload !== undefined) init.body = payload;
	if (opts.noStore) init.cache = 'no-store';

	const response = await fetch(path, init);
	if (!response.ok) {
		const code = await readErrorCode(response);
		throw new VaultApiError(response.status, code);
	}
	return response;
}

async function requestJson<T>(
	method: HttpMethod,
	path: string,
	body?: unknown,
	opts: VaultRequestOptions = {}
): Promise<T> {
	const response = await request(method, path, body, opts);
	if (response.status === 204) return undefined as T;
	try {
		return (await response.json()) as T;
	} catch {
		throw new ContractError();
	}
}

async function requestVoid(
	method: HttpMethod,
	path: string,
	body?: unknown,
	opts: VaultRequestOptions = {}
): Promise<void> {
	await request(method, path, body, opts);
}

const seg = (value: string): string => encodeURIComponent(value);
const vaultPathOf = (vaultId: string, suffix = ''): string =>
	`/api/v1/vaults/${seg(vaultId)}${suffix}`;

function rowVersionBody(expected?: number): RowVersionRequestDto | undefined {
	return expected === undefined ? undefined : { expected_row_version: expected };
}
function ifMatchOpts(expected?: number): VaultRequestOptions {
	return expected === undefined ? {} : { ifMatch: expected };
}
function withPurge(path: string, purge?: boolean): string {
	return purge ? `${path}?purge=true` : path;
}

// ---------------------------------------------------------------------------
// Capabilities, identity, members, API keys
// ---------------------------------------------------------------------------

export async function getCapabilities(): Promise<CapabilitiesDto> {
	return requestJson<CapabilitiesDto>('GET', '/api/v1/capabilities');
}

export async function getMe(): Promise<MeDto> {
	return requestJson<MeDto>('GET', '/api/v1/me');
}

export async function listVaultMembers(includeRevoked = false): Promise<MemberDto[]> {
	const qs = includeRevoked ? '?include_revoked=true' : '';
	const res = await requestJson<{ members: MemberDto[] }>('GET', `/api/v1/vault-members${qs}`);
	return res.members;
}

export async function createVaultMember(req: CreateVaultMemberDto): Promise<MemberDto> {
	return requestJson<MemberDto>('POST', '/api/v1/vault-members', req);
}

export async function updateVaultMember(
	principalId: string,
	req: UpdateVaultMemberDto
): Promise<MemberDto> {
	return requestJson<MemberDto>(
		'PATCH',
		`/api/v1/vault-members/${seg(principalId)}`,
		req,
		ifMatchOpts(req.expected_row_version)
	);
}

/** Create-or-update a vault member: `PATCH`, falling back to `POST` on 404. */
export async function upsertVaultMember(
	principalId: string,
	req: Omit<UpdateVaultMemberDto, 'expected_row_version'> & { expected_row_version?: number } = {}
): Promise<MemberDto> {
	try {
		return await updateVaultMember(principalId, req);
	} catch (error) {
		if (!isNotFoundError(error)) throw error;
		return createVaultMember({ principal_id: principalId, role: req.role, state: req.state });
	}
}

export async function deleteVaultMember(
	principalId: string,
	expectedRowVersion?: number
): Promise<void> {
	await requestVoid(
		'DELETE',
		`/api/v1/vault-members/${seg(principalId)}`,
		undefined,
		ifMatchOpts(expectedRowVersion)
	);
}

export async function listVaultMemberGroups(): Promise<MemberGroupDto[]> {
	const res = await requestJson<{ member_groups: MemberGroupDto[] }>(
		'GET',
		'/api/v1/vault-member-groups'
	);
	return res.member_groups;
}

export async function createVaultMemberGroup(
	req: string | CreateVaultMemberGroupDto
): Promise<MemberGroupDto> {
	const body: CreateVaultMemberGroupDto = typeof req === 'string' ? { name: req } : req;
	return requestJson<MemberGroupDto>('POST', '/api/v1/vault-member-groups', body);
}

export async function updateVaultMemberGroup(
	groupId: string,
	req: UpdateVaultMemberGroupDto
): Promise<MemberGroupDto> {
	return requestJson<MemberGroupDto>(
		'PATCH',
		`/api/v1/vault-member-groups/${seg(groupId)}`,
		req,
		ifMatchOpts(req.expected_row_version)
	);
}

/** Create-or-rename a member group: `PATCH` when an id is given, else `POST`. */
export async function upsertVaultMemberGroup(
	groupId: string | null,
	name: string,
	expectedRowVersion?: number
): Promise<MemberGroupDto> {
	if (groupId === null) return createVaultMemberGroup(name);
	try {
		return await updateVaultMemberGroup(groupId, {
			name,
			expected_row_version: expectedRowVersion
		});
	} catch (error) {
		if (!isNotFoundError(error)) throw error;
		return createVaultMemberGroup(name);
	}
}

export async function deleteVaultMemberGroup(
	groupId: string,
	expectedRowVersion?: number
): Promise<void> {
	await requestVoid(
		'DELETE',
		`/api/v1/vault-member-groups/${seg(groupId)}`,
		undefined,
		ifMatchOpts(expectedRowVersion)
	);
}

export async function addVaultMemberGroupMember(
	groupId: string,
	principalId: string
): Promise<void> {
	await requestVoid(
		'POST',
		`/api/v1/vault-member-groups/${seg(groupId)}/members/${seg(principalId)}`
	);
}

export async function removeVaultMemberGroupMember(
	groupId: string,
	principalId: string
): Promise<void> {
	await requestVoid(
		'DELETE',
		`/api/v1/vault-member-groups/${seg(groupId)}/members/${seg(principalId)}`
	);
}

export async function listApiKeys(): Promise<ApiKeyMetaDto[]> {
	const res = await requestJson<{ api_keys: ApiKeyMetaDto[] }>('GET', '/api/v1/api-keys');
	return res.api_keys;
}

export async function createApiKey(req: CreateApiKeyRequestDto): Promise<CreateApiKeyResult> {
	const dto = await requestJson<CreateApiKeyResponseDto>('POST', '/api/v1/api-keys', req);
	return wrapCreateApiKeyResponse(dto);
}

export async function revokeApiKey(id: string): Promise<void> {
	await requestVoid('DELETE', `/api/v1/api-keys/${seg(id)}`);
}

export async function listRoles(): Promise<RoleDto[]> {
	const res = await requestJson<{ roles: RoleDto[] }>('GET', '/api/v1/roles');
	return res.roles;
}

export async function listMembers(): Promise<MembershipDto[]> {
	const res = await requestJson<{ members: MembershipDto[] }>('GET', '/api/v1/members');
	return res.members;
}

export async function assignMemberRole(userId: string, role: string): Promise<void> {
	await requestVoid('POST', `/api/v1/members/${seg(userId)}/roles`, { role });
}

export async function removeMemberRole(userId: string, role: string): Promise<void> {
	await requestVoid('DELETE', `/api/v1/members/${seg(userId)}/roles/${seg(role)}`);
}

// ---------------------------------------------------------------------------
// System lock / unlock
// ---------------------------------------------------------------------------

export async function getSystemStatus(): Promise<SystemStatusDto> {
	return requestJson<SystemStatusDto>('GET', '/api/v1/system/status');
}

export type UnlockInput = {
	kek_hex?: string | Uint8Array | SecretBuffer;
	passphrase?: string | Uint8Array | SecretBuffer;
	kek_id?: string;
};

export async function unlockSystem(req: UnlockInput): Promise<SystemStatusDto> {
	const wire: UnlockRequestDto = {};
	if (req.kek_hex !== undefined) wire.kek_hex = encodeWireSecretText(req.kek_hex);
	if (req.passphrase !== undefined) wire.passphrase = encodeWireSecretText(req.passphrase);
	if (req.kek_id !== undefined) wire.kek_id = req.kek_id;
	return requestJson<SystemStatusDto>('POST', '/api/v1/system/unlock', wire);
}

export async function lockSystem(): Promise<SystemStatusDto> {
	return requestJson<SystemStatusDto>('POST', '/api/v1/system/lock');
}

// ---------------------------------------------------------------------------
// Vaults & changes
// ---------------------------------------------------------------------------

export async function listVaults(): Promise<VaultDto[]> {
	const res = await requestJson<{ vaults: VaultDto[] }>('GET', '/api/v1/vaults');
	return res.vaults;
}

export async function getVault(vaultId: string): Promise<VaultDto> {
	return requestJson<VaultDto>('GET', vaultPathOf(vaultId));
}

export async function createVault(req: CreateVaultDto): Promise<VaultDto> {
	return requestJson<VaultDto>('POST', '/api/v1/vaults', req);
}

export async function updateVault(vaultId: string, req: UpdateVaultDto): Promise<VaultDto> {
	return requestJson<VaultDto>('PATCH', vaultPathOf(vaultId), req, {
		ifMatch: req.expected_row_version
	});
}

export async function deleteVault(vaultId: string, expectedRowVersion?: number): Promise<void> {
	await requestVoid('DELETE', vaultPathOf(vaultId), rowVersionBody(expectedRowVersion), {
		...ifMatchOpts(expectedRowVersion)
	});
}

export async function listChanges(
	vaultId: string,
	opts: { since_seq?: number; limit?: number } = {}
): Promise<ListChangesResponseDto> {
	const params = new URLSearchParams();
	if (opts.since_seq !== undefined) params.set('since_seq', String(opts.since_seq));
	if (opts.limit !== undefined) params.set('limit', String(opts.limit));
	const qs = params.toString();
	return requestJson<ListChangesResponseDto>(
		'GET',
		`${vaultPathOf(vaultId)}/changes${qs ? `?${qs}` : ''}`
	);
}

// ---------------------------------------------------------------------------
// Groups
// ---------------------------------------------------------------------------

export async function listGroups(vaultId: string): Promise<GroupDto[]> {
	const res = await requestJson<{ groups: GroupDto[] }>('GET', `${vaultPathOf(vaultId)}/groups`);
	return res.groups;
}

/** Fetch one group by id (the server exposes no single-group route; resolved via the list). */
export async function getGroup(vaultId: string, groupId: string): Promise<GroupDto> {
	const group = (await listGroups(vaultId)).find((candidate) => candidate.id === groupId);
	if (!group) throw new VaultApiError(404, 'not_found');
	return group;
}

export async function createGroup(vaultId: string, req: CreateGroupDto): Promise<GroupDto> {
	return requestJson<GroupDto>('POST', `${vaultPathOf(vaultId)}/groups`, req);
}

export async function updateGroup(
	vaultId: string,
	groupId: string,
	req: UpdateGroupDto
): Promise<GroupDto> {
	return requestJson<GroupDto>('PATCH', `${vaultPathOf(vaultId)}/groups/${seg(groupId)}`, req, {
		ifMatch: req.expected_row_version
	});
}

export async function deleteGroup(
	vaultId: string,
	groupId: string,
	expectedRowVersion?: number
): Promise<void> {
	await requestVoid(
		'DELETE',
		`${vaultPathOf(vaultId)}/groups/${seg(groupId)}`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

export async function reorderGroups(
	vaultId: string,
	req: ReorderRequest,
	parentId?: string | null
): Promise<GroupDto[]> {
	const qs = parentId ? `?parent_id=${seg(parentId)}` : '';
	const res = await requestJson<{ groups: GroupDto[] }>(
		'POST',
		`${vaultPathOf(vaultId)}/groups/reorder${qs}`,
		req
	);
	return res.groups;
}

// ---------------------------------------------------------------------------
// Secrets, fields, tags, attachments, versions, SSH signing
// ---------------------------------------------------------------------------

export type ListSecretsQuery = {
	q?: string;
	secret_type?: string;
	group_id?: string;
	tag?: string | SecretTagDto;
	url_origin?: string;
	include_deleted?: boolean;
};

function buildItemsQuery(opts?: ListSecretsQuery): string {
	const params = new URLSearchParams();
	if (opts?.secret_type) params.set('secret_type', opts.secret_type);
	if (opts?.group_id) params.set('group_id', opts.group_id);
	if (opts?.tag !== undefined && opts.tag !== '') {
		params.set(
			'tag',
			typeof opts.tag === 'string' ? opts.tag : `${opts.tag.key}=${opts.tag.value}`
		);
	}
	if (opts?.url_origin) params.set('url_origin', opts.url_origin);
	if (opts?.include_deleted) params.set('include_deleted', 'true');
	if (opts?.q && opts.q.trim() !== '') params.set('q', opts.q.trim());
	const qs = params.toString();
	return qs ? `?${qs}` : '';
}

export async function listSecrets(
	vaultId: string,
	opts?: ListSecretsQuery
): Promise<SecretSummaryDto[]> {
	const res = await requestJson<{ secrets: SecretSummaryDto[] }>(
		'GET',
		`${vaultPathOf(vaultId)}/secrets${buildItemsQuery(opts)}`
	);
	return res.secrets;
}

export async function getSecret(vaultId: string, secretId: string): Promise<SecretDetailDto> {
	return requestJson<SecretDetailDto>('GET', `${vaultPathOf(vaultId)}/secrets/${seg(secretId)}`);
}

export async function createSecret(
	vaultId: string,
	req: CreateSecretInput
): Promise<SecretSummaryDto> {
	const detail = await requestJson<SecretDetailDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets`,
		toCreateSecretWire(req)
	);
	return detail.secret;
}

export async function updateSecret(
	vaultId: string,
	secretId: string,
	req: UpdateSecretInput
): Promise<SecretSummaryDto> {
	const detail = await requestJson<SecretDetailDto>(
		'PUT',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}`,
		toUpdateSecretWire(req),
		{ ifMatch: req.expected_row_version }
	);
	return detail.secret;
}

export async function deleteSecret(
	vaultId: string,
	secretId: string,
	opts: { purge?: boolean; expectedRowVersion?: number } = {}
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		withPurge(`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}`, opts.purge),
		rowVersionBody(opts.expectedRowVersion),
		ifMatchOpts(opts.expectedRowVersion)
	);
}

export async function restoreSecret(
	vaultId: string,
	secretId: string,
	expectedRowVersion?: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/restore`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

export async function reorderSecrets(
	vaultId: string,
	req: ReorderRequest,
	groupId?: string | null
): Promise<SyncSeqResponseDto> {
	const qs = groupId ? `?group_id=${seg(groupId)}` : '';
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/reorder${qs}`,
		req
	);
}

/**
 * Reveal a secret's plaintext value, notes, and sealed field values. The
 * returned buffers are owned by the caller and must be wiped after use;
 * raw wire strings are not retained by this client.
 */
export async function revealSecret(
	vaultId: string,
	secretId: string,
	opts: RevealSecretRequestDto = {}
): Promise<RevealedSecret> {
	const dto = await requestJson<RevealedSecretDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/reveal`,
		opts.row_version === undefined ? {} : { row_version: opts.row_version },
		{ noStore: true }
	);
	return wrapRevealedSecret(dto);
}

export async function putSecretField(
	vaultId: string,
	secretId: string,
	fieldKey: string,
	field: SecretFieldInput,
	opts: { expectedRowVersion?: number } = {}
): Promise<SecretDetailDto> {
	return requestJson<SecretDetailDto>(
		'PUT',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/fields/${seg(fieldKey)}`,
		toFieldWire({ ...field, name: field.name || fieldKey }),
		ifMatchOpts(opts.expectedRowVersion)
	);
}

export async function deleteSecretField(
	vaultId: string,
	secretId: string,
	fieldKey: string,
	expectedRowVersion?: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/fields/${seg(fieldKey)}`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

export async function revealSecretField(
	vaultId: string,
	secretId: string,
	fieldKey: string,
	opts: RevealSecretFieldOptions = {}
): Promise<RevealedSecretField> {
	const body: { consume?: boolean; code?: string } = {};
	if (opts.consume !== undefined) body.consume = opts.consume;
	if (opts.code !== undefined) body.code = encodeWireSecretText(opts.code);
	const raw = await requestJson<RevealSecretFieldResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/fields/${seg(fieldKey)}/reveal`,
		body,
		{ noStore: true }
	);
	if ('code' in raw || opts.valueKind !== undefined) {
		return wrapRevealedSecretField(raw, opts.valueKind ?? 'text');
	}
	let valueKind: 'text' | 'bytes';
	try {
		const detail = await getSecret(vaultId, secretId);
		const template = await getTemplate(detail.secret.secret_type, detail.secret.template_revision);
		valueKind = classifyRevealFieldValueKind(fieldKey, template);
	} catch (error) {
		if (isUnauthorizedError(error) || isLockedError(error)) throw error;
		valueKind = fieldKey === 'value' ? 'bytes' : 'text';
	}
	return wrapRevealedSecretField(raw, valueKind);
}

/** Replace a secret's strict `key=value` tags via a CAS metadata-only update. */
export async function setSecretTags(
	vaultId: string,
	secretId: string,
	tags: Array<string | SecretTagDto>,
	opts: { expectedRowVersion?: number } = {}
): Promise<SecretSummaryDto> {
	const expected =
		opts.expectedRowVersion ?? (await getSecret(vaultId, secretId)).secret.row_version;
	return updateSecret(vaultId, secretId, {
		expected_row_version: expected,
		tags: tags.map(toTagDto)
	});
}

export async function listSecretTags(vaultId: string, secretId: string): Promise<SecretTagDto[]> {
	return (await getSecret(vaultId, secretId)).secret.tags;
}

export async function listSecretAttachments(
	vaultId: string,
	secretId: string
): Promise<AttachmentMetaDto[]> {
	const res = await requestJson<{ attachments: AttachmentMetaDto[] }>(
		'GET',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/attachments`
	);
	return res.attachments;
}

export async function uploadSecretAttachment(
	vaultId: string,
	secretId: string,
	upload: UploadSecretAttachmentDto,
	opts: { ifMatch?: number } = {}
): Promise<AttachmentMetaDto> {
	const body: Record<string, unknown> = {
		name: upload.name,
		data: encodeWireSecretBytes(upload.data)
	};
	if (upload.filename !== undefined) body.filename = upload.filename;
	if (upload.media_type !== undefined) body.media_type = upload.media_type;
	if (upload.sort_order !== undefined) body.sort_order = upload.sort_order;
	if (upload.id !== undefined) body.id = upload.id;
	if (upload.attachment_id !== undefined) body.attachment_id = upload.attachment_id;
	if (upload.expected_row_version !== undefined)
		body.expected_row_version = upload.expected_row_version;
	return requestJson<AttachmentMetaDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/attachments`,
		body,
		{ ifMatch: opts.ifMatch ?? upload.expected_row_version, timeoutMs: 60_000 }
	);
}

/**
 * Download an attachment's decrypted plaintext as a `Blob` for an
 * authenticated save. Callers must force a download (never inline-render
 * untrusted attachment bytes in the page).
 */
export async function downloadSecretAttachment(
	vaultId: string,
	secretId: string,
	attachmentId: string
): Promise<Blob> {
	const response = await request(
		'GET',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/attachments/${seg(attachmentId)}/download`,
		undefined,
		{ accept: 'application/octet-stream', noStore: true, timeoutMs: 60_000 }
	);
	return response.blob();
}

export async function downloadSecretAttachmentBytes(
	vaultId: string,
	secretId: string,
	attachmentId: string
): Promise<Uint8Array> {
	const blob = await downloadSecretAttachment(vaultId, secretId, attachmentId);
	return new Uint8Array(await blob.arrayBuffer());
}

export async function deleteSecretAttachment(
	vaultId: string,
	secretId: string,
	attachmentId: string,
	expectedRowVersion?: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/attachments/${seg(attachmentId)}`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

export async function listSecretVersions(
	vaultId: string,
	secretId: string
): Promise<SecretVersionSummaryDto[]> {
	const res = await requestJson<{ versions: SecretVersionSummaryDto[] }>(
		'GET',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/versions`
	);
	return res.versions;
}

export async function getSecretVersion(
	vaultId: string,
	secretId: string,
	rowVersion: number
): Promise<SecretVersionDetailDto> {
	return requestJson<SecretVersionDetailDto>(
		'GET',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/versions/${rowVersion}`
	);
}

export async function restoreSecretVersion(
	vaultId: string,
	secretId: string,
	rowVersion: number,
	expectedRowVersion?: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/versions/${rowVersion}/restore`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

/** Sign data with an `ssh`-typed secret without revealing its private key. */
export async function sshSignSecret(
	vaultId: string,
	secretId: string,
	data: string | Uint8Array | SecretBuffer
): Promise<SshSignResponseDto> {
	return requestJson<SshSignResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/secrets/${seg(secretId)}/ssh-sign`,
		{ data: encodeWireSecretBytes(data) } satisfies SshSignRequestDto
	);
}

// ---------------------------------------------------------------------------
// Top-level certs & keys
// ---------------------------------------------------------------------------

export async function listCerts(
	vaultId: string,
	opts?: ListSecretsQuery
): Promise<CertSummaryDto[]> {
	const res = await requestJson<{ certs: CertSummaryDto[] }>(
		'GET',
		`${vaultPathOf(vaultId)}/certs${buildItemsQuery(opts)}`
	);
	return res.certs;
}

export async function getCert(vaultId: string, certId: string): Promise<CertDetailDto> {
	return requestJson<CertDetailDto>('GET', `${vaultPathOf(vaultId)}/certs/${seg(certId)}`);
}

/** Encode raw PEM/DER text for a `Base64Bytes` wire field. */
function encodeBase64Text(value: string): string {
	return encodeUtf8ToBase64(value);
}

export async function createCert(vaultId: string, req: CreateCertDto): Promise<CertDetailDto> {
	const wire: CreateCertDto = {
		...req,
		leaf: req.leaf === undefined ? undefined : encodeBase64Text(req.leaf),
		chain: req.chain?.map((entry) => encodeBase64Text(entry))
	};
	return requestJson<CertDetailDto>('POST', `${vaultPathOf(vaultId)}/certs`, wire);
}

export async function updateCert(
	vaultId: string,
	certId: string,
	req: UpdateCertDto
): Promise<CertDetailDto> {
	const wire: UpdateCertDto = {
		...req,
		leaf: req.leaf === undefined ? undefined : encodeBase64Text(req.leaf),
		chain: req.chain?.map((entry) => encodeBase64Text(entry))
	};
	return requestJson<CertDetailDto>('PATCH', `${vaultPathOf(vaultId)}/certs/${seg(certId)}`, wire, {
		ifMatch: req.expected_row_version
	});
}

export async function deleteCert(
	vaultId: string,
	certId: string,
	opts: { purge?: boolean; expectedRowVersion?: number } = {}
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		withPurge(`${vaultPathOf(vaultId)}/certs/${seg(certId)}`, opts.purge),
		rowVersionBody(opts.expectedRowVersion),
		ifMatchOpts(opts.expectedRowVersion)
	);
}

/** Reveal a cert's public leaf/chain. There is no separate cert-reveal route; this is `getCert`. */
export async function revealCert(vaultId: string, certId: string): Promise<CertDetailDto> {
	return getCert(vaultId, certId);
}

export async function listKeys(vaultId: string, opts?: ListSecretsQuery): Promise<KeySummaryDto[]> {
	const res = await requestJson<{ keys: KeySummaryDto[] }>(
		'GET',
		`${vaultPathOf(vaultId)}/keys${buildItemsQuery(opts)}`
	);
	return res.keys;
}

export async function getKey(vaultId: string, keyId: string): Promise<KeySummaryDto> {
	return requestJson<KeySummaryDto>('GET', `${vaultPathOf(vaultId)}/keys/${seg(keyId)}`);
}

export async function createKey(vaultId: string, req: CreateKeyInput): Promise<KeySummaryDto> {
	const wire: CreateKeyDto = {
		...req,
		public_blob: req.public_blob === undefined ? undefined : encodeBase64Text(req.public_blob),
		private_key: req.private_key === undefined ? undefined : encodeWireSecretBytes(req.private_key)
	};
	return requestJson<KeySummaryDto>('POST', `${vaultPathOf(vaultId)}/keys`, wire);
}

export async function updateKey(
	vaultId: string,
	keyId: string,
	req: UpdateKeyInput
): Promise<KeySummaryDto> {
	const wire: UpdateKeyDto = {
		...req,
		public_blob: req.public_blob === undefined ? undefined : encodeBase64Text(req.public_blob),
		private_key: req.private_key === undefined ? undefined : encodeWireSecretBytes(req.private_key)
	};
	return requestJson<KeySummaryDto>('PATCH', `${vaultPathOf(vaultId)}/keys/${seg(keyId)}`, wire, {
		ifMatch: req.expected_row_version
	});
}

export async function revokeKey(
	vaultId: string,
	keyId: string,
	expectedRowVersion?: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`${vaultPathOf(vaultId)}/keys/${seg(keyId)}/revoke`,
		rowVersionBody(expectedRowVersion),
		ifMatchOpts(expectedRowVersion)
	);
}

export async function deleteKey(
	vaultId: string,
	keyId: string,
	opts: { purge?: boolean; expectedRowVersion?: number } = {}
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		withPurge(`${vaultPathOf(vaultId)}/keys/${seg(keyId)}`, opts.purge),
		rowVersionBody(opts.expectedRowVersion),
		ifMatchOpts(opts.expectedRowVersion)
	);
}

/** Reveal a key's private material into a wipeable buffer (redacted in logs by construction). */
export async function revealKey(vaultId: string, keyId: string): Promise<RevealedKey> {
	const dto = await requestJson<KeyDetailDto>(
		'POST',
		`${vaultPathOf(vaultId)}/keys/${seg(keyId)}/reveal`,
		undefined,
		{ noStore: true }
	);
	return wrapRevealedKey(dto);
}

// ---------------------------------------------------------------------------
// Templates & icons
// ---------------------------------------------------------------------------

export async function listTemplates(
	opts: { include_retired?: boolean } = {}
): Promise<TemplateDto[]> {
	const qs = opts.include_retired ? '?include_retired=true' : '';
	const res = await requestJson<{ templates: TemplateDto[] }>('GET', `/api/v1/templates${qs}`);
	return res.templates;
}

export async function getTemplate(secretType: string, revision = 1): Promise<TemplateDto> {
	return requestJson<TemplateDto>('GET', `/api/v1/templates/${seg(secretType)}/${revision}`);
}

export async function publishTemplate(req: TemplateDto): Promise<TemplateDto> {
	return requestJson<TemplateDto>('POST', '/api/v1/templates', req);
}
export const createTemplate = publishTemplate;

export async function retireTemplate(
	secretType: string,
	revision: number
): Promise<RetiredTemplateDto> {
	return requestJson<RetiredTemplateDto>('POST', `/api/v1/templates/${seg(secretType)}/retire`, {
		revision
	});
}

async function sha256Hex(bytes: Uint8Array): Promise<string | null> {
	try {
		if (!globalThis.crypto?.subtle) return null;
		const digest = await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array(bytes));
		return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
	} catch {
		return null;
	}
}

/** Fetch icon metadata (custom PNG responses are measured locally from the served bytes). */
export async function getIconMeta(vaultId: string, iconId: string): Promise<IconMetaDto> {
	const response = await request('GET', `${vaultPathOf(vaultId)}/icons/${seg(iconId)}`);
	const contentType = (response.headers.get('content-type') ?? '').toLowerCase();
	if (contentType.includes('image/png')) {
		const bytes = new Uint8Array(await response.arrayBuffer());
		let width: number | null = null;
		let height: number | null = null;
		try {
			if (typeof createImageBitmap === 'function') {
				const bitmap = await createImageBitmap(new Blob([bytes], { type: 'image/png' }));
				width = bitmap.width;
				height = bitmap.height;
				bitmap.close();
			}
		} catch {
			// Dimensions stay null when the platform cannot decode the image.
		}
		return { id: iconId, kind: 'custom_png', width, height, sha256: await sha256Hex(bytes) };
	}
	return (await response.json()) as IconMetaDto;
}

export async function getIcon(vaultId: string, iconId: string): Promise<Blob> {
	const response = await request('GET', `${vaultPathOf(vaultId)}/icons/${seg(iconId)}`, undefined, {
		accept: '*/*'
	});
	return response.blob();
}

/**
 * List icon metadata for every icon referenced by the vault's groups and
 * secrets. The server exposes no icon enumeration route, so this resolves
 * through the group/secret lists exactly like the Rust client.
 */
export async function listIcons(vaultId: string): Promise<IconMetaDto[]> {
	const ids: string[] = [];
	for (const group of await listGroups(vaultId)) {
		if (group.icon_id && !ids.includes(group.icon_id)) ids.push(group.icon_id);
	}
	for (const secret of await listSecrets(vaultId)) {
		if (secret.icon_id && !ids.includes(secret.icon_id)) ids.push(secret.icon_id);
	}
	const out: IconMetaDto[] = [];
	for (const iconId of ids) {
		try {
			out.push(await getIconMeta(vaultId, iconId));
		} catch (error) {
			if (!isNotFoundError(error)) throw error;
		}
	}
	return out;
}

export async function upsertIcon(
	vaultId: string,
	iconId: string,
	png: Uint8Array | Blob | string
): Promise<IconMetaDto> {
	if (typeof png === 'string') {
		return requestJson<IconMetaDto>('PUT', `${vaultPathOf(vaultId)}/icons/${seg(iconId)}`, {
			data: png
		});
	}
	return requestJson<IconMetaDto>('PUT', `${vaultPathOf(vaultId)}/icons/${seg(iconId)}`, png, {
		contentType: png instanceof Blob ? png.type || 'image/png' : 'image/png'
	});
}

export async function deleteIcon(vaultId: string, iconId: string): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>('DELETE', `${vaultPathOf(vaultId)}/icons/${seg(iconId)}`);
}

// ---------------------------------------------------------------------------
// Expiring member share links (token only in the POST body / URL fragment)
// ---------------------------------------------------------------------------

export async function listMemberShares(): Promise<MemberShareSummaryDto[]> {
	const res = await requestJson<{ shares: MemberShareSummaryDto[] }>(
		'GET',
		'/api/v1/member-shares'
	);
	return res.shares;
}

/** Create a member share; the one-time token is returned in a wipeable buffer. */
export async function createMemberShare(req: MemberShareCreateDto): Promise<CreatedMemberShare> {
	const dto = await requestJson<MemberShareCreatedDto>('POST', '/api/v1/member-shares', req, {
		noStore: true
	});
	return wrapCreatedMemberShare(dto);
}

export async function revokeMemberShare(shareId: string): Promise<void> {
	await requestVoid('POST', `/api/v1/member-shares/${seg(shareId)}/revoke`);
}

/**
 * Redeem a member share. The token is submitted only in the JSON POST body —
 * never in a URL query or path — and never on a `GET`.
 */
export async function redeemMemberShare(
	token: string | SecretBuffer
): Promise<RevealedMemberShare> {
	const dto = await requestJson<MemberShareRedeemResponseDto>(
		'POST',
		'/api/v1/member-shares/redeem',
		{ token: encodeWireSecretText(token) },
		{ noStore: true }
	);
	return wrapRevealedMemberShare(dto);
}

// ---------------------------------------------------------------------------
// Resolve, search, grants, audit
// ---------------------------------------------------------------------------

/**
 * Resolve a canonical `vg://` URI via `POST /api/v1/vg/resolve`. The full URI
 * travels in the redacted JSON body (HTTP URLs strip fragments), and the
 * resolved value is returned in a wipeable buffer.
 */
export async function resolveVgUri(uri: string): Promise<ResolvedVgUri> {
	const dto = await requestJson<VgResolveResponse>(
		'POST',
		'/api/v1/vg/resolve',
		{ uri } satisfies VgResolveRequest,
		{ noStore: true }
	);
	return wrapVgResolveResponse(dto);
}

export async function globalSearch(opts: SearchQueryDto = {}): Promise<SearchResponseDto> {
	const qs = buildSearchQuery(opts);
	return requestJson<SearchResponseDto>('GET', `/api/v1/search${qs ? `?${qs}` : ''}`);
}

export async function searchItems(opts: SearchQueryDto = {}): Promise<SearchResponseDto> {
	return globalSearch(opts);
}

export async function listGrants(vaultId: string): Promise<GrantDto[]> {
	const res = await requestJson<{ grants: GrantDto[] }>('GET', `${vaultPathOf(vaultId)}/grants`);
	return res.grants;
}

export async function createGrant(vaultId: string, req: CreateGrantDto): Promise<GrantDto> {
	return requestJson<GrantDto>('POST', `${vaultPathOf(vaultId)}/grants`, req);
}

export async function revokeGrant(vaultId: string, grantId: string): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`${vaultPathOf(vaultId)}/grants/${seg(grantId)}`
	);
}
export const deleteGrant = revokeGrant;

export async function listAudit(opts?: {
	vault_id?: string;
	after_seq?: number;
	limit?: number;
}): Promise<AuditEntryDto[]> {
	const params = new URLSearchParams();
	if (opts?.vault_id) params.set('vault_id', opts.vault_id);
	if (opts?.after_seq !== undefined) params.set('after_seq', String(opts.after_seq));
	params.set('limit', String(opts?.limit ?? 100));
	const res = await requestJson<{ audit: AuditEntryDto[] }>('GET', `/api/v1/audit?${params}`);
	return res.audit;
}

// ---------------------------------------------------------------------------
// Policies (named access policies & bindings)
// ---------------------------------------------------------------------------

export type PolicyRuleDto = {
	effect: 'allow' | 'deny';
	targets: string[];
	entry_ids: string[];
	path_patterns: string[];
	kinds: string[];
	capabilities: string[];
	secret_ids: string[];
	secret_types: string[];
	all_tags: string[];
	field_keys: string[];
	field_ids: string[];
};

export type PolicyDocumentDto = {
	version: number;
	rules: PolicyRuleDto[];
};

export type PolicyDto = {
	id: string;
	scope_id: string;
	name: string;
	description: string | null;
	priority: number;
	status: string;
	document: PolicyDocumentDto;
	created_at: string;
	updated_at: string;
	revoked_at: string | null;
	row_version: number;
};

export type PolicyBindingDto = {
	id: string;
	policy_id: string;
	scope_id: string;
	principal_kind: AccessPrincipalKind;
	principal_id: string | null;
	external_name: string | null;
	created_at: string;
	revoked_at: string | null;
	row_version: number;
};

export type CreatePolicyRequestDto = {
	name: string;
	description?: string | null;
	priority?: number;
	document: PolicyDocumentDto;
	bind_caller?: boolean;
};

export type UpdatePolicyRequestDto = {
	name: string;
	description?: string | null;
	priority?: number;
	document: PolicyDocumentDto;
	row_version: number;
};

export type EvaluatePolicyRequestDto = {
	target: string;
	entry_id?: string | null;
	path?: string | null;
	kind: string;
	capability: string;
	principal?: unknown;
	scope_id?: string;
	secret_id?: string;
	secret_type?: string;
	tags?: string[];
	field_key?: string;
	field_id?: string;
};

export type AccessDecisionDto = {
	effect: string;
	reason: string;
	matched_policy_id?: string;
};

export { policyDocument } from './search-helpers.ts';

export async function listPolicies(): Promise<PolicyDto[]> {
	return (await requestJson<{ policies: PolicyDto[] }>('GET', '/api/v1/policies')).policies;
}
export async function createPolicy(body: CreatePolicyRequestDto): Promise<PolicyDto> {
	return requestJson<PolicyDto>('POST', '/api/v1/policies', body);
}
export async function getPolicy(id: string): Promise<PolicyDto> {
	return requestJson<PolicyDto>('GET', `/api/v1/policies/${seg(id)}`);
}
export async function updatePolicy(id: string, body: UpdatePolicyRequestDto): Promise<PolicyDto> {
	return requestJson<PolicyDto>('PUT', `/api/v1/policies/${seg(id)}`, body);
}
export async function revokePolicy(id: string): Promise<void> {
	await requestVoid('DELETE', `/api/v1/policies/${seg(id)}`);
}
export async function listPolicyBindings(id: string): Promise<PolicyBindingDto[]> {
	return (
		await requestJson<{ bindings: PolicyBindingDto[] }>(
			'GET',
			`/api/v1/policies/${seg(id)}/bindings`
		)
	).bindings;
}
export async function bindPolicy(
	id: string,
	body: { principal_kind: string; principal_id?: string | null; external_name?: string | null }
): Promise<PolicyBindingDto> {
	return requestJson<PolicyBindingDto>('POST', `/api/v1/policies/${seg(id)}/bindings`, body);
}
export async function unbindPolicy(id: string, bindingId: string): Promise<void> {
	await requestVoid('DELETE', `/api/v1/policies/${seg(id)}/bindings/${seg(bindingId)}`);
}
export async function evaluatePolicy(body: EvaluatePolicyRequestDto): Promise<AccessDecisionDto> {
	return requestJson<AccessDecisionDto>('POST', '/api/v1/policies/evaluate', body);
}

// ---------------------------------------------------------------------------
// Remote backends / mounts, KDBX transfer, wrapped responses
// ---------------------------------------------------------------------------

export type BackendDto = {
	name: string;
	kind?: string;
	allow_writes?: boolean;
	[key: string]: unknown;
};
export async function listBackends(): Promise<BackendDto[]> {
	return (await requestJson<{ backends: BackendDto[] }>('GET', '/api/v1/backends')).backends;
}
export async function listRemoteItems(
	name: string,
	query: string | { prefix?: string; kind?: string; limit?: number } = ''
): Promise<unknown[]> {
	const params = new URLSearchParams();
	if (typeof query === 'string') {
		if (query) params.set('prefix', query);
	} else {
		if (query.prefix) params.set('prefix', query.prefix);
		if (query.kind) params.set('kind', query.kind);
		if (query.limit !== undefined) params.set('limit', String(query.limit));
	}
	const qs = params.toString();
	return (
		await requestJson<{ items: unknown[] }>(
			'GET',
			`/api/v1/backends/${seg(name)}/items${qs ? `?${qs}` : ''}`
		)
	).items;
}
/** Remote reveal returns `{ value }` text; wrap it in a buffer before display. */
export async function getRemoteItem(name: string, path: string): Promise<unknown> {
	return requestJson('GET', `/api/v1/${remoteItemRoute(name, path)}`);
}
export async function revealRemoteItem(
	name: string,
	path: string
): Promise<{ value: SecretBuffer }> {
	const dto = await requestJson<{ value: string }>(
		'POST',
		`/api/v1/${remoteItemRoute(name, path)}/reveal`,
		undefined,
		{ noStore: true }
	);
	const value = SecretBuffer.fromUtf8(dto.value);
	dto.value = '';
	return { value };
}
export async function writeRemoteItem(name: string, path: string, body: unknown): Promise<void> {
	await requestVoid('PUT', `/api/v1/${remoteItemRoute(name, path)}`, body);
}
export async function deleteRemoteItem(name: string, path: string): Promise<void> {
	await requestVoid('DELETE', `/api/v1/${remoteItemRoute(name, path)}`);
}
export async function uploadRemoteKdbx(name: string, body: unknown): Promise<unknown> {
	return requestJson('POST', `/api/v1/backends/${seg(name)}/kdbx`, body);
}

export type KdbxUploadDto = {
	/** Base64 KDBX ciphertext (`WireSecretText` on the wire). */
	bytes: string | Uint8Array | SecretBuffer;
	/** Master password. */
	password: string | SecretBuffer;
	/** Optional base64 key file. */
	keyfile?: string | SecretBuffer;
};

export type KdbxImportRequestDto = KdbxUploadDto & {
	vault_id: string;
};

function toKdbxUploadWire(upload: KdbxUploadDto): Record<string, unknown> {
	const wire: Record<string, unknown> = {
		bytes: encodeWireSecretText(upload.bytes),
		password: encodeWireSecretText(upload.password)
	};
	if (upload.keyfile !== undefined) wire.keyfile = encodeWireSecretText(upload.keyfile);
	return wire;
}

export async function importKdbx(body: KdbxImportRequestDto): Promise<{ imported: number }> {
	return requestJson<{ imported: number }>('POST', '/api/v1/kdbx/import', {
		vault_id: body.vault_id,
		...toKdbxUploadWire(body)
	});
}

export type KdbxExportRequestDto = {
	vault_id: string;
	password: string | SecretBuffer;
};

export async function exportKdbx(body: KdbxExportRequestDto): Promise<Blob> {
	const response = await request(
		'POST',
		'/api/v1/kdbx/export',
		{ vault_id: body.vault_id, password: encodeWireSecretText(body.password) },
		{ noStore: true, timeoutMs: 60_000 }
	);
	return response.blob();
}

/** Wire create-wrap response; `token` is a one-time `vgw_` bearer token. */
export type WrappedCreatedDto = {
	token: string;
	wrap_id: string;
	expires_at: string;
	ttl_secs: number;
};

/** Buffered wrap creation result: wipe `token` after handing it to the recipient. */
export type CreatedWrap = Omit<WrappedCreatedDto, 'token'> & { token: SecretBuffer };

export async function createWrap(payload: unknown, ttlSecs?: number): Promise<CreatedWrap> {
	const body: Record<string, unknown> = { payload };
	if (ttlSecs !== undefined) body.ttl_secs = ttlSecs;
	const dto = await requestJson<WrappedCreatedDto>('POST', '/api/v1/wrap', body, {
		noStore: true
	});
	const token = SecretBuffer.fromUtf8(dto.token);
	dto.token = '';
	return { ...dto, token };
}

export type UnwrappedWrapDto = {
	payload: unknown;
	created_at: string;
	expires_at: string;
};

export async function unwrapWrap(token: string | SecretBuffer): Promise<UnwrappedWrapDto> {
	return requestJson<UnwrappedWrapDto>(
		'POST',
		'/api/v1/unwrap',
		{ token: encodeWireSecretText(token) },
		{ noStore: true }
	);
}

export type WrapLookupDto = {
	wrap_id: string;
	created_at: string;
	expires_at: string;
	consumed: boolean;
};

export async function lookupWrap(token: string | SecretBuffer): Promise<WrapLookupDto> {
	return requestJson<WrapLookupDto>(
		'POST',
		'/api/v1/wrap/lookup',
		{ token: encodeWireSecretText(token) },
		{ noStore: true }
	);
}

// ---------------------------------------------------------------------------
// Generic workflow / operational helpers (PKI, SSH CA, JIT, agent, MFA)
// ---------------------------------------------------------------------------

export type WorkflowRecord = Record<string, unknown>;
/** Same-origin, CSRF-protected operations, including empty successful responses. */
export async function workflowRequest<T = WorkflowRecord>(
	path: string,
	method: HttpMethod = 'GET',
	body?: unknown
): Promise<T> {
	const response = await request(method, `/api/v1/${path.replace(/^\/+/, '')}`, body);
	if (response.status === 204) return undefined as T;
	const text = await response.text();
	return (text ? JSON.parse(text) : undefined) as T;
}
export async function workflowDownload(path: string): Promise<Blob> {
	return (await request('GET', `/api/v1/${path}`)).blob();
}

/** Typed JSON access for the PKI/JIT module-local wire records. */
export async function pkiRequest<T>(
	path: string,
	method: 'GET' | 'POST' = 'GET',
	body?: unknown
): Promise<T> {
	return requestJson<T>(method, `/api/v1/${path.replace(/^\/+/, '')}`, body);
}
export const listPkiCas = async () => (await pkiRequest<{ cas: WorkflowRecord[] }>('pki/cas')).cas;
export const createPkiCa = (body: unknown) => pkiRequest<unknown>('pki/cas', 'POST', body);
export const listPkiRoles = async (caId: string) =>
	(await pkiRequest<{ roles: WorkflowRecord[] }>(`pki/cas/${seg(caId)}/roles`)).roles;
export const createPkiRole = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${seg(caId)}/roles`, 'POST', body);
export const issuePkiCertificate = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${seg(caId)}/issue`, 'POST', body);
export const signPkiCsr = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${seg(caId)}/sign-csr`, 'POST', body);
export const listPkiCertificates = async (caId: string) =>
	(await pkiRequest<{ certs: WorkflowRecord[] }>(`pki/cas/${seg(caId)}/certs`)).certs;
export const revokePkiCertificate = (
	caId: string,
	serial: string,
	body: { reason?: number } = {}
) => workflowRequest(`pki/certs/${seg(serial)}/revoke?ca_id=${seg(caId)}`, 'POST', body);
export const pkiCertificateStatus = (caId: string, serial: string) =>
	pkiRequest<WorkflowRecord>(`pki/certs/${seg(serial)}/status?ca_id=${seg(caId)}`);
export const downloadPkiCrl = (caId: string, format: 'pem' | 'der' = 'der') =>
	workflowDownload(`pki/cas/${seg(caId)}/crl?format=${format}`);
export const listSshCas = async () =>
	(await pkiRequest<{ cas: WorkflowRecord[] }>('ssh-ca/cas')).cas;
export const createSshCa = (body: unknown) => pkiRequest<unknown>('ssh-ca/cas', 'POST', body);
export const listSshRoles = async (caId: string) =>
	(await pkiRequest<{ roles: WorkflowRecord[] }>(`ssh-ca/cas/${seg(caId)}/roles`)).roles;
export const createSshRole = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`ssh-ca/cas/${seg(caId)}/roles`, 'POST', body);
export const signSshCertificate = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`ssh-ca/cas/${seg(caId)}/sign`, 'POST', body);
export const listSshCertificates = async (caId: string) =>
	(await pkiRequest<{ certs: WorkflowRecord[] }>(`ssh-ca/cas/${seg(caId)}/certs`)).certs;
export const revokeSshCertificate = (caId: string, serial: string) =>
	workflowRequest(`ssh-ca/certs/${seg(serial)}/revoke?ca_id=${seg(caId)}`, 'POST', {});
export const sshCertificateStatus = (caId: string, serial: string) =>
	pkiRequest<WorkflowRecord>(`ssh-ca/certs/${seg(serial)}/status?ca_id=${seg(caId)}`);
export const downloadSshKrl = (caId: string) => workflowDownload(`ssh-ca/cas/${seg(caId)}/krl`);
export async function jitRequest<T>(
	path: string,
	method: 'GET' | 'POST' | 'DELETE' = 'GET',
	body?: unknown
): Promise<T> {
	if (method === 'DELETE') {
		await requestVoid(method, `/api/v1/${path.replace(/^\/+/, '')}`, body);
		return undefined as T;
	}
	return requestJson<T>(method, `/api/v1/${path.replace(/^\/+/, '')}`, body);
}
export const listJitTargets = () => jitRequest<unknown[]>('jit/targets');
export const createJitTarget = (body: unknown) => jitRequest<unknown>('jit/targets', 'POST', body);
export const revokeJitTarget = (id: string) => jitRequest<void>(`jit/targets/${seg(id)}`, 'DELETE');
export const createJitRequest = (targetId: string, body: unknown) =>
	jitRequest<unknown>(`jit/targets/${seg(targetId)}/requests`, 'POST', body);
export const listJitRequests = () => jitRequest<unknown[]>('jit/requests');
export const approveJitRequest = (id: string, body?: unknown) =>
	jitRequest<unknown>(`jit/requests/${seg(id)}/approve`, 'POST', body);
export const denyJitRequest = (id: string, body?: unknown) =>
	jitRequest<unknown>(`jit/requests/${seg(id)}/deny`, 'POST', body);
export const issueJitAccess = (targetId: string, body: unknown = {}) =>
	jitRequest<unknown>(`jit/targets/${seg(targetId)}/issue`, 'POST', body);
export const listJitLeases = () => jitRequest<unknown[]>('jit/leases');
export const revokeJitLease = (id: string) => jitRequest<void>(`jit/leases/${seg(id)}`, 'DELETE');
export async function rotateKek(body: unknown): Promise<unknown> {
	return requestJson('POST', '/api/v1/system/rotate-kek', body);
}
export async function quorumAction(
	action: 'init' | 'share' | 'reset',
	body?: unknown
): Promise<unknown> {
	return requestJson('POST', `/api/v1/system/quorum/${action}`, body);
}
export async function mfaAction(
	action: 'enroll' | 'confirm' | 'recovery',
	body?: unknown
): Promise<unknown> {
	return requestJson('POST', `/api/v1/mfa/${action}`, body);
}
export async function listPasskeys(): Promise<unknown[]> {
	return (await requestJson<{ passkeys: unknown[] }>('GET', '/api/v1/passkeys')).passkeys;
}
export async function beginPasskeyRegistration(body: { label: string }): Promise<unknown> {
	return requestJson('POST', '/api/v1/passkeys/register/begin', body);
}
export async function agentPolicyRequest<T>(
	vaultId: string,
	body?: unknown,
	method: 'GET' | 'POST' | 'DELETE' = 'GET',
	policyId?: string
): Promise<T> {
	const base = `/api/v1/vaults/${seg(vaultId)}/agent-policies`;
	if (method === 'DELETE') {
		if (!policyId?.trim()) throw new Error('Agent policy id is required to delete a policy.');
		await requestVoid(method, `${base}/${seg(policyId)}`);
		return undefined as T;
	}
	return requestJson<T>(method, base, body);
}
export async function agentTokenRequest<T>(
	vaultId: string,
	body?: unknown,
	method: 'GET' | 'POST' | 'DELETE' = 'GET',
	tokenId?: string
): Promise<T> {
	const base = `/api/v1/vaults/${seg(vaultId)}/agent-tokens`;
	if (method === 'DELETE') {
		if (!tokenId?.trim()) throw new Error('Agent token id is required to delete a token.');
		await requestVoid(method, `${base}/${seg(tokenId)}`);
		return undefined as T;
	}
	return requestJson<T>(method, base, body);
}

// Re-exported for callers that decode base64 attachment / value payloads.
export { decodeBase64ToBytes };
