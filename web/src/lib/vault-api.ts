/**
 * Typed HTTP client for all `/api/v1/**` routes served by `vaelguard-server`.
 *
 * All calls use `credentials: 'same-origin'` and send `x-csrf-token` on
 * unsafe HTTP methods (`POST`, `PUT`, `DELETE`, `PATCH`). Error handling
 * surfaces closed backend error codes (including `503 vault_locked`) without
 * echoing raw secrets or internal server paths.
 */

import { CSRF_HEADER, ContractError, ensureCsrfToken } from './api';
import { buildSearchQuery } from './search-helpers';
import { remoteItemRoute } from './workflow';
export { buildSearchQuery } from './search-helpers';

// ---------------------------------------------------------------------------
// Domain & Wire DTO Types (aligned with crates/core/src/api.rs & types.rs)
// ---------------------------------------------------------------------------

export type DbModeDto = 'shared' | 'separate';
export type ActorKind = 'user' | 'service_account' | 'system' | 'anonymous';
export type AuthChannelKind = 'session' | 'api_key';

export type VaultKind = 'personal' | 'shared' | 'service';
export type VaultOwnerKind = 'tenant' | 'user' | 'service_account';
export type EncryptionMode = 'server_sealed' | 'client_e2ee_double';
export type VaultSecretKind = 'secret' | 'login' | 'key' | 'certificate' | 'note';

export type KeyUsage = 'ssh' | 'tls' | 'signing' | 'symmetric' | 'age' | 'pgp';
export type KeyKind =
	| 'rsa2048'
	| 'rsa3072'
	| 'rsa4096'
	| 'ec_p256'
	| 'ec_p384'
	| 'ec_p521'
	| 'ed25519'
	| 'x25519'
	| 'symmetric128'
	| 'symmetric192'
	| 'symmetric256';
export type KeyVisibility = 'public' | 'private';
export type CertEncoding = 'pem' | 'der' | 'openssh_cert';
export type SshKeyAlgDto = 'ed25519' | 'ecdsa_nist_p256' | 'rsa';
export type SecretLinkKind =
	'cert_key' | 'login_ssh_key' | 'rotates_with' | 'passphrase' | 'login_passkey';

export type GrantScopeKind = 'vault' | 'folder' | 'item';
export type GrantPrincipalKind = 'user' | 'group' | 'service_account';
export type GrantEffect = 'allow' | 'deny';
export type AuditOutcome = 'ok' | 'denied' | 'error';

export const API_KEY_SCOPES = [
	'vault:read',
	'vault:reveal',
	'vault:write',
	'vault:delete',
	'vault:admin',
	'audit:read',
	'keys:manage',
	'*'
] as const;

export const VAULT_CAPABILITIES = [
	'vault:read_meta',
	'vault:read_secret',
	'vault:unwrap_dek',
	'vault:write',
	'vault:delete',
	'vault:purge',
	'vault:grant',
	'vault:rotate',
	'vault:ssh_sign'
] as const;

export type VaultCapability = (typeof VAULT_CAPABILITIES)[number];

export type SystemStatusDto = {
	locked: boolean;
	kek_id: string | null;
	db_mode: DbModeDto;
};

export type UnlockRequestDto =
	{ passphrase: string; kek_id?: string } | { kek_hex: string; kek_id?: string };

export type MeResponseDto = {
	auth_source?: string;
	tenant_id: string;
	user_id: string;
	email?: string | null;
	principal_kind: ActorKind;
	roles: string[];
	group_ids: string[];
	token_id: string | null;
	is_admin: boolean;
	channel: AuthChannelKind;
};

export type ApiKeyMetaDto = {
	id: string;
	tenant_id: string;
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

export type CreateApiKeyResponseDto = {
	api_key: ApiKeyMetaDto;
	key: string;
};

export type RoleDto = {
	id: string;
	name: string;
};

export type MemberDto = {
	membership_id: string;
	user_id: string;
	email: string;
	status: string;
	roles: string[];
};

export type VaultDto = {
	id: string;
	tenant_id: string;
	vault_kind: VaultKind;
	owner_kind: VaultOwnerKind;
	owner_id: string;
	slug: string;
	name: string;
	description: string | null;
	encryption_mode: EncryptionMode;
	current_dek_id: string;
	current_dek_epoch: number;
	outer_dek_id: string | null;
	outer_dek_epoch: number | null;
	rekey_required: boolean;
	sync_seq: number;
	min_sync_seq: number;
	created_at: string;
	updated_at: string;
	row_version: number;
};

export type CreateVaultRequestDto = {
	slug: string;
	name: string;
	description?: string;
	vault_kind?: VaultKind;
	owner_kind?: VaultOwnerKind;
	encryption_mode?: EncryptionMode;
};

export type FolderDto = {
	id: string;
	vault_id: string;
	parent_id: string | null;
	name: string | null;
	icon: string | null;
	notes: string | null;
	dek_epoch: number;
	created_at: string;
	updated_at: string;
	deleted_at: string | null;
	row_version: number;
};

export type UpdateFolderCascadeItemDto = {
	secret_id: string;
	new_path: string;
	inner_metadata_cipher: string;
	expected_row_version: number;
};

export type UpdateFolderRequestDto = {
	expected_row_version: number;
	parent_id?: string | null;
	name?: string;
	icon?: string;
	notes?: string;
	inner_label_cipher?: string;
	descendant_items?: UpdateFolderCascadeItemDto[];
};

export type KeyMetaDto = {
	key_usage: KeyUsage;
	key_kind?: KeyKind;
	visibility: KeyVisibility;
	algorithm: string;
	fingerprint: string;
	public_blob?: string;
	comment?: string;
	revoked_at?: string;
	row_version: number;
};

export type KeyMetaInputDto = {
	key_usage: KeyUsage;
	key_kind?: KeyKind;
	visibility: KeyVisibility;
	algorithm: string;
	fingerprint: string;
	public_blob?: string;
	comment?: string;
};

export type CertMetaDto = {
	encoding: CertEncoding;
	fingerprint: string;
	subject: string;
	issuer: string;
	serial: string;
	not_before: string;
	not_after: string;
};

export type CertMetaInputDto = {
	encoding?: CertEncoding;
	fingerprint?: string;
	subject: string;
	issuer: string;
	serial: string;
	not_before: string;
	not_after: string;
};

export type SecretLinkDto = {
	link_kind: SecretLinkKind;
	source_id: string;
	source_kind: VaultSecretKind;
	target_id: string;
	target_kind: VaultSecretKind;
	created_at: string;
};

export type CreateSecretLinkRequestDto = {
	link_kind: SecretLinkKind;
	source_id: string;
	source_kind: VaultSecretKind;
	target_id: string;
	target_kind: VaultSecretKind;
};

export type SecretSummaryDto = {
	id: string;
	vault_id: string;
	folder_id: string | null;
	secret_kind: VaultSecretKind;
	path: string;
	title: string | null;
	tags: string[];
	summary?: string;
	current_version_id: string | null;
	current_version_num: number;
	dek_epoch: number;
	disabled: boolean;
	expires_at: string | null;
	deleted_at: string | null;
	created_at: string;
	updated_at: string;
	row_version: number;
	key_usage?: KeyUsage;
	key_kind?: KeyKind;
};

export type SecretDetailDto = {
	secret: SecretSummaryDto;
	field_manifest?: string[];
	key_meta?: KeyMetaDto;
	cert_meta?: CertMetaDto;
	links: SecretLinkDto[];
};

export type SecretVersionMetaDto = {
	id: string;
	secret_id: string;
	version_num: number;
	dek_id: string;
	dek_epoch: number;
	field_manifest: string[] | null;
	created_at: string;
};

export type SecretFieldDto = {
	name: string;
	value: string;
};

export type SecretPayloadDto =
	| {
			mode: 'opaque';
			value: string;
			urls?: string[];
			notes?: string;
			custom_fields?: CustomFieldDto[];
	  }
	| {
			mode: 'kv_fields';
			fields: SecretFieldDto[];
			urls?: string[];
			notes?: string;
			custom_fields?: CustomFieldDto[];
	  };

export type TotpAlgDto = 'sha1' | 'sha256' | 'sha512';

export type TotpConfigDto = {
	alg: TotpAlgDto;
	digits: number;
	period_secs: number;
	secret: string;
};

export type HotpConfigDto = {
	alg: TotpAlgDto;
	digits: number;
	counter: number;
	secret: string;
};

export type CustomFieldDto = {
	name: string;
	kind: 'text' | 'hidden';
	value: string;
};

export type LoginPayloadDto = {
	username: string;
	password: string;
	totp?: TotpConfigDto;
	hotp?: HotpConfigDto;
	urls: string[];
	recovery_codes: string[];
	custom_fields: CustomFieldDto[];
	notes: string;
};

export type CertificatePayloadDto = {
	encoding: CertEncoding;
	leaf: string;
	chain: string[];
};

export type SshPrivateKeyDto =
	| { alg: 'ed25519'; seed: string }
	| { alg: 'ecdsa_nist_p256'; scalar: string }
	| { alg: 'rsa'; e_be: string; p_be: string; q_be: string };

export type KeyFormatDto =
	| { format: 'generic_raw'; bytes: string }
	| {
			format: 'ssh_parsed';
			alg: SshKeyAlgDto;
			pub_blob: string;
			comment: string;
			private?: SshPrivateKeyDto;
	  }
	| {
			format: 'unified';
			key_kind: KeyKind;
			public_key?: string;
			private_key?: string;
			comment: string;
	  };

export type KeyPayloadDto = {
	key_usage: KeyUsage;
	visibility: KeyVisibility;
	algorithm: string;
	body: KeyFormatDto;
};

export type NotePayloadDto = {
	body: string;
	tags: string[];
	custom_fields: CustomFieldDto[];
};

export type VaultPayloadDto =
	| ({ kind: 'secret' } & SecretPayloadDto)
	| ({ kind: 'login' } & LoginPayloadDto)
	| ({ kind: 'certificate' } & CertificatePayloadDto)
	| ({ kind: 'key' } & KeyPayloadDto)
	| ({ kind: 'note' } & NotePayloadDto);

export type CreateTypedSecretRequestDto = {
	path: string;
	folder_id?: string;
	title?: string;
	tags?: string[];
	summary?: string;
	disabled?: boolean;
	expires_at?: string;
	payload: VaultPayloadDto;
	key_meta?: KeyMetaInputDto;
	cert_meta?: CertMetaInputDto;
};

export type UpdateSecretRequestDto = {
	expected_row_version: number;
	path: string;
	folder_id?: string;
	title?: string;
	tags?: string[];
	summary?: string;
	payload: VaultPayloadDto;
	key_meta?: KeyMetaInputDto;
	cert_meta?: CertMetaInputDto;
};

export type RevealSecretResponseDto =
	| {
			encryption_mode: 'server_sealed';
			secret_id: string;
			version_id: string;
			version_num: number;
			payload: VaultPayloadDto;
	  }
	| {
			encryption_mode: 'client_e2ee_double';
			secret_id: string;
			version_id: string;
			version_num: number;
			secret_kind: VaultSecretKind;
			dek_id: string;
			dek_epoch: number;
			inner_ciphertext: string;
	  };

export type SyncSeqResponseDto = {
	sync_seq: number;
};

export type GrantDto = {
	id: string;
	vault_id: string;
	scope_kind: GrantScopeKind;
	folder_id: string | null;
	secret_id: string | null;
	principal_kind: GrantPrincipalKind;
	principal_id: string;
	effect: GrantEffect;
	permissions: VaultCapability[];
	expires_at: string | null;
	created_at: string;
	revoked_at: string | null;
};

export type CreateGrantRequestDto = {
	scope_kind: GrantScopeKind;
	folder_id?: string;
	secret_id?: string;
	principal_kind: GrantPrincipalKind;
	principal_id: string;
	effect: GrantEffect;
	permissions: VaultCapability[];
	expires_at?: string;
};

export type AuditEntryDto = {
	id: string;
	chain_seq: number;
	tenant_id: string | null;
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

// ---------------------------------------------------------------------------
// Error & Fetch Plumbing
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

const ERROR_MESSAGES: Record<string, string> = {
	vault_locked: 'Vault is locked. An administrator must unlock the server before accessing vaults.',
	unauthorized: 'Your session has expired. Please sign in again.',
	forbidden: 'You do not have permission to perform this action.',
	csrf_unavailable: 'Session protection is unavailable. Refresh the page before retrying.',
	insufficient_scope: 'Your session or API key lacks the required scope.',
	not_found: 'The requested vault or secret was not found.',
	conflict: 'The secret changed concurrently (row version conflict). Refresh and try again.',
	key_revoked: 'This key has been revoked and its private material can no longer be revealed.',
	invalid_unlock_key: 'The passphrase or KEK did not match existing vault key slots.',
	invalid_kek_hex: 'KEK must be exactly 64 hexadecimal characters (32 bytes).',
	invalid_passphrase: 'Passphrase could not be used for KEK derivation.',
	provide_kek_hex_or_passphrase: 'Provide either a passphrase or a 64-hex KEK.',
	invalid_slug: 'Vault slug must be 1–64 lowercase letters, digits, or hyphens.',
	invalid_path: 'Path must be 1–1024 characters without leading/trailing slashes, ?, or #.',
	invalid_payload: 'Payload failed structural validation (check certificate/SSH key format).',
	invalid_cert_meta: 'Certificate metadata is invalid (check subject, issuer, serial, or dates).',
	invalid_key_meta: 'Key metadata is invalid (check algorithm, 64-hex fingerprint, or comment).',
	invalid_not_before: 'Certificate "not before" timestamp must be valid RFC3339.',
	invalid_not_after: 'Certificate "not after" timestamp must be valid RFC3339.',
	cannot_remove_last_owner: 'Cannot remove the last active owner from the tenant.',
	cannot_revoke_self_deny: 'You cannot revoke an explicit deny grant targeting yourself.',
	empty_permissions: 'Select at least one capability for the grant.',
	invalid_scope: 'One or more requested API key scopes are invalid.',
	refused: 'The operation was refused by server policy.',
	invalid_input: 'One or more submitted fields are invalid or exceed allowed bounds.',
	policy_violation: 'The requested encryption mode or action violates tenant policy.',
	rekey_required: 'This vault requires DEK rotation before new writes are allowed.',
	invalid_query: 'The search or filter query is invalid.',
	invalid_version: 'The requested secret version number or identifier is invalid.',
	role_not_found: 'The specified role does not exist in this tenant.',
	invalid_expiry: 'The expiration timestamp must be a valid RFC3339 date/time.',
	inactive_membership: 'The target user does not have an active tenant membership.',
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
		const body: unknown = await response.json();
		if (isRecord(body) && typeof body.error === 'string' && /^[a-z0-9_]{1,64}$/.test(body.error)) {
			return body.error;
		}
	} catch {
		// Ignore non-JSON error responses.
	}
	return null;
}

async function request(
	method: 'GET' | 'POST' | 'PUT' | 'DELETE',
	path: string,
	body?: unknown,
	consumeBody = false
): Promise<Response> {
	const headers: Record<string, string> = {
		accept: 'application/json'
	};
	if (method !== 'GET') {
		const token = await ensureCsrfToken();
		if (token === null) throw new VaultApiError(403, 'csrf_unavailable');
		headers[CSRF_HEADER] = token;
	}
	let serialized: string | undefined;
	if (body !== undefined) {
		headers['content-type'] = 'application/json';
		serialized = JSON.stringify(body);
		if (consumeBody && isRecord(body)) {
			for (const key of Object.keys(body)) delete body[key];
		}
	}

	const pending = fetch(path, {
		method,
		credentials: 'same-origin',
		headers,
		body: serialized,
		redirect: 'error',
		signal: AbortSignal.timeout(10_000)
	});
	// Drop the explicit plaintext reference; fetch owns its request-body copy.
	// eslint-disable-next-line no-useless-assignment
	serialized = undefined;
	const response = await pending;
	if (!response.ok) {
		const code = await readErrorCode(response);
		throw new VaultApiError(response.status, code);
	}
	return response;
}

async function requestJson<T>(
	method: 'GET' | 'POST' | 'PUT' | 'DELETE',
	path: string,
	body?: unknown
): Promise<T> {
	const response = await request(method, path, body);
	try {
		return (await response.json()) as T;
	} catch {
		throw new ContractError();
	}
}

export function resourcePrefixForKind(kind: VaultSecretKind): string {
	switch (kind) {
		case 'secret':
			return 'secrets';
		case 'certificate':
			return 'certs';
		case 'key':
			return 'keys';
		case 'login':
			return 'logins';
		case 'note':
			return 'notes';
	}
}

// ---------------------------------------------------------------------------
// Identity, API Keys, Roles, Members
// ---------------------------------------------------------------------------

export async function getMe(): Promise<MeResponseDto> {
	return requestJson<MeResponseDto>('GET', '/api/v1/me');
}

export async function listApiKeys(): Promise<ApiKeyMetaDto[]> {
	const res = await requestJson<{ api_keys: ApiKeyMetaDto[] }>('GET', '/api/v1/api-keys');
	return res.api_keys;
}

export async function createApiKey(req: CreateApiKeyRequestDto): Promise<CreateApiKeyResponseDto> {
	return requestJson<CreateApiKeyResponseDto>('POST', '/api/v1/api-keys', req);
}

export async function revokeApiKey(id: string): Promise<void> {
	await request('DELETE', `/api/v1/api-keys/${encodeURIComponent(id)}`);
}

export async function listRoles(): Promise<RoleDto[]> {
	const res = await requestJson<{ roles: RoleDto[] }>('GET', '/api/v1/roles');
	return res.roles;
}

export async function listMembers(): Promise<MemberDto[]> {
	const res = await requestJson<{ members: MemberDto[] }>('GET', '/api/v1/members');
	return res.members;
}

export async function assignMemberRole(userId: string, role: string): Promise<void> {
	await request('POST', `/api/v1/members/${encodeURIComponent(userId)}/roles`, { role });
}

export async function removeMemberRole(userId: string, role: string): Promise<void> {
	await request(
		'DELETE',
		`/api/v1/members/${encodeURIComponent(userId)}/roles/${encodeURIComponent(role)}`
	);
}

// ---------------------------------------------------------------------------
// System Lock / Unlock
// ---------------------------------------------------------------------------

export async function getSystemStatus(): Promise<SystemStatusDto> {
	return requestJson<SystemStatusDto>('GET', '/api/v1/system/status');
}

export async function unlockSystem(req: UnlockRequestDto): Promise<SystemStatusDto> {
	return requestJson<SystemStatusDto>('POST', '/api/v1/system/unlock', req);
}

export async function lockSystem(): Promise<SystemStatusDto> {
	return requestJson<SystemStatusDto>('POST', '/api/v1/system/lock');
}

// ---------------------------------------------------------------------------
// Vaults & Folders
// ---------------------------------------------------------------------------

export async function listVaults(): Promise<VaultDto[]> {
	const res = await requestJson<{ vaults: VaultDto[] }>('GET', '/api/v1/vaults');
	return res.vaults;
}

export async function createVault(req: CreateVaultRequestDto): Promise<VaultDto> {
	return requestJson<VaultDto>('POST', '/api/v1/vaults', req);
}

export async function deleteVault(vaultId: string, expectedRowVersion: number): Promise<void> {
	await request(
		'DELETE',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}?expected_row_version=${expectedRowVersion}`
	);
}

export async function listFolders(vaultId: string): Promise<FolderDto[]> {
	const res = await requestJson<{ folders: FolderDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/folders`
	);
	return res.folders;
}

export async function updateFolder(
	vaultId: string,
	folderId: string,
	req: UpdateFolderRequestDto
): Promise<FolderDto> {
	return requestJson<FolderDto>(
		'PUT',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/folders/${encodeURIComponent(folderId)}`,
		req
	);
}

// ---------------------------------------------------------------------------
// Generic Cross-Kind List & Typed Secret Resources
// ---------------------------------------------------------------------------

function buildListQuery(opts?: {
	kind?: VaultSecretKind;
	q?: string;
	include_deleted?: boolean;
}): string {
	const params = new URLSearchParams();
	if (opts?.kind) params.set('kind', opts.kind);
	if (opts?.q && opts.q.trim() !== '') params.set('q', opts.q.trim());
	if (opts?.include_deleted) params.set('include_deleted', 'true');
	const qs = params.toString();
	return qs ? `?${qs}` : '';
}

export async function listAllItems(
	vaultId: string,
	opts?: { kind?: VaultSecretKind; q?: string; include_deleted?: boolean }
): Promise<SecretSummaryDto[]> {
	const qs = buildListQuery(opts);
	const res = await requestJson<{ items: SecretSummaryDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/items${qs}`
	);
	return res.items;
}

export async function listTypedSecrets(
	vaultId: string,
	kind: VaultSecretKind,
	opts?: { q?: string; include_deleted?: boolean }
): Promise<SecretSummaryDto[]> {
	const prefix = resourcePrefixForKind(kind);
	const qs = buildListQuery({ q: opts?.q, include_deleted: opts?.include_deleted });
	const res = await requestJson<{ items: SecretSummaryDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}${qs}`
	);
	return res.items;
}

export async function createTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	req: CreateTypedSecretRequestDto
): Promise<SecretSummaryDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<SecretSummaryDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}`,
		req
	);
}

export async function getTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string
): Promise<SecretDetailDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<SecretDetailDto>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}`
	);
}

export async function updateTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	req: UpdateSecretRequestDto
): Promise<SecretSummaryDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<SecretSummaryDto>(
		'PUT',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}`,
		req
	);
}

export async function deleteTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	expectedRowVersion: number,
	purge = false
): Promise<SyncSeqResponseDto> {
	const prefix = resourcePrefixForKind(kind);
	const purgeParam = purge ? '&purge=true' : '';
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}?expected_row_version=${expectedRowVersion}${purgeParam}`
	);
}

export async function restoreTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	expectedRowVersion: number
): Promise<SyncSeqResponseDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}/restore`,
		{ expected_row_version: expectedRowVersion }
	);
}

export async function revealTypedSecret(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	versionNum?: number
): Promise<RevealSecretResponseDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<RevealSecretResponseDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}/reveal`,
		versionNum !== undefined ? { version_num: versionNum } : {}
	);
}

export async function listTypedSecretVersions(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string
): Promise<SecretVersionMetaDto[]> {
	const prefix = resourcePrefixForKind(kind);
	const res = await requestJson<{ versions: SecretVersionMetaDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}/versions`
	);
	return res.versions;
}

export async function revealTypedSecretVersion(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	version: number | string
): Promise<RevealSecretResponseDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<RevealSecretResponseDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}/${encodeURIComponent(String(version))}/reveal`
	);
}

export async function restoreTypedSecretVersion(
	vaultId: string,
	kind: VaultSecretKind,
	nameOrId: string,
	version: number | string,
	expectedRowVersion?: number
): Promise<SecretSummaryDto> {
	const prefix = resourcePrefixForKind(kind);
	return requestJson<SecretSummaryDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/${prefix}/${encodeURIComponent(nameOrId)}/${encodeURIComponent(String(version))}/restore`,
		expectedRowVersion !== undefined ? { expected_row_version: expectedRowVersion } : undefined
	);
}

export async function revokeKey(
	vaultId: string,
	nameOrId: string,
	expectedKeyRowVersion: number
): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/keys/${encodeURIComponent(nameOrId)}/revoke`,
		{ expected_row_version: expectedKeyRowVersion }
	);
}

// ---------------------------------------------------------------------------
// Links, Grants, Audit
// ---------------------------------------------------------------------------

export async function listLinks(vaultId: string, secretId?: string): Promise<SecretLinkDto[]> {
	const qs = secretId ? `?secret_id=${encodeURIComponent(secretId)}` : '';
	const res = await requestJson<{ links: SecretLinkDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/links${qs}`
	);
	return res.links;
}

export async function createLink(
	vaultId: string,
	req: CreateSecretLinkRequestDto
): Promise<SecretLinkDto> {
	return requestJson<SecretLinkDto>(
		'POST',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/links`,
		req
	);
}

export async function deleteLink(
	vaultId: string,
	link: Pick<SecretLinkDto, 'link_kind' | 'source_id' | 'target_id'>
): Promise<SyncSeqResponseDto> {
	const composite = `${link.link_kind}:${link.source_id}:${link.target_id}`;
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/links/${encodeURIComponent(composite)}`
	);
}

export async function listGrants(vaultId: string): Promise<GrantDto[]> {
	const res = await requestJson<{ grants: GrantDto[] }>(
		'GET',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/grants`
	);
	return res.grants;
}

export async function createGrant(vaultId: string, req: CreateGrantRequestDto): Promise<GrantDto> {
	return requestJson<GrantDto>('POST', `/api/v1/vaults/${encodeURIComponent(vaultId)}/grants`, req);
}

export async function deleteGrant(vaultId: string, grantId: string): Promise<SyncSeqResponseDto> {
	return requestJson<SyncSeqResponseDto>(
		'DELETE',
		`/api/v1/vaults/${encodeURIComponent(vaultId)}/grants/${encodeURIComponent(grantId)}`
	);
}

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
// Search, policies, remote stores, PKI, JIT and security controls
// ---------------------------------------------------------------------------

export type SearchHitDto = {
	source: string;
	source_id: string | null;
	source_name: string;
	kind: VaultSecretKind | 'passkey';
	id: string;
	path: string;
	title: string | null;
	tags: Array<{ key: string; value: string | null }>;
	expires_at: string | null;
	status: string;
	matched: string[];
	uri: string;
};
export type { SearchQueryDto } from './search-helpers';
import type { SearchQueryDto } from './search-helpers';
export async function searchItems(
	opts: SearchQueryDto = {}
): Promise<{ hits: SearchHitDto[]; incomplete: boolean }> {
	const qs = buildSearchQuery(opts);
	return requestJson('GET', `/api/v1/search${qs ? `?${qs}` : ''}`);
}

export type PolicyDocumentDto = {
	version: number;
	rules: Array<{
		effect: 'allow' | 'deny';
		targets: string[];
		entry_ids: string[];
		path_patterns: string[];
		kinds: string[];
		capabilities: string[];
	}>;
};
export type PolicyDto = {
	id: string;
	tenant_id: string;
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
	tenant_id: string;
	principal_kind: string;
	principal_id: string | null;
	external_name: string | null;
	created_at: string;
	revoked_at: string | null;
	row_version: number;
};
export { policyDocument } from './search-helpers';
export async function listPolicies(): Promise<PolicyDto[]> {
	return (await requestJson<{ policies: PolicyDto[] }>('GET', '/api/v1/policies')).policies;
}
export async function createPolicy(body: {
	name: string;
	description?: string | null;
	priority?: number;
	document: PolicyDocumentDto;
	bind_caller?: boolean;
}): Promise<PolicyDto> {
	return requestJson('POST', '/api/v1/policies', body);
}
export async function getPolicy(id: string): Promise<PolicyDto> {
	return requestJson('GET', `/api/v1/policies/${encodeURIComponent(id)}`);
}
export async function updatePolicy(
	id: string,
	body: {
		name: string;
		description?: string | null;
		priority?: number;
		document: PolicyDocumentDto;
		row_version: number;
	}
): Promise<PolicyDto> {
	return requestJson('PUT', `/api/v1/policies/${encodeURIComponent(id)}`, body);
}
export async function revokePolicy(id: string): Promise<void> {
	await request('DELETE', `/api/v1/policies/${encodeURIComponent(id)}`);
}
export async function listPolicyBindings(id: string): Promise<PolicyBindingDto[]> {
	return (
		await requestJson<{ bindings: PolicyBindingDto[] }>(
			'GET',
			`/api/v1/policies/${encodeURIComponent(id)}/bindings`
		)
	).bindings;
}
export async function bindPolicy(
	id: string,
	body: { principal_kind: string; principal_id?: string | null; external_name?: string | null }
): Promise<PolicyBindingDto> {
	return requestJson('POST', `/api/v1/policies/${encodeURIComponent(id)}/bindings`, body);
}
export async function unbindPolicy(id: string, bindingId: string): Promise<void> {
	await request(
		'DELETE',
		`/api/v1/policies/${encodeURIComponent(id)}/bindings/${encodeURIComponent(bindingId)}`
	);
}
export async function evaluatePolicy(body: {
	target: string;
	entry_id?: string | null;
	path?: string | null;
	kind: string;
	capability: string;
	principal?: unknown;
}): Promise<{ effect: string; reason: string; matched_policy_id?: string }> {
	return requestJson('POST', '/api/v1/policies/evaluate', body);
}

export type BackendDto = {
	name: string;
	kind?: string;
	allow_writes?: boolean;
	[key: string]: unknown;
};
export async function listBackends(): Promise<BackendDto[]> {
	return (await requestJson<{ backends: BackendDto[] }>('GET', '/api/v1/backends')).backends;
}
export async function listRemoteItems(name: string, query = ''): Promise<unknown[]> {
	return (
		await requestJson<{ items: unknown[] }>(
			'GET',
			`/api/v1/backends/${encodeURIComponent(name)}/items${query ? `?${new URLSearchParams({ prefix: query })}` : ''}`
		)
	).items;
}
export async function getRemoteItem(name: string, path: string): Promise<unknown> {
	return requestJson('GET', `/api/v1/${remoteItemRoute(name, path)}`);
}
export async function revealRemoteItem(name: string, path: string): Promise<unknown> {
	return requestJson('POST', `/api/v1/${remoteItemRoute(name, path)}/reveal`);
}
export async function writeRemoteItem(name: string, path: string, body: unknown): Promise<unknown> {
	return requestJson('PUT', `/api/v1/${remoteItemRoute(name, path)}`, body);
}
export async function deleteRemoteItem(name: string, path: string): Promise<void> {
	await request('DELETE', `/api/v1/${remoteItemRoute(name, path)}`);
}
export async function uploadRemoteKdbx(name: string, body: unknown): Promise<unknown> {
	return requestJson('POST', `/api/v1/backends/${encodeURIComponent(name)}/kdbx`, body);
}
export async function importKdbx(body: unknown): Promise<unknown> {
	return requestJson('POST', '/api/v1/kdbx/import', body);
}
export async function exportKdbx(body: unknown): Promise<Blob> {
	return (await request('POST', '/api/v1/kdbx/export', body, true)).blob();
}

export type WorkflowRecord = Record<string, unknown>;
/** Same-origin, CSRF-protected operations, including empty successful responses. */
export async function workflowRequest<T = WorkflowRecord>(
	path: string,
	method: 'GET' | 'POST' | 'PUT' | 'DELETE' = 'GET',
	body?: unknown
): Promise<T> {
	const response = await request(method, `/api/v1/${path.replace(/^\/+/, '')}`, body, true);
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
	(await pkiRequest<{ roles: WorkflowRecord[] }>(`pki/cas/${encodeURIComponent(caId)}/roles`))
		.roles;
export const createPkiRole = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${encodeURIComponent(caId)}/roles`, 'POST', body);
export const issuePkiCertificate = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${encodeURIComponent(caId)}/issue`, 'POST', body);
export const signPkiCsr = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`pki/cas/${encodeURIComponent(caId)}/sign-csr`, 'POST', body);
export const listPkiCertificates = async (caId: string) =>
	(await pkiRequest<{ certs: WorkflowRecord[] }>(`pki/cas/${encodeURIComponent(caId)}/certs`))
		.certs;
export const revokePkiCertificate = (
	caId: string,
	serial: string,
	body: { reason?: number } = {}
) =>
	workflowRequest(
		`pki/certs/${encodeURIComponent(serial)}/revoke?ca_id=${encodeURIComponent(caId)}`,
		'POST',
		body
	);
export const pkiCertificateStatus = (caId: string, serial: string) =>
	pkiRequest<WorkflowRecord>(
		`pki/certs/${encodeURIComponent(serial)}/status?ca_id=${encodeURIComponent(caId)}`
	);
export const downloadPkiCrl = (caId: string, format: 'pem' | 'der' = 'der') =>
	workflowDownload(`pki/cas/${encodeURIComponent(caId)}/crl?format=${format}`);
export const listSshCas = async () =>
	(await pkiRequest<{ cas: WorkflowRecord[] }>('ssh-ca/cas')).cas;
export const createSshCa = (body: unknown) => pkiRequest<unknown>('ssh-ca/cas', 'POST', body);
export const listSshRoles = async (caId: string) =>
	(await pkiRequest<{ roles: WorkflowRecord[] }>(`ssh-ca/cas/${encodeURIComponent(caId)}/roles`))
		.roles;
export const createSshRole = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`ssh-ca/cas/${encodeURIComponent(caId)}/roles`, 'POST', body);
export const signSshCertificate = (caId: string, body: unknown) =>
	pkiRequest<unknown>(`ssh-ca/cas/${encodeURIComponent(caId)}/sign`, 'POST', body);
export const listSshCertificates = async (caId: string) =>
	(await pkiRequest<{ certs: WorkflowRecord[] }>(`ssh-ca/cas/${encodeURIComponent(caId)}/certs`))
		.certs;
export const revokeSshCertificate = (caId: string, serial: string) =>
	workflowRequest(
		`ssh-ca/certs/${encodeURIComponent(serial)}/revoke?ca_id=${encodeURIComponent(caId)}`,
		'POST',
		{}
	);
export const sshCertificateStatus = (caId: string, serial: string) =>
	pkiRequest<WorkflowRecord>(
		`ssh-ca/certs/${encodeURIComponent(serial)}/status?ca_id=${encodeURIComponent(caId)}`
	);
export const downloadSshKrl = (caId: string) =>
	workflowDownload(`ssh-ca/cas/${encodeURIComponent(caId)}/krl`);
export async function jitRequest<T>(
	path: string,
	method: 'GET' | 'POST' | 'DELETE' = 'GET',
	body?: unknown
): Promise<T> {
	if (method === 'DELETE') {
		await request(method, `/api/v1/${path.replace(/^\/+/, '')}`);
		return undefined as T;
	}
	return requestJson<T>(method, `/api/v1/${path.replace(/^\/+/, '')}`, body);
}
export const listJitTargets = () => jitRequest<unknown[]>('jit/targets');
export const createJitTarget = (body: unknown) => jitRequest<unknown>('jit/targets', 'POST', body);
export const revokeJitTarget = (id: string) =>
	jitRequest<void>(`jit/targets/${encodeURIComponent(id)}`, 'DELETE');
export const createJitRequest = (targetId: string, body: unknown) =>
	jitRequest<unknown>(`jit/targets/${encodeURIComponent(targetId)}/requests`, 'POST', body);
export const listJitRequests = () => jitRequest<unknown[]>('jit/requests');
export const approveJitRequest = (id: string, body?: unknown) =>
	jitRequest<unknown>(`jit/requests/${encodeURIComponent(id)}/approve`, 'POST', body);
export const denyJitRequest = (id: string, body?: unknown) =>
	jitRequest<unknown>(`jit/requests/${encodeURIComponent(id)}/deny`, 'POST', body);
export const issueJitAccess = (targetId: string, body?: unknown) =>
	jitRequest<unknown>(`jit/targets/${encodeURIComponent(targetId)}/issue`, 'POST', body);
export const listJitLeases = () => jitRequest<unknown[]>('jit/leases');
export const revokeJitLease = (id: string) =>
	jitRequest<void>(`jit/leases/${encodeURIComponent(id)}`, 'DELETE');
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
	const base = `/api/v1/vaults/${encodeURIComponent(vaultId)}/agent-policies`;
	if (method === 'DELETE') {
		await request(method, `${base}/${encodeURIComponent(policyId ?? '')}`);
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
	const base = `/api/v1/vaults/${encodeURIComponent(vaultId)}/agent-tokens`;
	if (method === 'DELETE') {
		await request(method, `${base}/${encodeURIComponent(tokenId ?? '')}`);
		return undefined as T;
	}
	return requestJson<T>(method, base, body);
}
