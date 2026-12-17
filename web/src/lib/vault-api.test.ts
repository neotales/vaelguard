import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeBytesToBase64, encodeUtf8ToBase64, SecretBuffer } from './secret-buffer.ts';
import {
	ACCESS_CAPABILITIES,
	API_KEY_SCOPES,
	certKeyUiEnabled,
	classifyRevealFieldValueKind,
	createCert,
	createKey,
	createMemberShare,
	createSecret,
	decodeBase64Text,
	deleteSecret,
	describeVaultError,
	encodeWireSecretBytes,
	encodeWireSecretText,
	getCapabilities,
	revealSecret,
	revealSecretField,
	resolveVgUri,
	redeemMemberShare,
	setSecretTags,
	sshSignSecret,
	updateCert,
	updateKey,
	updateSecret,
	VaultApiError,
	VAULT_CAPABILITIES,
	wipeRevealedSecret,
	wrapCreatedMemberShare,
	wrapRevealedMemberShare,
	wrapRevealedSecret,
	wrapRevealedSecretField,
	type CapabilitiesDto,
	type TemplateDto
} from './vault-api.ts';

type RecordedCall = { url: string; init: RequestInit };
const calls: RecordedCall[] = [];
let handler: (url: string, init: RequestInit) => Response = () =>
	new Response(JSON.stringify({}), {
		status: 200,
		headers: { 'content-type': 'application/json' }
	});

(globalThis as unknown as { document: { cookie: string } }).document = {
	cookie: 'neotales.csrf=test-csrf-token'
};
globalThis.fetch = (input: RequestInfo | URL, init?: RequestInit) => {
	const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
	const recorded: RecordedCall = { url, init: init ?? {} };
	calls.push(recorded);
	return Promise.resolve(handler(recorded.url, recorded.init));
};

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { 'content-type': 'application/json' }
	});
}

function reset(next: (url: string, init: RequestInit) => Response): void {
	calls.length = 0;
	handler = next;
}

function bodyJson(init: RequestInit): Record<string, unknown> {
	const text = typeof init.body === 'string' ? init.body : '{}';
	return JSON.parse(text) as Record<string, unknown>;
}

function headersOf(init: RequestInit): Record<string, string> {
	return (init.headers ?? {}) as Record<string, string>;
}

const loginTemplate = {
	secret_type: 'login',
	revision: 1,
	owner_scope_id: null,
	display_name: 'Login',
	leaf_label: 'Title',
	value_label: 'Password',
	state: 'published',
	fields: [
		{
			field_key: 'password',
			target: 'value',
			label: 'Password',
			type_hint: 'password',
			storage: 'sealed',
			required: true,
			featured: true,
			sort_order: 0
		},
		{
			field_key: 'totp',
			target: 'custom',
			label: 'One-time code (TOTP)',
			type_hint: 'totp',
			storage: 'sealed',
			required: false,
			featured: false,
			sort_order: 10
		}
	],
	aliases: []
} as TemplateDto;

void test('wire encoders map buffers, bytes and pre-encoded strings', () => {
	const buffer = SecretBuffer.fromUtf8('sk-live');
	assert.equal(
		encodeWireSecretBytes(buffer),
		encodeBytesToBase64(new TextEncoder().encode('sk-live'))
	);
	assert.equal(
		encodeWireSecretBytes(new TextEncoder().encode('sk-live')),
		encodeBytesToBase64(new TextEncoder().encode('sk-live'))
	);
	assert.equal(encodeWireSecretBytes('c2stbGl2ZQ=='), 'c2stbGl2ZQ==');
	assert.equal(encodeWireSecretText(SecretBuffer.fromUtf8('note text')), 'note text');
	buffer.wipe();
});

void test('capability vocabularies match the Mark 2 closed sets', () => {
	assert.ok(API_KEY_SCOPES.includes('vault:ssh-sign'));
	assert.equal(API_KEY_SCOPES.length, 9);
	assert.deepEqual(
		[...VAULT_CAPABILITIES],
		[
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
		]
	);
	assert.ok(ACCESS_CAPABILITIES.includes('ssh_sign'));
	assert.ok(ACCESS_CAPABILITIES.includes('download_attachment'));
	const caps = {
		store_format: 'remote_server',
		flavor: 'business',
		certs_enabled: true,
		keys_enabled: true,
		multi_vault: true,
		multi_tenant: false,
		sharing_enabled: true,
		encryption_modes: ['server_sealed'],
		auth_sources: ['standalone']
	} as CapabilitiesDto;
	assert.equal(certKeyUiEnabled(caps), true);
	assert.equal(certKeyUiEnabled({ ...caps, keys_enabled: false }), false);
});

void test('revealed secret and field wraps move values into wipeable buffers', () => {
	const dto = {
		secret_id: 's1',
		row_version: 3,
		value: encodeBytesToBase64(new TextEncoder().encode('top-secret-value')),
		notes: 'note-secret',
		fields: [
			{
				name: 'totp',
				type_hint: 'totp' as const,
				encrypted: true,
				sort_order: 10,
				value: 'otpauth://totp/x?secret=ABC'
			}
		]
	};
	const revealed = wrapRevealedSecret(dto);
	assert.equal(revealed.value.toUtf8(), 'top-secret-value');
	assert.equal(revealed.notes?.toUtf8(), 'note-secret');
	assert.equal(revealed.fields[0].value?.toUtf8(), 'otpauth://totp/x?secret=ABC');
	assert.equal(dto.value, '');
	wipeRevealedSecret(revealed);
	assert.equal(revealed.value.isWiped, true);
	assert.equal(revealed.fields[0].value?.isWiped, true);

	const text = wrapRevealedSecretField({ field_key: 'host', type_hint: 'text', value: 'edge-01' });
	assert.equal(text.kind, 'text');
	if (text.kind === 'text') assert.equal(text.value.toUtf8(), 'edge-01');
	const bytes = wrapRevealedSecretField(
		{
			field_key: 'password',
			type_hint: 'password',
			value: encodeBytesToBase64(new TextEncoder().encode('pw'))
		},
		'bytes'
	);
	assert.equal(bytes.kind, 'bytes');
	if (bytes.kind === 'bytes') bytes.value.wipe();
	const totp = wrapRevealedSecretField({
		field_key: 'totp',
		type_hint: 'totp',
		code: '123456',
		remaining_secs: 12,
		period: 30
	});
	assert.equal(totp.kind, 'totp');
	if (totp.kind === 'totp') {
		assert.equal(totp.code.toUtf8(), '123456');
		assert.equal(totp.remaining_secs, 12);
		totp.code.wipe();
	}
	const hotp = wrapRevealedSecretField({
		field_key: 'hotp',
		type_hint: 'hotp',
		code: '654321',
		counter: 41
	});
	assert.equal(hotp.kind, 'hotp');
	if (hotp.kind === 'hotp') hotp.code.wipe();
	assert.equal(classifyRevealFieldValueKind('password', loginTemplate), 'bytes');
	assert.equal(classifyRevealFieldValueKind('totp', loginTemplate), 'text');
	assert.equal(classifyRevealFieldValueKind('value', null), 'bytes');
	assert.equal(classifyRevealFieldValueKind('custom_note', null), 'text');
});

void test('member share creation wrap redacts the one-time token', () => {
	const dto = {
		share_id: 'share-1',
		token: 'vgs_secret-token-value',
		expires_at: '2026-01-08T00:00:00Z',
		max_views: 3,
		pinned_row_version: 7,
		projection: ['value']
	};
	const created = wrapCreatedMemberShare(dto);
	assert.equal(created.token.toUtf8(), 'vgs_secret-token-value');
	assert.equal(dto.token, '');
	created.token.wipe();
	assert.equal(created.token.isWiped, true);
});

void test('client: capabilities, reveal and secret writes use exact Mark 2 routes', async () => {
	const caps: CapabilitiesDto = {
		store_format: 'remote_server',
		flavor: 'family',
		certs_enabled: false,
		keys_enabled: false,
		multi_vault: true,
		multi_tenant: false,
		sharing_enabled: true,
		encryption_modes: ['server_sealed', 'client_e2ee_double'],
		auth_sources: ['standalone']
	};
	reset((url) => {
		if (url === '/api/v1/capabilities') return jsonResponse(caps);
		if (url.endsWith('/secrets/s1/reveal')) {
			return jsonResponse({
				secret_id: 's1',
				row_version: 2,
				value: encodeBytesToBase64(new TextEncoder().encode('revealed-value')),
				fields: []
			});
		}
		if (url.endsWith('/secrets')) {
			return jsonResponse({
				secret: { id: 's-new', row_version: 1 },
				fields: [],
				attachments: []
			});
		}
		return jsonResponse({ secret: { id: 's1', row_version: 8 }, fields: [], attachments: [] });
	});
	assert.deepEqual(await getCapabilities(), caps);
	assert.equal(calls[0].url, '/api/v1/capabilities');
	assert.equal(calls[0].init.method, 'GET');

	const revealed = await revealSecret('vault-1', 's1');
	assert.equal(calls[1].url, '/api/v1/vaults/vault-1/secrets/s1/reveal');
	assert.equal(calls[1].init.method, 'POST');
	assert.equal(calls[1].init.cache, 'no-store');
	assert.equal(headersOf(calls[1].init)['x-csrf-token'], 'test-csrf-token');
	assert.equal(revealed.value.toUtf8(), 'revealed-value');
	revealed.value.wipe();

	const value = SecretBuffer.fromUtf8('created-value');
	await createSecret('vault-1', {
		key: 'prod/api/stripe-key',
		create_missing_groups: true,
		secret_type: 'api_key',
		value,
		tags: ['env=prod']
	});
	const createBody = bodyJson(calls[2].init);
	assert.equal(calls[2].url, '/api/v1/vaults/vault-1/secrets');
	assert.equal(createBody.key, 'prod/api/stripe-key');
	assert.equal(createBody.create_missing_groups, true);
	assert.equal(createBody.value, encodeBytesToBase64(new TextEncoder().encode('created-value')));
	assert.deepEqual(createBody.tags, [{ key: 'env', value: 'prod' }]);
	value.wipe();

	await updateSecret('vault-1', 's1', {
		expected_row_version: 7,
		fields: [{ action: 'keep', field: { field_key: 'totp' } }]
	});
	assert.equal(calls[3].init.method, 'PUT');
	assert.equal(headersOf(calls[3].init)['if-match'], '"7"');
	assert.deepEqual(bodyJson(calls[3].init).fields, [
		{ action: 'keep', field: { field_key: 'totp' } }
	]);
});

void test('client: delete, tags, ssh-sign, share redeem and resolve keep secrets out of URLs', async () => {
	reset((url) => {
		if (url.includes('/versions/')) return jsonResponse({ sync_seq: 9 });
		if (url.endsWith('/secrets/s1')) {
			return jsonResponse({
				secret: { id: 's1', row_version: 4, tags: [] },
				fields: [],
				attachments: []
			});
		}
		if (url.endsWith('/ssh-sign')) {
			return jsonResponse({ signature: 'c2ln', public_key: 'cHVi' });
		}
		if (url.endsWith('/member-shares/redeem')) {
			return jsonResponse({
				share_id: 'share-1',
				vault_id: 'vault-1',
				domain: 'secret',
				item_id: 's1',
				pinned_row_version: 4,
				projection: ['value'],
				fields: [],
				value: encodeBytesToBase64(new TextEncoder().encode('shared-value'))
			});
		}
		if (url.endsWith('/vg/resolve')) {
			return jsonResponse({
				uri: 'vg://prod/a%20b',
				canonical_target: 'value',
				secret_id: 's1',
				vault_id: 'vault-1',
				key: 'a b',
				value_bytes: encodeBytesToBase64(new TextEncoder().encode('resolved'))
			});
		}
		if (url.includes('/fields/hotp/reveal')) {
			return jsonResponse({ field_key: 'hotp', type_hint: 'hotp', code: '111222', counter: 9 });
		}
		if (url.endsWith('/member-shares')) {
			return jsonResponse(
				{
					share_id: 'share-1',
					token: 'vgs_once',
					expires_at: '2026-01-08T00:00:00Z',
					max_views: null,
					pinned_row_version: 4,
					projection: ['value']
				},
				201
			);
		}
		return jsonResponse({ sync_seq: 5 });
	});

	await deleteSecret('vault-1', 's1', { purge: true, expectedRowVersion: 3 });
	assert.equal(calls[0].url, '/api/v1/vaults/vault-1/secrets/s1?purge=true');
	assert.equal(calls[0].init.method, 'DELETE');
	assert.deepEqual(bodyJson(calls[0].init), { expected_row_version: 3 });

	await setSecretTags('vault-1', 's1', ['team=core']);
	assert.equal(calls[1].init.method, 'GET');
	assert.equal(calls[2].init.method, 'PUT');
	assert.deepEqual(bodyJson(calls[2].init).tags, [{ key: 'team', value: 'core' }]);
	assert.equal(bodyJson(calls[2].init).expected_row_version, 4);

	const signed = await sshSignSecret('vault-1', 's1', new TextEncoder().encode('challenge'));
	assert.equal(calls[3].url, '/api/v1/vaults/vault-1/secrets/s1/ssh-sign');
	assert.deepEqual(bodyJson(calls[3].init), {
		data: encodeBytesToBase64(new TextEncoder().encode('challenge'))
	});
	assert.equal(signed.signature, 'c2ln');

	const created = await createMemberShare({
		recipient_principal_id: 'u2',
		vault_id: 'vault-1',
		domain: 'secret',
		item_id: 's1',
		pinned_row_version: 4,
		projection: ['value']
	});
	assert.equal(created.token.toUtf8(), 'vgs_once');
	created.token.wipe();

	const redeemed = await redeemMemberShare(SecretBuffer.fromUtf8('vgs_once'));
	assert.equal(calls[5].url, '/api/v1/member-shares/redeem');
	assert.equal(calls[5].url.includes('vgs_once'), false);
	assert.deepEqual(bodyJson(calls[5].init), { token: 'vgs_once' });
	assert.equal(redeemed.value?.toUtf8(), 'shared-value');
	redeemed.value?.wipe();

	const resolved = await resolveVgUri('vg://prod/a%20b');
	assert.equal(calls[6].url, '/api/v1/vg/resolve');
	assert.deepEqual(bodyJson(calls[6].init), { uri: 'vg://prod/a%20b' });
	assert.equal(resolved.value?.toUtf8(), 'resolved');
	resolved.value?.wipe();

	const field = await revealSecretField('vault-1', 's1', 'hotp');
	assert.equal(calls[7].url, '/api/v1/vaults/vault-1/secrets/s1/fields/hotp/reveal');
	assert.equal(field.kind, 'hotp');
	if (field.kind === 'hotp') {
		assert.equal(field.code.toUtf8(), '111222');
		assert.equal(field.counter, 9);
		field.code.wipe();
	}
});

void test('client: cert and key payloads base64-encode leaf, chain and public_blob', async () => {
	reset(() => jsonResponse({ cert: { id: 'c1' }, chain: [], id: 'k1', name: 'key-1' }));
	const leafPem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
	const chainPem = '-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----';
	const publicBlob = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 comment';

	await createCert('vault-1', {
		name: 'leaf-cert',
		encoding: 'pem',
		subject: 'CN=example.test',
		issuer: 'CN=ca.test',
		serial: '01',
		not_before: '2026-01-01T00:00:00Z',
		not_after: '2027-01-01T00:00:00Z',
		leaf: leafPem,
		chain: [chainPem]
	});
	assert.equal(calls[0].url, '/api/v1/vaults/vault-1/certs');
	assert.equal(bodyJson(calls[0].init).leaf, encodeUtf8ToBase64(leafPem));
	assert.deepEqual(bodyJson(calls[0].init).chain, [encodeUtf8ToBase64(chainPem)]);

	await updateCert('vault-1', 'c1', {
		expected_row_version: 2,
		leaf: leafPem
	});
	assert.equal(calls[1].init.method, 'PATCH');
	assert.equal(bodyJson(calls[1].init).leaf, encodeUtf8ToBase64(leafPem));
	assert.equal('chain' in bodyJson(calls[1].init), false);

	await createKey('vault-1', {
		name: 'signing-key',
		key_usage: 'ssh',
		visibility: 'public',
		algorithm: 'ssh-ed25519',
		public_blob: publicBlob
	});
	assert.equal(calls[2].url, '/api/v1/vaults/vault-1/keys');
	assert.equal(bodyJson(calls[2].init).public_blob, encodeUtf8ToBase64(publicBlob));

	await updateKey('vault-1', 'k1', {
		expected_row_version: 3,
		public_blob: publicBlob
	});
	assert.equal(calls[3].init.method, 'PATCH');
	assert.equal(bodyJson(calls[3].init).public_blob, encodeUtf8ToBase64(publicBlob));
});

void test('decodeBase64Text and revealed member share decode base64 leaf and public_blob', () => {
	const leafPem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----';
	const publicBlob = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 comment';
	assert.equal(decodeBase64Text(encodeUtf8ToBase64(leafPem)), leafPem);
	assert.equal(decodeBase64Text(encodeUtf8ToBase64(publicBlob)), publicBlob);
	assert.equal(decodeBase64Text('not base64!!'), 'not base64!!');
	assert.equal(decodeBase64Text(''), '');

	const revealed = wrapRevealedMemberShare({
		share_id: 'share-1',
		vault_id: 'vault-1',
		domain: 'cert',
		item_id: 'c1',
		pinned_row_version: 2,
		projection: ['leaf'],
		fields: [],
		leaf: encodeUtf8ToBase64(leafPem),
		public_blob: encodeUtf8ToBase64(publicBlob)
	});
	assert.equal(revealed.leaf, leafPem);
	assert.equal(revealed.public_blob, publicBlob);

	const bare = wrapRevealedMemberShare({
		share_id: 'share-2',
		vault_id: 'vault-1',
		domain: 'key',
		item_id: 'k1',
		pinned_row_version: 1,
		projection: ['public_blob'],
		fields: []
	});
	assert.equal(bare.leaf, undefined);
	assert.equal(bare.public_blob, undefined);
});

void test('describeVaultError maps field and template validation codes', () => {
	const expected: Record<string, string> = {
		invalid_field_value: 'A field value is not valid for this type.',
		invalid_address: 'The address is not valid.',
		invalid_url: 'The URL is not valid.',
		invalid_username: 'The username is not valid.',
		invalid_tag: 'A tag is not valid. Use key=value form.',
		invalid_name: 'The name is not valid.',
		invalid_description: 'The description is not valid.',
		invalid_ssh_private_key: 'The SSH private key is not valid.',
		ssh_public_key_mismatch: 'The public key does not match the private key.',
		template_retired: 'This type is retired and cannot be used for new items.'
	};
	for (const [code, message] of Object.entries(expected)) {
		assert.equal(describeVaultError(new VaultApiError(400, code)), message);
	}
});
