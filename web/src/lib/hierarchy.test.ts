import assert from 'node:assert/strict';
import test from 'node:test';
import {
	buildGroupTree,
	buildVkUri,
	derivePath,
	dedupeTags,
	encodeVkSegment,
	flattenVisibleGroups,
	flatKeyForSecret,
	groupPathSuggestions,
	humanize,
	isCanonicalTagPair,
	isMandatorySealedTypeHint,
	MANDATORY_SEALED_TYPE_HINTS,
	parseShareFragment,
	buildShareFragmentUrl,
	parseTag,
	parseTagPair,
	parseTags,
	pathSuggestions,
	projectFlatSecrets,
	splitFlatKey,
	toggleGroup
} from './hierarchy.ts';
import type { GroupDto, SecretSummaryDto } from './vault-api.ts';

function group(overrides: Partial<GroupDto>): GroupDto {
	return {
		id: 'g0',
		vault_id: 'vault-1',
		parent_id: null,
		name: 'group',
		slug: 'group',
		icon_id: null,
		sort_order: 0,
		full_prefix: 'group',
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		row_version: 1,
		...overrides
	};
}

function secret(overrides: Partial<SecretSummaryDto>): SecretSummaryDto {
	return {
		id: 's0',
		vault_id: 'vault-1',
		group_id: null,
		leaf_key: 'leaf',
		key: 'leaf',
		secret_type: 'login',
		template_revision: 1,
		url: null,
		url_origin: null,
		username: null,
		icon_id: null,
		sort_order: 0,
		tags: [],
		disabled: false,
		expires_at: null,
		deleted_at: null,
		created_at: '2026-01-01T00:00:00Z',
		updated_at: '2026-01-01T00:00:00Z',
		row_version: 1,
		...overrides
	};
}

void test('group tree is ordered by (sort_order, id) and counts descendants', () => {
	const groups = [
		group({ id: 'g-z', name: 'Zeta', slug: 'z', full_prefix: 'z', sort_order: 20 }),
		group({
			id: 'g-a2',
			name: 'A Two',
			slug: 'a-two',
			full_prefix: 'a/a-two',
			sort_order: 5,
			parent_id: 'g-a'
		}),
		group({ id: 'g-a', name: 'Alpha', slug: 'a', full_prefix: 'a', sort_order: 10 }),
		group({ id: 'g-empty', name: 'Empty', slug: 'empty', full_prefix: 'empty', sort_order: 15 })
	];
	const secrets = [
		secret({ id: 's1', group_id: 'g-a', leaf_key: 'one', key: 'a/one' }),
		secret({ id: 's2', group_id: 'g-a2', leaf_key: 'two', key: 'a/a-two/two' }),
		secret({ id: 's3', group_id: 'g-z', leaf_key: 'three', key: 'z/three' }),
		secret({ id: 's4', leaf_key: 'root-leaf', key: 'root-leaf' })
	];
	const tree = buildGroupTree(groups, secrets);
	assert.deepEqual(
		tree.map((node) => [node.group_id, node.full_prefix, node.count]),
		[
			['g-a', 'a', 2],
			['g-empty', 'empty', 0],
			['g-z', 'z', 1]
		]
	);
	assert.equal(tree[0].children[0].name, 'A Two');
	assert.equal(tree[0].children[0].slug, 'a-two');
	assert.ok(pathSuggestions(tree, secrets).includes('a/'));
	assert.ok(groupPathSuggestions(groups, secrets).includes('a/a-two/'));
});

void test('group tree breaks sort_order ties by id and surfaces orphans at the root', () => {
	const groups = [
		group({ id: 'g-b', name: 'B', slug: 'b', full_prefix: 'b', sort_order: 0 }),
		group({ id: 'g-a', name: 'A', slug: 'a', full_prefix: 'a', sort_order: 0 }),
		group({
			id: 'g-orphan',
			name: 'Orphan',
			slug: 'orphan',
			full_prefix: 'missing/orphan',
			sort_order: 0,
			parent_id: 'g-missing'
		})
	];
	assert.deepEqual(
		buildGroupTree(groups).map((node) => node.group_id),
		['g-a', 'g-b', 'g-orphan']
	);
});

void test('expansion tracking is keyed by group_id across renames', () => {
	const groups = [
		group({ id: 'g-a', name: 'Renamed Alpha', slug: 'a', full_prefix: 'a' }),
		group({
			id: 'g-child',
			name: 'Child',
			slug: 'child',
			full_prefix: 'a/child',
			parent_id: 'g-a'
		})
	];
	const tree = buildGroupTree(groups);
	assert.deepEqual(
		flattenVisibleGroups(tree, new Set()).map((row) => row.node.group_id),
		['g-a']
	);
	const expanded = toggleGroup(new Set<string>(), 'g-a');
	assert.deepEqual(
		flattenVisibleGroups(tree, expanded).map((row) => [row.node.group_id, row.depth]),
		[
			['g-a', 0],
			['g-child', 1]
		]
	);
	assert.deepEqual([...toggleGroup(expanded, 'g-a')], []);
});

void test('flat projection joins full_prefix and leaf_key, root secrets stay bare', () => {
	const groups = [
		group({ id: 'g-prod', name: 'Prod', slug: 'prod', full_prefix: 'prod' }),
		group({
			id: 'g-api',
			name: 'API',
			slug: 'api',
			full_prefix: 'prod/api',
			parent_id: 'g-prod'
		})
	];
	const grouped = secret({
		id: 's1',
		group_id: 'g-api',
		leaf_key: 'stripe-key',
		key: 'prod/api/stripe-key',
		tags: [{ key: 'env', value: 'prod' }]
	});
	const root = secret({ id: 's2', leaf_key: 'solo', key: 'solo' });
	assert.equal(flatKeyForSecret(grouped, groups), 'prod/api/stripe-key');
	assert.equal(flatKeyForSecret(root, groups), 'solo');
	const rows = projectFlatSecrets([grouped, root], groups);
	assert.deepEqual(
		rows.map((row) => [row.key, row.full_prefix, row.leaf_key]),
		[
			['prod/api/stripe-key', 'prod/api', 'stripe-key'],
			['solo', '', 'solo']
		]
	);
	assert.deepEqual(rows[0].tags, ['env=prod']);
	assert.deepEqual(splitFlatKey('prod/api/stripe-key'), {
		full_prefix: 'prod/api',
		leaf_key: 'stripe-key'
	});
	assert.deepEqual(splitFlatKey('solo'), { full_prefix: '', leaf_key: 'solo' });
});

void test('deleted secrets do not create synthetic groups or contribute counts', () => {
	const secrets = [
		secret({ id: 's1', leaf_key: 'one', key: 'active/one', deleted_at: null }),
		secret({
			id: 's2',
			leaf_key: 'two',
			key: 'active/nested/two',
			deleted_at: '2026-01-01T00:00:00Z'
		}),
		secret({
			id: 's3',
			leaf_key: 'three',
			key: 'deleted/three',
			deleted_at: '2026-01-01T00:00:00Z'
		})
	];
	const tree = buildGroupTree([], secrets);
	assert.deepEqual(
		tree.map((node) => [node.path, node.count, node.group_id]),
		[['active', 1, null]]
	);
});

void test('vk URI preview uses canonical percent-encoding with literal separators', () => {
	assert.equal(buildVkUri('prod', 'stripe-key'), 'vk://prod/stripe-key');
	assert.equal(buildVkUri('prod', 'prod/api/stripe-key'), 'vk://prod/prod/api/stripe-key');
	assert.equal(
		buildVkUri('prod', 'prod/api/stripe-key', 'password'),
		'vk://prod/prod/api/stripe-key#password'
	);
	assert.equal(
		buildVkUri('prod', 'a b/c:d/e+f/g~h_i.j-k'),
		'vk://prod/a%20b/c%3Ad/e%2Bf/g~h_i.j-k'
	);
	assert.equal(buildVkUri('prod', 'café/鍵'), 'vk://prod/caf%C3%A9/%E9%8D%B5');
	assert.equal(encodeVkSegment('a/b'), 'a%2Fb');
	assert.throws(() => buildVkUri('Prod', 'key'));
	assert.throws(() => buildVkUri('-prod', 'key'));
	assert.throws(() => buildVkUri('prod', ''));
	assert.throws(() => buildVkUri('prod', 'a//b'));
	assert.throws(() => buildVkUri('prod', 'a/../b'));
});

void test('strict key=value tag parsing rejects bare and malformed tags', () => {
	assert.deepEqual(parseTagPair('env=prod=west'), {
		key: 'env',
		value: 'prod=west',
		pair: 'env=prod=west'
	});
	assert.deepEqual(parseTag(' env = prod '), { key: 'env', value: 'prod', pair: 'env=prod' });
	assert.equal(parseTagPair('plain'), null);
	assert.equal(parseTagPair('env='), null);
	assert.equal(parseTagPair('=prod'), null);
	assert.equal(parseTagPair('Env=prod'), null);
	assert.equal(parseTagPair('-env=prod'), null);
	assert.equal(parseTagPair(`${'a'.repeat(65)}=prod`), null);
	assert.equal(parseTagPair(`env=${'v'.repeat(129)}`), null);
	assert.equal(parseTagPair('env=cafe\u0301'), null);
	assert.equal(parseTagPair('env=pro\td'), null);
	assert.equal(isCanonicalTagPair('env=prod'), true);
	assert.equal(isCanonicalTagPair('env = prod'), false);
	assert.equal(isCanonicalTagPair(' env=prod'), false);
	assert.deepEqual(parseTags(['env=prod', 'env=prod', 'team=core']), ['env=prod', 'team=core']);
	assert.throws(() => parseTags(['bare']));
	assert.deepEqual(dedupeTags(['a=1', 'a=1', 'b=2']), ['a=1', 'b=2']);
});

void test('share fragment parsing accepts only the #share= form', () => {
	const token = 'vks_abcdefghijklmnopqrstuvwxyzABCDE1234567';
	assert.equal(parseShareFragment(`#share=${token}`), token);
	assert.equal(parseShareFragment(`share=${token}`), token);
	assert.equal(parseShareFragment(''), null);
	assert.equal(parseShareFragment('#share='), null);
	assert.equal(parseShareFragment('#other=value'), null);
	assert.equal(parseShareFragment(`#share=${token}%20x`), null);
	assert.equal(parseShareFragment('#share=has space'), null);
	assert.equal(parseShareFragment('#share=a#b'), null);
	const url = buildShareFragmentUrl('https://example.com/', '/vaults/v1', token);
	assert.equal(url, `https://example.com/vaults/v1#share=${token}`);
	assert.equal(url.includes('?'), false);
	assert.throws(() => buildShareFragmentUrl('https://example.com', '/v', 'bad token'));
	assert.throws(() => buildShareFragmentUrl('https://example.com', '/v?x=1', token));
});

void test('mandatory-sealed type hints match the closed set', () => {
	assert.deepEqual(
		[...MANDATORY_SEALED_TYPE_HINTS],
		['secret', 'password', 'totp', 'hotp', 'passkey', 'recovery_codes']
	);
	for (const hint of MANDATORY_SEALED_TYPE_HINTS)
		assert.equal(isMandatorySealedTypeHint(hint), true, hint);
	for (const hint of [
		'text',
		'date',
		'number',
		'url',
		'email',
		'multiline',
		'ssh_public_key',
		'bogus',
		''
	]) {
		assert.equal(isMandatorySealedTypeHint(hint), false, hint);
	}
});

void test('slug derivation and humanized labels', () => {
	assert.equal(derivePath('prod/api', ' Héllo World! '), 'prod/api/hello-world');
	assert.equal(humanize('toString'), 'ToString');
	assert.equal(humanize('constructor'), 'Constructor');
	for (const [value, label] of [
		['ec_p256', 'EC P-256'],
		['ec-p384', 'EC P-384'],
		['rsa2048', 'RSA-2048'],
		['rsa-4096', 'RSA-4096'],
		['symmetric-256', 'Symmetric-256'],
		['tls', 'TLS'],
		['pgp', 'PGP'],
		['ssh', 'SSH'],
		['ssh_public_key', 'SSH public key'],
		['x25519', 'X25519']
	])
		assert.equal(humanize(value), label, value);
});
