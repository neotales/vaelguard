import assert from 'node:assert/strict';
import test from 'node:test';
import { buildGroupTree, derivePath, humanize, parseTag, pathSuggestions } from './hierarchy.ts';
import type { FolderDto, SecretSummaryDto } from './vault-api.ts';

void test('groups are sorted and count descendant entries', () => {
	const folders = [{ id: '1', name: 'empty', parent_id: null, deleted_at: null }] as FolderDto[];
	const items = [{ path: 'z/a/one' }, { path: 'z/two' }, { path: 'a/three' }] as SecretSummaryDto[];
	const tree = buildGroupTree(folders, items);
	assert.deepEqual(
		tree.map((node) => [node.path, node.count]),
		[
			['a', 1],
			['empty', 0],
			['z', 2]
		]
	);
	assert.equal(tree[2].children[0].count, 1);
	assert.ok(pathSuggestions(tree, items).includes('z/a/'));
});

void test('slug derivation and safe tag parsing', () => {
	assert.equal(derivePath('prod/api', ' Héllo World! '), 'prod/api/hello-world');
	assert.deepEqual(parseTag('env=prod=west'), { key: 'env', value: 'prod=west' });
	assert.deepEqual(parseTag('env='), { raw: 'env=' });
	assert.deepEqual(parseTag('plain'), { raw: 'plain' });
});

void test('humanize handles prototype names and key labels', () => {
	assert.equal(humanize('toString'), 'ToString');
	assert.equal(humanize('constructor'), 'Constructor');
	for (const [value, label] of [
		['ec_p256', 'EC P-256'],
		['ec_p384', 'EC P-384'],
		['ec_p521', 'EC P-521'],
		['rsa2048', 'RSA-2048'],
		['rsa4096', 'RSA-4096'],
		['tls', 'TLS'],
		['pgp', 'PGP'],
		['ssh', 'SSH'],
		['x25519', 'X25519']
	])
		assert.equal(humanize(value), label);
});

void test('deleted entries do not create groups or contribute to counts', () => {
	const items = [
		{ path: 'active/one', deleted_at: null },
		{ path: 'active/nested/two', deleted_at: '2026-01-01' },
		{ path: 'deleted/three', deleted_at: '2026-01-01' }
	] as SecretSummaryDto[];
	assert.deepEqual(buildGroupTree([], items), [
		{ name: 'active', path: 'active', count: 1, children: [] }
	]);
});
