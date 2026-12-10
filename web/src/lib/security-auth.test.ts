import assert from 'node:assert/strict';
import test from 'node:test';
import { parseAuthMode } from './api.ts';
import { SecretBuffer, wipeBuffers } from './secret-buffer.ts';
import { buildSearchQuery, policyDocument } from './search-helpers.ts';

void test('global search serializes every supported filter and omits blanks', () => {
	const query = buildSearchQuery({
		q: ' api key ',
		kind: 'key',
		vault: 'vault 1',
		backend: 'aws',
		folder: 'root',
		tag: 'team=ops',
		status: 'live',
		expiring_within_days: 14,
		sort: 'expiry',
		limit: 40
	});
	const params = new URLSearchParams(query);
	assert.equal(params.get('q'), 'api key');
	assert.equal(params.get('kind'), 'key');
	assert.equal(params.get('vault'), 'vault 1');
	assert.equal(params.get('backend'), 'aws');
	assert.equal(params.get('folder'), 'root');
	assert.equal(params.get('tag'), 'team=ops');
	assert.equal(params.get('status'), 'live');
	assert.equal(params.get('expiring_within_days'), '14');
	assert.equal(params.get('sort'), 'expiry');
	assert.equal(params.get('limit'), '40');
	assert.equal(buildSearchQuery({ q: '  ' }), '');
});

void test('policy document helper returns an independent document', () => {
	const source = {
		targets: ['vault:ops'],
		capabilities: ['vault:read_meta'],
		path_patterns: ['prod/*']
	};
	const copy = policyDocument(source);
	copy.targets.push('backend:aws');
	assert.deepEqual(source.targets, ['vault:ops']);
	assert.deepEqual(copy.path_patterns, ['prod/*']);
});

void test('SecretBuffer zeroizes borrowed bytes and rejects reads after wipe', () => {
	const secret = SecretBuffer.fromUtf8('sample private value');
	const borrowed = secret.asBytes();

	secret.wipe();

	assert.deepEqual([...borrowed], new Array(borrowed.length).fill(0));
	assert.equal(secret.isWiped, true);
	assert.equal(secret.length, 0);
	assert.throws(() => secret.asBytes(), /wiped/);
});

void test('SecretBuffer stringification is redacted', () => {
	const secret = SecretBuffer.fromUtf8('sample private value');

	assert.equal(String(secret), '[SecretBuffer]');
	assert.equal(JSON.stringify(secret), '{}');
	assert.equal(String(secret).includes('sample private value'), false);
});

void test('wipeBuffers safely wipes available buffers', () => {
	const first = SecretBuffer.fromUtf8('one');
	const second = SecretBuffer.fromUtf8('two');

	wipeBuffers([first, null, undefined, second]);

	assert.equal(first.isWiped, true);
	assert.equal(second.isWiped, true);
});

void test('auth mode parser supports explicit modes and provider flags', () => {
	assert.equal(parseAuthMode({ mode: 'standalone' }), 'standalone');
	assert.equal(parseAuthMode({ auth_mode: 'vaelspire' }), 'vaelspire');
	assert.equal(parseAuthMode({ mode: 'hybrid' }), 'hybrid');
	assert.equal(parseAuthMode({ vaelspire_enabled: true }), 'vaelspire');
	assert.equal(parseAuthMode({ vaelspire_enabled: true, standalone_enabled: true }), 'hybrid');
	assert.equal(parseAuthMode({ mode: 'unknown' }), 'standalone');
	assert.equal(parseAuthMode(null), 'standalone');
});
