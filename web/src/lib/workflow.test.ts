import assert from 'node:assert/strict';
import test from 'node:test';
import { SecretBuffer } from './secret-buffer.ts';
import {
	readFields,
	clearValues,
	jitTemplate,
	jitKinds,
	policyTemplate,
	remoteItemRoute
} from './workflow.ts';
import { registerWorkflowWipe, wipeWorkflowSecrets } from './workflow-secrets.ts';

void test('forms decode JSON, numbers, booleans and ephemeral secrets', () => {
	const value = SecretBuffer.fromUtf8('password');
	const empty = SecretBuffer.fromUtf8('');
	const values = {
		password: value,
		empty,
		ttl: '3600',
		config: '{"provider":"db"}',
		approval: true
	};
	assert.deepEqual(
		readFields(
			[
				{ name: 'password', label: 'Password', type: 'secret' },
				{ name: 'empty', label: 'Optional password', type: 'secret', optional: true },
				{ name: 'ttl', label: 'TTL', type: 'number' },
				{ name: 'config', label: 'Config', type: 'json' },
				{ name: 'approval', label: 'Approval', type: 'checkbox' }
			],
			values
		),
		{ password: 'password', ttl: 3600, config: { provider: 'db' }, approval: true }
	);
	const borrowed = value.asBytes();
	clearValues(values);
	assert.deepEqual(values, {});
	assert.ok(value.isWiped);
	assert.ok(empty.isWiped);
	assert.ok(borrowed.every((byte) => byte === 0));
});

void test('invalid form JSON and noninteger values are rejected', () => {
	assert.throws(() => readFields([{ name: 'json', label: 'JSON', type: 'json' }], { json: '{' }));
	assert.throws(() => readFields([{ name: 'ttl', label: 'TTL', type: 'number' }], { ttl: 'NaN' }));
	assert.throws(() => readFields([{ name: 'ttl', label: 'TTL', type: 'number' }], { ttl: '1.5' }));
});

void test('a workflow boundary wipes every registered form and removes unmounted forms', () => {
	let wipes = 0;
	const unregister = registerWorkflowWipe(() => {
		wipes++;
	});
	wipeWorkflowSecrets();
	assert.equal(wipes, 1);
	unregister();
	wipeWorkflowSecrets();
	assert.equal(wipes, 1);
});

void test('policy templates match the canonical versioned rule shape', () => {
	const document = policyTemplate();
	assert.equal(document.version, 1);
	assert.deepEqual(document.rules[0].targets, ['slug:vault1', 'slug:vault2', 'slug:vault3']);
	assert.deepEqual(document.rules[0].path_patterns, ['x', 'y', 'z']);
	assert.deepEqual(document.rules[0].capabilities, ['read_metadata']);
	assert.deepEqual(document.rules[1].capabilities, ['write']);
	assert.deepEqual(document.rules[0].secret_ids, []);
	assert.deepEqual(document.rules[0].secret_types, []);
	assert.deepEqual(document.rules[0].all_tags, []);
	assert.deepEqual(document.rules[0].field_keys, []);
	assert.deepEqual(document.rules[0].field_ids, []);
	assert.deepEqual(policyTemplate(true).rules[0].targets, ['backend:store-name']);
});

void test('remote item routes are bounded and preserve item path segments', () => {
	assert.equal(
		remoteItemRoute('store', 'team/service key'),
		'backends/store/items/team/service%20key'
	);
	for (const path of [
		'',
		'.',
		'a/./b',
		'a//b',
		'/a',
		'a/',
		'a..b',
		'a?b',
		'a#b',
		'a%b',
		'a\\b',
		'\u0000',
		'é'.repeat(129)
	]) {
		assert.throws(() => remoteItemRoute('store', path));
	}
	assert.throws(() => remoteItemRoute('', 'valid'));
});

void test('all eight provider templates use the nested target config envelope', () => {
	for (const kind of jitKinds) {
		const config = jitTemplate(kind);
		assert.equal(config.provider.kind, kind);
		assert.equal(config.max_ttl_secs, 3600);
		assert.ok(config.provider.config);
		assert.deepEqual(Object.keys(config).sort(), ['max_ttl_secs', 'provider']);
	}
	const first = jitTemplate('mysql');
	const second = jitTemplate('mysql');
	assert.notEqual(first.provider.config, second.provider.config);
});
