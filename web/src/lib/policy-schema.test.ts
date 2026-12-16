import assert from 'node:assert/strict';
import test from 'node:test';
import {
	createRuleSnippet,
	formatPolicyJson,
	getPolicyCompletions,
	POLICY_MAX_DOCUMENT_BYTES,
	tokenizeJson,
	validatePolicyJson
} from './policy-schema.ts';

const policy = (changes: Record<string, unknown> = {}) =>
	JSON.stringify({ version: 1, rules: [{ ...createRuleSnippet(['*']), ...changes }] });
const labels = (source: string) =>
	getPolicyCompletions(source, source.length).items.map((item) => item.label);
const uuid7 = '018f0123-4567-789a-8abc-0123456789ab';
const uuid7b = '018f0123-4567-7abc-9def-0123456789ab';

void test('policy contract: valid Mark 2 targets, kinds, capabilities and rule fields', () => {
	const source = policy({
		targets: [
			'*',
			'slug:home',
			'backend:remote',
			'pki:ca-1',
			'jit:pool-1',
			'ssh-ca:ca-1',
			`vault:${uuid7}`,
			'vg://home/caf%C3%A9#password',
			'vg://~team-shared/prod/api/stripe-key#attachment:crt.pem'
		],
		entry_ids: ['café'],
		path_patterns: ['db/**'],
		kinds: ['certificate'],
		capabilities: ['read_metadata', 'reveal_field', 'ssh_sign', 'manage_access_tags'],
		secret_ids: [uuid7],
		secret_types: ['login', 'ssh'],
		all_tags: ['env=prod', 'team=core'],
		field_keys: ['value', 'cvv', 'attachment:crt.pem'],
		field_ids: [uuid7b]
	});
	const result = validatePolicyJson(source);
	assert.equal(result.valid, true, JSON.stringify(result.diagnostics));
	assert.deepEqual(result.diagnostics, []);
	assert.equal(result.byteLength, new TextEncoder().encode(source).length);
});
void test('parser: reports syntax location and duplicate keys', () => {
	const syntax = validatePolicyJson('{\n  "version": 1,\n  "rules": [\n  ]x\n}');
	assert.equal(syntax.diagnostics[0].line, 4);
	assert.equal(syntax.diagnostics[0].column, 4);
	assert.ok(
		validatePolicyJson('{"version":1,"version":1,"rules":[]}').diagnostics.some((d) =>
			d.message.includes('Duplicate property')
		)
	);
});
void test('policy contract: unknown and missing fields, version and rule bounds', () => {
	assert.equal(validatePolicyJson(policy().replace('"version":1', '"version":1.0')).valid, false);
	for (const source of [
		'{"version":2,"rules":[]}',
		'{"version":1,"extra":0,"rules":[{}]}',
		JSON.stringify({ version: 1, rules: Array.from({ length: 33 }, () => createRuleSnippet()) })
	])
		assert.equal(validatePolicyJson(source).valid, false);
	const result = validatePolicyJson('{"version":1,"extra":0,"rules":[{}]}');
	assert.ok(result.diagnostics.some((d) => d.path === '$.extra'));
	assert.ok(result.diagnostics.some((d) => d.message.includes('Missing required')));
	const snippet = createRuleSnippet(['*']);
	assert.deepEqual(Object.keys(snippet), [
		'effect',
		'targets',
		'entry_ids',
		'path_patterns',
		'kinds',
		'capabilities',
		'secret_ids',
		'secret_types',
		'all_tags',
		'field_keys',
		'field_ids'
	]);
	assert.deepEqual(snippet.secret_ids, []);
	assert.deepEqual(snippet.all_tags, []);
	assert.deepEqual(snippet.field_keys, []);
});
void test('policy contract: rejects malformed values and duplicates', () => {
	for (const changes of [
		{ targets: ['slug:-bad'] },
		{ targets: ['vault:018f0123-4567-489a-8abc-0123456789ab'] },
		{ targets: ['vg://home/keys/path#Password'] },
		{ targets: ['vg://home/caf%c3%a9'] },
		{ targets: ['vg://home/a%41b'] },
		{ targets: ['vg://home/a b'] },
		{ targets: ['vg://home/a?x=1'] },
		{ targets: ['*', '*'] },
		{ kinds: ['cert', 'certificate'] },
		{ kinds: ['invalid'] },
		{ kinds: ['pki_ca'] },
		{ capabilities: ['*'] },
		{ capabilities: ['read'] },
		{ capabilities: ['reveal'] },
		{ capabilities: ['bogus'] },
		{ entry_ids: ['a'.repeat(1025)] },
		{ path_patterns: ['a/**/b'] },
		{ effect: true },
		{ secret_ids: ['00000000-0000-0000-0000-000000000000'] },
		{ secret_ids: ['not-a-uuid'] },
		{ secret_ids: [uuid7, uuid7] },
		{ secret_types: ['Login'] },
		{ secret_types: ['1login'] },
		{ secret_types: ['a'.repeat(65)] },
		{ all_tags: ['prod'] },
		{ all_tags: ['env = prod'] },
		{ all_tags: ['env='] },
		{ all_tags: ['Env=prod'] },
		{ field_keys: ['Password'] },
		{ field_keys: ['attachment:..'] },
		{ field_keys: ['attachment:'] },
		{ field_keys: ['attachment:trailing.'] },
		{ field_ids: ['00000000-0000-0000-0000-000000000000'] }
	])
		assert.equal(validatePolicyJson(policy(changes)).valid, false, JSON.stringify(changes));
});
void test('policy contract: warnings and document byte budget', () => {
	const warnings = validatePolicyJson(policy({ targets: [], kinds: [] }));
	assert.equal(warnings.valid, true);
	assert.equal(warnings.diagnostics.filter((d) => d.severity === 'warning').length, 2);
	const oversized = validatePolicyJson(policy() + ' '.repeat(POLICY_MAX_DOCUMENT_BYTES));
	assert.equal(oversized.valid, false);
});
void test('policy contract: byte limits, controls and path boundaries', () => {
	assert.equal(validatePolicyJson(policy({ entry_ids: ['é'.repeat(512)] })).valid, true);
	assert.equal(validatePolicyJson(policy({ entry_ids: ['é'.repeat(513)] })).valid, false);
	for (const pattern of ['*', '**', 'a/b', 'a/*', 'a/**']) {
		assert.equal(validatePolicyJson(policy({ path_patterns: [pattern] })).valid, true, pattern);
	}
	for (const pattern of ['', '/a', 'a//b', 'a/../b', 'a?b', 'a[0]', 'a\\b', 'a/\u0085']) {
		assert.equal(validatePolicyJson(policy({ path_patterns: [pattern] })).valid, false, pattern);
	}
});
void test('tokenizer: line and offset fidelity', () => {
	const source = '{\r\n  "key": ["value", 2, true, null],\n  "partial": "oops\n}';
	const lines = tokenizeJson(source);
	assert.deepEqual(
		lines.map((line) => line.map((token) => token.text).join('')),
		source.split('\n')
	);
	for (const line of lines)
		for (const token of line) assert.equal(source.slice(token.start, token.end), token.text);
	assert.equal(lines[1][1].kind, 'key');
});
void test('completion: properties, values, prefixes and hover', () => {
	assert.deepEqual(labels('{ "'), ['version', 'rules']);
	assert.ok(!labels('{"version":1, "').includes('version'));
	assert.ok(labels('{"version":1,"rules":[{"effect":"allow", "').includes('targets'));
	assert.ok(labels('{"version":1,"rules":[{"effect":"allow", "').includes('all_tags'));
	assert.ok(labels('{"version":1,"rules":[{"effect":"allow", "').includes('field_keys'));
	assert.ok(!labels('{"version":1,"rules":[{"effect":"allow", "').includes('effect'));
	assert.deepEqual(labels('{"rules":[{"effect":"a'), ['allow']);
	assert.ok(labels('{"rules":[{"kinds":["').includes('cert'));
	assert.ok(labels('{"rules":[{"kinds":["').includes('ssh_ca'));
	assert.ok(labels('{"rules":[{"kinds":["').includes('backend'));
	assert.ok(!labels('{"rules":[{"kinds":["').includes('certificate'));
	assert.ok(!labels('{"rules":[{"capabilities":["read_metadata", "').includes('read_metadata'));
	const source = '{"rules":[{"capabilities":["re';
	const result = getPolicyCompletions(source, source.length);
	assert.deepEqual(
		result.items.map((item) => item.label),
		['read_metadata', 'reveal_field', 'read_history', 'revoke_cert']
	);
	assert.equal(result.path, '$.rules[0].capabilities');
	assert.equal(result.hover?.title, 'capabilities');
	assert.ok(labels('{"rules":[{"secret_types":["').includes('login'));
	assert.ok(labels('{"rules":[{"secret_types":["').includes('ssh'));
	assert.ok(labels('{"rules":[{"field_keys":["').includes('value'));
	assert.ok(labels('{"rules":[{"field_keys":["').includes('notes'));
	const tagSource = '{"rules":[{"all_tags":["';
	const tagHover = getPolicyCompletions(tagSource, tagSource.length);
	assert.equal(tagHover.hover?.title, 'all_tags');
});
void test('completion: live target and field suggestions', () => {
	const source = '{"rules":[{"targets":["';
	const result = getPolicyCompletions(source, source.length, {
		vaults: [{ id: uuid7, slug: 'home' }],
		backends: [{ name: 'remote' }],
		targets: ['pki:ca-1', 'jit:pool-1']
	});
	assert.ok(result.items.some((item) => item.label === 'slug:home'));
	assert.ok(result.items.some((item) => item.label === 'backend:remote'));
	assert.ok(result.items.some((item) => item.label === 'pki:ca-1'));
	const tagSource = '{"rules":[{"all_tags":["';
	const tagResult = getPolicyCompletions(tagSource, tagSource.length, { tags: ['env=prod'] });
	assert.ok(tagResult.items.some((item) => item.label === 'env=prod'));
	const secretSource = '{"rules":[{"secret_ids":["';
	const secretResult = getPolicyCompletions(secretSource, secretSource.length, {
		secrets: [{ id: uuid7, secret_type: 'login' }]
	});
	assert.ok(secretResult.items.some((item) => item.label === uuid7));
});
void test('completion: prototype property names do not produce hover docs', () => {
	for (const field of ['toString', 'constructor']) {
		const source = `{"${field}":`;
		assert.equal(getPolicyCompletions(source, source.length).hover, null);
	}
});
void test('completion: exclude later siblings and preserve existing colon', () => {
	const source =
		'{"version":1,"rules":[{"effect":"allow","capabilities":["read_metadata","reveal_field"]}]}';
	const offset = source.indexOf('read_metadata') + 2;
	const result = getPolicyCompletions(source, offset);
	assert.equal(
		result.items.some((item) => item.label === 'reveal_field'),
		false
	);
	const propertyOffset = source.indexOf('version') + 3;
	const propertyResult = getPolicyCompletions(source, propertyOffset);
	assert.equal(
		propertyResult.items.find((item) => item.label === 'version')?.insertText,
		'"version"'
	);
});
void test('formatter: valid and invalid JSON', () => {
	assert.deepEqual(formatPolicyJson('{"a":1}'), { ok: true, text: '{\n  "a": 1\n}' });
	assert.equal(formatPolicyJson('{').ok, false);
});
