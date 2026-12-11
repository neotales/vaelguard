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

void test('policy contract: valid native and remote targets and UTF-8 bytes', () => {
	const source = policy({
		targets: [
			'*',
			'slug:home',
			'backend:remote',
			'vault:018f0123-4567-789a-8abc-0123456789ab',
			'vg://home/secrets/café#password'
		],
		entry_ids: ['café'],
		path_patterns: ['db/**'],
		kinds: ['certificate']
	});
	const result = validatePolicyJson(source);
	assert.equal(result.valid, true);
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
});
void test('policy contract: rejects malformed values and duplicates', () => {
	for (const changes of [
		{ targets: ['slug:-bad'] },
		{ targets: ['vault:018f0123-4567-489a-8abc-0123456789ab'] },
		{ targets: ['vg://home/keys/path#field'] },
		{ targets: ['*', '*'] },
		{ kinds: ['cert', 'certificate'] },
		{ kinds: ['invalid'] },
		{ capabilities: ['*'] },
		{ entry_ids: ['a'.repeat(1025)] },
		{ path_patterns: ['a/**/b'] },
		{ effect: true }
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
	assert.ok(!labels('{"version":1,"rules":[{"effect":"allow", "').includes('effect'));
	assert.deepEqual(labels('{"rules":[{"effect":"a'), ['allow']);
	assert.ok(labels('{"rules":[{"kinds":["').includes('cert'));
	assert.ok(!labels('{"rules":[{"capabilities":["read", "').includes('read'));
	const source = '{"rules":[{"capabilities":["re';
	const result = getPolicyCompletions(source, source.length);
	assert.deepEqual(
		result.items.map((item) => item.label),
		['read', 'reveal', 'revoke_cert']
	);
	assert.equal(result.path, '$.rules[0].capabilities');
	assert.equal(result.hover?.title, 'capabilities');
});
void test('completion: live target suggestions', () => {
	const source = '{"rules":[{"targets":["';
	const result = getPolicyCompletions(source, source.length, {
		vaults: [{ id: '018f0123-4567-789a-8abc-0123456789ab', slug: 'home' }],
		backends: [{ name: 'remote' }]
	});
	assert.ok(result.items.some((item) => item.label === 'slug:home'));
	assert.ok(result.items.some((item) => item.label === 'backend:remote'));
});
void test('completion: prototype property names do not produce hover docs', () => {
	for (const field of ['toString', 'constructor']) {
		const source = `{"${field}":`;
		assert.equal(getPolicyCompletions(source, source.length).hover, null);
	}
});
void test('completion: exclude later siblings and preserve existing colon', () => {
	const source = '{"version":1,"rules":[{"effect":"allow","targets":["read","reveal"]}]}';
	const offset = source.indexOf('read') + 2;
	const result = getPolicyCompletions(source, offset);
	assert.equal(
		result.items.some((item) => item.label === 'reveal'),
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
