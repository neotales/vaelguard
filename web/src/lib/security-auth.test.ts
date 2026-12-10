import assert from 'node:assert/strict';
import test from 'node:test';
import { parseAuthMode } from './api.ts';
import { SecretBuffer, wipeBuffers } from './secret-buffer.ts';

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
