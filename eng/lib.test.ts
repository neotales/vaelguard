import { test } from 'vael:test';
import assert from 'node:assert/strict';
import { chmodSync, isNotFoundError, isdirSync, mkdirSync, mkdtempSync, rmSync, statSync, writeTextFileSync } from 'vael:fs';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
	buildPathEnv,
	extractSetCookies,
	formatDuration,
	isMainModule,
	isTruthyEnv,
	parseFlags,
	resolveScriptArgv,
	ensurePrivateDir,
	isExecutableFileSync,
	removeIfExistsSync
} from './lib.ts';

test('parseFlags separates switches, values, and positionals', () => {
	const result = parseFlags(['--offline', '--target=linux', '-ab', 'file']);
	assert.equal(result.flags.has('--offline'), true);
	assert.equal(result.values.get('--target'), 'linux');
	assert.equal(result.flags.has('-a'), true);
	assert.equal(result.flags.has('-b'), true);
	assert.deepEqual(result.positionals, ['file']);
});

test('buildPathEnv retains PATH and adds existing user tool directories once', () => {
	const localBin = path.join(os.homedir(), '.local', 'bin');
	const entries = buildPathEnv(localBin).split(path.delimiter);
	assert.equal(entries.filter((entry) => entry === localBin).length, 1);
	for (const dir of [path.join(os.homedir(), '.vael', 'bin'), path.join(os.homedir(), '.local', 'share', 'mise', 'shims')]) {
		if (isdirSync(dir)) assert.equal(entries.includes(dir), true);
	}
});

test('ensurePrivateDir creates a private directory', () => {
	const dir = mkdtempSync({ prefix: 'vaelguard-private-' });
	try {
		const nested = path.join(dir, 'private');
		ensurePrivateDir(nested);
		assert.equal(statSync(nested).isDirectory, true);
		if (process.platform !== 'win32') {
			assert.equal((statSync(nested).mode ?? 0) & 0o777, 0o700);
			chmodSync(nested, 0o755);
			ensurePrivateDir(nested);
			assert.equal((statSync(nested).mode ?? 0) & 0o777, 0o700);
		}
	} finally {
		rmSync(dir, { recursive: true });
	}
});

test('removeIfExistsSync ignores missing paths and removes existing paths', () => {
	const dir = mkdtempSync({ prefix: 'vaelguard-remove-' });
	const file = path.join(dir, 'file');
	try {
		writeTextFileSync(file, 'test');
		const nested = path.join(dir, 'nested', 'child');
		mkdirSync(nested, { recursive: true });
		writeTextFileSync(path.join(nested, 'file'), 'test');
		removeIfExistsSync(path.join(dir, 'nested'), { recursive: true });
		assert.throws(() => statSync(path.join(dir, 'nested')), (error) => isNotFoundError(error));
		removeIfExistsSync(file);
		assert.throws(() => statSync(file), (error) => isNotFoundError(error));
		removeIfExistsSync(file);
	} finally {
		rmSync(dir, { recursive: true });
	}
});

test('isExecutableFileSync checks executable files', () => {
	const dir = mkdtempSync({ prefix: 'vaelguard-executable-' });
	const file = path.join(dir, 'program');
	try {
		writeTextFileSync(file, 'test');
		if (process.platform !== 'win32') chmodSync(file, 0o700);
		assert.equal(isExecutableFileSync(file), true);
		const directory = path.join(dir, 'directory');
		mkdirSync(directory);
		assert.equal(isExecutableFileSync(directory), false);
		assert.equal(isExecutableFileSync(path.join(dir, 'missing')), false);
	} finally {
		rmSync(dir, { recursive: true });
	}
});

test('formatDuration uses milliseconds and seconds', () => {
	assert.equal(formatDuration(12.4), '12ms');
	assert.equal(formatDuration(1500), '1.50s');
});

test('isTruthyEnv accepts common truthy values and rejects falsey values', () => {
	for (const value of ['1', ' true ', 'YES', 'on']) assert.equal(isTruthyEnv(value), true);
	for (const value of [undefined, '', '0', 'false', 'no']) assert.equal(isTruthyEnv(value), false);
});

test('resolveScriptArgv removes VaelJS KEY=VALUE prefixes and combines configured args', () => {
	assert.deepEqual(
		resolveScriptArgv(undefined, ['vjs', 'VAELGUARD_OFFLINE=1', 'eng/build.vts', '--help']),
		['--help']
	);
	const previous = process.env.VAELGUARD_TEST_ARGS;
	process.env.VAELGUARD_TEST_ARGS = '--offline --skip-desktop';
	try {
		assert.deepEqual(resolveScriptArgv('VAELGUARD_TEST_ARGS', ['vjs', 'eng/test.vts']), [
			'--offline',
			'--skip-desktop'
		]);
	} finally {
		if (previous === undefined) delete process.env.VAELGUARD_TEST_ARGS;
		else process.env.VAELGUARD_TEST_ARGS = previous;
	}
});

test('isMainModule finds the entry path even when env prefixes precede it', () => {
	const modulePath = path.join(path.dirname(fileURLToPath(import.meta.url)), 'lib.ts');
	const moduleUrl = pathToFileURL(modulePath).href;
	assert.equal(isMainModule(moduleUrl, ['vjs', 'VAELGUARD_OFFLINE=1', modulePath]), true);
	assert.equal(isMainModule(pathToFileURL(path.resolve('lib.ts')).href, ['vjs', 'lib.ts']), true);
	assert.equal(isMainModule(moduleUrl, ['vjs', 'VAELGUARD_OFFLINE=1', '/repo/other.ts']), false);
});

test('extractSetCookies handles getSetCookie, plain headers and combined cookie strings', () => {
	assert.deepEqual(extractSetCookies({
		getSetCookie: () => ['neotales.csrf=a; Path=/', 'neotales.session=b; Path=/'],
		get: () => null
	} as unknown as Headers), ['neotales.csrf=a; Path=/', 'neotales.session=b; Path=/']);
	assert.deepEqual(
		extractSetCookies({ 'set-cookie': 'neotales.csrf=a; Path=/, neotales.session=b; Path=/' }),
		['neotales.csrf=a; Path=/', 'neotales.session=b; Path=/']
	);
});
