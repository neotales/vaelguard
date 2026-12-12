import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { chmodSync, isdirSync, isNotFoundError, mkdirSync, rmSync, statSync } from 'vael:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { Buffer } from 'node:buffer';
import { performance } from 'node:perf_hooks';
import { setTimeout, clearTimeout } from 'node:timers';
import { fileURLToPath } from 'node:url';
import { fetch } from 'vael:fetch';
import { isAvailable as unixSignalsAvailable, kill as unixKill } from 'vael:unix/signals';

export const REPO_ROOT: string = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const MISE_SHIMS_DIR = path.join(os.homedir(), '.local', 'share', 'mise', 'shims');

export interface ParsedFlags {
	flags: Set<string>;
	values: Map<string, string>;
	positionals: string[];
}

export interface RunOptions {
	cwd?: string;
	env?: Record<string, string | undefined>;
}

export interface RunCaptureOptions extends RunOptions {
	stdin?: string;
	allowFailure?: boolean;
}

export interface StepResult {
	title: string;
	durationMs: number;
}

export interface CaptureResult {
	code: number;
	stdout: string;
	stderr: string;
	durationMs: number;
}

/** Parse common truthy environment values. */
export function isTruthyEnv(value: string | null | undefined): boolean {
	return typeof value === 'string' && ['1', 'true', 'yes', 'on'].includes(value.trim().toLowerCase());
}

/** Get script arguments, excluding VaelJS KEY=VALUE prefixes. */
export function resolveScriptArgv(envArgsName?: string, argv: readonly string[] = process.argv): string[] {
	const scriptIndex = argv.findIndex((arg) => arg.endsWith('.vts') || arg.endsWith('.ts'));
	const cliArgs = (scriptIndex >= 0 ? argv.slice(scriptIndex + 1) : argv.slice(2))
		.filter((arg) => !/^[A-Za-z_][A-Za-z0-9_]*=.*/.test(arg));
	const envArgs = envArgsName ? (process.env[envArgsName] ?? '').trim().split(/\s+/).filter(Boolean) : [];
	return [...envArgs, ...cliArgs];
}

/** Match this module against any script-like process argument. */
export function isMainModule(moduleUrl: string, argv: readonly string[] = process.argv): boolean {
	const modulePath = path.resolve(fileURLToPath(moduleUrl));
	return argv.slice(1).some((arg) =>
		!arg.startsWith('-') && !/^[A-Za-z_][A-Za-z0-9_]*=.*/.test(arg) && path.resolve(arg) === modulePath
	);
}

/** Extract cookies from the Response header interfaces exposed by supported runtimes. */
export function extractSetCookies(headers: Headers | Record<string, unknown>): string[] {
	const headerBag = headers as Headers & { getSetCookie?: () => string[] };
	if (typeof headerBag.getSetCookie === 'function') {
		const values = headerBag.getSetCookie();
		if (values.length) return values;
	}
	const raw = typeof headerBag.get === 'function'
		? headerBag.get('set-cookie')
		: (headers as Record<string, unknown>)['set-cookie'] ?? (headers as Record<string, unknown>)['Set-Cookie'];
	if (Array.isArray(raw)) return raw.filter((value): value is string => typeof value === 'string');
	if (typeof raw === 'string') return raw.split(/,(?=\s*[^;,]+=)/).map((value) => value.trim());
	return [];
}

/** Stop a child gracefully when Unix signals are available, then force-kill on timeout. */
export async function stopChildProcess(child: ChildProcess, timeoutMs = 3000): Promise<void> {
	if (child.exitCode !== null || child.signalCode !== null) return;
	if (unixSignalsAvailable() && child.pid !== undefined) unixKill(child.pid, 'SIGTERM');
	else child.kill();
	await new Promise<void>((resolve) => {
		const timer = setTimeout(resolve, timeoutMs);
		child.once('exit', () => {
			clearTimeout(timer);
			resolve();
		});
	});
	if (child.exitCode === null && child.signalCode === null) child.kill();
}

/** Parse CLI arguments into boolean flags (`--flag`), key-value pairs (`--key=val`), and positionals. */
export function parseFlags(argv: readonly string[] = process.argv.slice(2)): ParsedFlags {
	const flags = new Set<string>();
	const values = new Map<string, string>();
	const positionals: string[] = [];

	for (const arg of argv) {
		if (arg === '--') {
			continue;
		}
		if (arg.startsWith('--')) {
			const eqIdx = arg.indexOf('=');
			if (eqIdx !== -1) {
				const key = arg.slice(0, eqIdx);
				const val = arg.slice(eqIdx + 1);
				flags.add(key);
				values.set(key, val);
			} else {
				flags.add(arg);
			}
		} else if (arg.startsWith('-') && arg.length > 1) {
			for (const ch of arg.slice(1)) {
				flags.add(`-${ch}`);
			}
		} else {
			positionals.push(arg);
		}
	}

	return { flags, values, positionals };
}

/** Return true when `--offline` is passed or `VAELGUARD_OFFLINE` is `1`/`true`. */
export function hasOfflineFlag(parsed?: ParsedFlags): boolean {
	if (parsed?.flags.has('--offline')) {
		return true;
	}
	const raw = typeof process.env.VAELGUARD_OFFLINE === 'string'
		? process.env.VAELGUARD_OFFLINE.trim().toLowerCase()
		: '';
	return raw === '1' || raw === 'true';
}

/** Build a PATH including installed user-local tool directories when present. */
export function buildPathEnv(basePath: string | undefined = process.env.PATH): string {
	const entries = (basePath ?? '').split(path.delimiter).filter((p) => p.length > 0);
	const candidates = [MISE_SHIMS_DIR, path.join(os.homedir(), '.vael', 'bin'), path.join(os.homedir(), '.local', 'bin')];
	for (const candidate of candidates.reverse()) {
		try {
			if (isdirSync(candidate) && !entries.includes(candidate)) entries.unshift(candidate);
		} catch {
			// Missing or inaccessible optional PATH additions are ignored.
		}
	}
	return entries.join(path.delimiter);
}

/** Resolve an executable on the augmented PATH, returning `null` if not found. */
export function tryFindBin(name: string): string | null {
	const extensions =
		process.platform === 'win32' && path.extname(name) === ''
			? ['', '.exe', '.cmd', '.bat']
			: [''];

	if (name.includes(path.sep) || name.includes('/')) {
		for (const ext of extensions) {
			const candidate = `${name}${ext}`;
			try {
				if (isExecutableFileSync(candidate)) return candidate;
			} catch {
				// Try next extension.
			}
		}
		return null;
	}

	const searchDirs = buildPathEnv()
		.split(path.delimiter)
		.filter((d) => d.length > 0);
	for (const dir of searchDirs) {
		for (const ext of extensions) {
			const candidate = path.join(dir, `${name}${ext}`);
			try {
				if (isExecutableFileSync(candidate)) return candidate;
			} catch {
				// Continue searching PATH directories.
			}
		}
	}
	return null;
}

/** Resolve an executable on the augmented PATH. */
export function findBin(name: string): string {
	const resolved = tryFindBin(name);
	if (resolved === null) {
		throw new Error(`Required binary not found on PATH or ${MISE_SHIMS_DIR}: ${name}`);
	}
	return resolved;
}

function mergeEnv(extra?: Record<string, string | undefined>): NodeJS.ProcessEnv {
	const merged: NodeJS.ProcessEnv = { ...process.env };
	if (extra) {
		for (const [key, val] of Object.entries(extra)) {
			if (val === undefined) {
				delete merged[key];
			} else {
				merged[key] = val;
			}
		}
	}
	merged.PATH = buildPathEnv(merged.PATH);
	return merged;
}

/** Run a command with inherited stdio, stream output live, track duration, and throw on non-zero exit. */
export async function runStep(
	title: string,
	cmd: string,
	args: readonly string[],
	opts: RunOptions = {}
): Promise<StepResult> {
	const bin = findBin(cmd);
	const cwd = opts.cwd ?? REPO_ROOT;
	const env = mergeEnv(opts.env);

	console.log(`\n==> ${title}`);
	console.log(`    $ ${cmd} ${args.join(' ')}`);

	const start = performance.now();
	const code = await new Promise<number>((resolve, reject) => {
		const child = spawn(bin, [...args], {
			cwd,
			env,
			stdio: 'inherit'
		});
		child.on('error', (err) => {
			reject(new Error(`${title} failed to spawn ${cmd}: ${err.message}`));
		});
		child.on('close', (exitCode, signal) => {
			if (signal) {
				reject(new Error(`${title} terminated by signal ${signal}`));
				return;
			}
			resolve(exitCode ?? 1);
		});
	});

	const durationMs = performance.now() - start;
	if (code !== 0) {
		throw new Error(`${title} failed with exit code ${code} (${formatDuration(durationMs)})`);
	}
	console.log(`    ok (${formatDuration(durationMs)})`);
	return { title, durationMs };
}

/** Run a command and capture stdout/stderr without logging sensitive arguments or environment values. */
export async function runCapture(
	cmd: string,
	args: readonly string[],
	opts: RunCaptureOptions = {}
): Promise<CaptureResult> {
	const bin = findBin(cmd);
	const cwd = opts.cwd ?? REPO_ROOT;
	const env = mergeEnv(opts.env);

	const start = performance.now();
	const result = await new Promise<{ code: number; stdout: string; stderr: string }>(
		(resolve, reject) => {
			const child = spawn(bin, [...args], {
				cwd,
				env,
				stdio: ['pipe', 'pipe', 'pipe']
			});

			const stdoutChunks: Buffer[] = [];
			const stderrChunks: Buffer[] = [];

			child.stdout.on('data', (chunk: Buffer) => {
				stdoutChunks.push(chunk);
			});
			child.stderr.on('data', (chunk: Buffer) => {
				stderrChunks.push(chunk);
			});
			child.on('error', (err) => {
				reject(new Error(`Failed to spawn ${path.basename(cmd)}: ${err.message}`));
			});
			child.on('close', (exitCode, signal) => {
				if (signal) {
					reject(new Error(`${path.basename(cmd)} terminated by signal ${signal}`));
					return;
				}
				resolve({
					code: exitCode ?? 1,
					stdout: Buffer.concat(stdoutChunks).toString('utf8'),
					stderr: Buffer.concat(stderrChunks).toString('utf8')
				});
			});

			if (opts.stdin !== undefined) {
				child.stdin.end(opts.stdin);
			} else {
				child.stdin.end();
			}
		}
	);

	const durationMs = performance.now() - start;
	if (result.code !== 0 && !opts.allowFailure) {
		const sub = args.find((a) => !a.startsWith('-')) ?? '';
		const detail = String(result.stderr ?? '').trim() || String(result.stdout ?? '').trim() || `exit code ${result.code}`;
		throw new Error(
			`${path.basename(cmd)}${sub ? ` ${sub}` : ''} failed (exit ${result.code}): ${detail}`
		);
	}

	return {
		code: result.code,
		stdout: result.stdout,
		stderr: result.stderr,
		durationMs
	};
}

/** Poll an HTTP endpoint until it returns a 2xx response or throw after `timeoutMs`. */
export async function waitForHttp(url: string, timeoutMs: number): Promise<Response> {
	const deadline = Date.now() + timeoutMs;
	let lastError = 'no response';

	while (Date.now() < deadline) {
		try {
			const resp = await fetch(url, { allowPrivateIps: true, timeoutMs: 1500 });
			if (resp.ok) {
				return resp;
			}
			lastError = `HTTP ${resp.status}`;
		} catch (err) {
			lastError = err instanceof Error ? err.message : String(err);
		}
		await new Promise<void>((resolve) => {
			setTimeout(resolve, 150);
		});
	}

	throw new Error(`Timed out after ${timeoutMs}ms waiting for ${url} (last error: ${lastError})`);
}

/** Remove a path if present, optionally recursing into directories. */
export function removeIfExistsSync(p: string, options?: { recursive?: boolean }): void {
	try {
		rmSync(p, options?.recursive !== undefined ? { recursive: options.recursive } : undefined);
	} catch (error) {
		if (!isNotFoundError(error)) throw error;
	}
}

/** Return whether a path exists as an executable regular file. */
export function isExecutableFileSync(p: string): boolean {
	try {
		const info = statSync(p);
		return info.isFile && (process.platform === 'win32' || ((info.mode ?? 0) & 0o111) !== 0);
	} catch (error) {
		if (isNotFoundError(error)) return false;
		throw error;
	}
}

/** Create a directory recursively and enforce `0o700` permissions. */
export function ensurePrivateDir(dir: string): void {
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	if (process.platform !== 'win32') chmodSync(dir, 0o700);
}

/** Create or tighten a private directory to `0o700`. */
export const ensureDir0700 = ensurePrivateDir;

/** Verify that `host:port` is not already accepting connections before starting a local server. */
export async function checkPortFree(host: string, port: number): Promise<void> {
	const inUse = await new Promise<boolean>((resolve) => {
		const socket = net.createConnection({ host, port });
		socket.setTimeout(500);
		socket.once('connect', () => {
			socket.destroy();
			resolve(true);
		});
		socket.once('timeout', () => {
			socket.destroy();
			resolve(false);
		});
		socket.once('error', () => {
			socket.destroy();
			resolve(false);
		});
	});

	if (inUse) {
		throw new Error(
			`Port ${host}:${port} is already in use. Stop the existing listener before starting the demo.`
		);
	}
}

export function formatDuration(ms: number): string {
	if (ms < 1000) {
		return `${Math.round(ms)}ms`;
	}
	return `${(ms / 1000).toFixed(2)}s`;
}

export function printStepSummary(heading: string, results: readonly StepResult[]): void {
	const totalMs = results.reduce((sum, r) => sum + r.durationMs, 0);
	const nameWidth = Math.max(24, ...results.map((r) => r.title.length));

	console.log(`\n${heading}`);
	console.log(`${'Step'.padEnd(nameWidth)}  Status  Duration`);
	console.log(`${'-'.repeat(nameWidth)}  ------  --------`);
	for (const r of results) {
		console.log(`${r.title.padEnd(nameWidth)}  PASS    ${formatDuration(r.durationMs)}`);
	}
	console.log(`${'-'.repeat(nameWidth)}  ------  --------`);
	console.log(`${'Total'.padEnd(nameWidth)}  PASS    ${formatDuration(totalMs)}`);
}
