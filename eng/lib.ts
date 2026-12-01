import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const REPO_ROOT: string = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
export const MISE_SHIMS_DIR = '/home/dev/.local/share/mise/shims';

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

/** Return true when `--offline` is passed or `VAELSGUARD_OFFLINE` is `1`/`true`. */
export function hasOfflineFlag(parsed?: ParsedFlags): boolean {
	if (parsed?.flags.has('--offline')) {
		return true;
	}
	const raw = process.env.VAELSGUARD_OFFLINE?.trim().toLowerCase();
	return raw === '1' || raw === 'true';
}

/** Build a `PATH` string that includes `/home/dev/.local/share/mise/shims` if present. */
export function buildPathEnv(basePath: string | undefined = process.env.PATH): string {
	const entries = (basePath ?? '').split(path.delimiter).filter((p) => p.length > 0);
	if (fs.existsSync(MISE_SHIMS_DIR) && !entries.includes(MISE_SHIMS_DIR)) {
		entries.unshift(MISE_SHIMS_DIR);
	}
	return entries.join(path.delimiter);
}

/** Resolve an executable on `PATH` or `/home/dev/.local/share/mise/shims`, returning `null` if not found. */
export function tryFindBin(name: string): string | null {
	const extensions =
		process.platform === 'win32' && path.extname(name) === ''
			? ['', '.exe', '.cmd', '.bat']
			: [''];

	if (name.includes(path.sep) || name.includes('/')) {
		for (const ext of extensions) {
			const candidate = `${name}${ext}`;
			try {
				const stat = fs.statSync(candidate);
				if (!stat.isFile()) {
					continue;
				}
				if (process.platform !== 'win32') {
					fs.accessSync(candidate, fs.constants.X_OK);
				}
				return candidate;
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
				const stat = fs.statSync(candidate);
				if (!stat.isFile()) {
					continue;
				}
				if (process.platform !== 'win32') {
					fs.accessSync(candidate, fs.constants.X_OK);
				}
				return candidate;
			} catch {
				// Continue searching PATH directories.
			}
		}
	}
	return null;
}

/** Resolve an executable on `PATH` or `/home/dev/.local/share/mise/shims`. */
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
		const detail = result.stderr.trim() || result.stdout.trim() || `exit code ${result.code}`;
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
			const resp = await fetch(url, { redirect: 'manual' });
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

/** Create a directory recursively and enforce `0o700` permissions. */
export function ensureDir0700(dir: string): void {
	fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
	fs.chmodSync(dir, 0o700);
}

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
