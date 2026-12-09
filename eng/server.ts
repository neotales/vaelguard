import { randomBytes } from 'vael:crypto';
import { run } from 'vael:exec';
import { fetch } from 'vael:fetch';
import { chmodSync, closeSync, existsSync, lstatSync, mkdirSync, openSync, readFileSync, writeSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const help = `Usage: VAELGUARD_SERVER_ARGS="COMMAND [OPTIONS]" vjs eng/server.ts

Commands: up, down, logs, status, build, dev, help
Options: --db sqlite|postgres|mysql|mariadb, --port PORT,
         --env-file PATH, --build (up), --volumes (down)

vaeljs alpha.11 does not pass command-line arguments to scripts.
`;

function hex(length: number): string {
	return Array.from(randomBytes(length), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function createEnv(file: string, db: string): void {
	if (existsSync(file)) return;
	mkdirSync(path.dirname(file), { recursive: true });
	const pass = hex(24);
	const dbPass = hex(24);
	const rootPass = hex(24);
	const url = db === 'sqlite' ? '' :
		`${db === 'postgres' ? 'postgres' : 'mysql'}://vaelguard:${dbPass}@${db}:${db === 'postgres' ? 5432 : 3306}/vaelguard`;
	const content = [
		`VAELGUARD_DB_KIND=${db}`,
		`VAELGUARD_AUTH_KEY=${hex(32)}`,
		'VAELGUARD_ADMIN_EMAIL=admin@vaelguard.local',
		`VAELGUARD_ADMIN_PASSWORD=${pass}`,
		`VAELGUARD_DB_PASSWORD=${dbPass}`,
		`VAELGUARD_DB_ROOT_PASSWORD=${rootPass}`,
		`VAELGUARD_DATABASE_URL=${url}`,
		''
	].join('\n');
	const fd = openSync(file, 'wx', 0o600);
	try {
		let offset = 0;
		while (offset < content.length) {
			const count = writeSync(fd, content.slice(offset));
			if (count <= 0) throw new Error('Could not write credentials file');
			offset += count;
		}
	} finally {
		closeSync(fd);
	}
	console.log(`Created ${file} (keep it private and back it up).`);
	console.log(`Initial administrator: admin@vaelguard.local\nInitial password: ${pass}`);
}

function readEnv(file: string): Record<string, string> {
	const result: Record<string, string> = {};
	for (const line of readFileSync(file, 'utf8').split('\n')) {
		const index = line.indexOf('=');
		if (index > 0 && !line.startsWith('#')) result[line.slice(0, index)] = line.slice(index + 1);
	}
	return result;
}

function configForPort(port: number): string {
	return [
		`allowed_hosts = ["127.0.0.1:8787", "127.0.0.1:${port}", "localhost:${port}", "[::1]:${port}"]`,
		`allowed_origins = ["http://127.0.0.1:${port}", "http://localhost:${port}", "http://[::1]:${port}"]`,
		''
	].join('\n');
}

function ensureConfig(file: string, port: number): void {
	const content = configForPort(port);
	mkdirSync(path.dirname(file), { recursive: true });
	if (existsSync(file)) {
		const info = lstatSync(file);
		if (!info.isFile() || (info.mode & 0o004) === 0 || readFileSync(file, 'utf8') !== content) {
			throw new Error(`Unexpected existing config: ${file}; refusing to overwrite it`);
		}
		return;
	}
	const fd = openSync(file, 'wx', 0o644);
	try {
		let offset = 0;
		while (offset < content.length) {
			const count = writeSync(fd, content.slice(offset));
			if (count <= 0) throw new Error('Could not write server config');
			offset += count;
		}
	} finally {
		closeSync(fd);
	}
	chmodSync(file, 0o644);
}

async function command(program: string, args: string[], env: Record<string, string> = {}, cwd = root): Promise<void> {
	const result = await run(program, args, { cwd, env, stdin: 'inherit', stdout: 'inherit', stderr: 'inherit' });
	if (!result.success) throw new Error(`${program} failed (exit ${result.code})`);
}

async function health(port: number): Promise<boolean> {
	try {
		const result = await fetch(`http://127.0.0.1:${port}/health`, {
			allowPrivateIps: true, timeoutMs: 1500, maxRedirects: 0,
			headers: { Host: `127.0.0.1:${port}` }
		});
		return result.status === 200;
	} catch {
		return false;
	}
}

async function main(): Promise<void> {
	const args = (process.env.VAELGUARD_SERVER_ARGS ?? '').trim().split(/\s+/).filter(Boolean);
	const action = args.shift() ?? 'help';
	const values: Record<string, string> = {};
	const flags = new Set<string>();
	while (args.length) {
		const option = args.shift()!;
		if (option === '--build' || option === '--volumes') flags.add(option);
		else if (['--db', '--port', '--env-file'].includes(option) && args.length) values[option] = args.shift()!;
		else throw new Error(`Unknown or incomplete option: ${option}`);
	}
	if (action === 'help' || action === '--help') { console.log(help); return; }
	const db = values['--db'] ?? 'sqlite';
	if (!['sqlite', 'postgres', 'mysql', 'mariadb'].includes(db)) throw new Error('Unsupported database');
	const portText = values['--port'] ?? '8787';
	const port = Number(portText);
	if (!/^\d+$/.test(portText) || !Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Invalid port');
	if (action === 'status') {
		if (!(await health(port))) throw new Error(`No healthy server at 127.0.0.1:${port}`);
		console.log(`Healthy: http://127.0.0.1:${port}/health`);
		return;
	}
	if (action === 'build') return command('docker', ['build', '-t', 'vaelguard-server:local', '.']);
	const file = path.resolve(root, values['--env-file'] ?? (action === 'dev' ? '.vaelguard/dev.env' : '.vaelguard/server.env'));
	if (action === 'up' || action === 'dev') createEnv(file, db);
	if (!existsSync(file)) throw new Error(`Missing ${file}; run up first`);
	const info = lstatSync(file);
	if (!info.isFile() || (process.platform !== 'win32' && (info.mode & 0o077) !== 0)) {
		throw new Error('Env file must be a regular file inaccessible to group and others');
	}
	const env = readEnv(file);
	if (!env.VAELGUARD_AUTH_KEY || !env.VAELGUARD_ADMIN_EMAIL || !env.VAELGUARD_ADMIN_PASSWORD) {
		throw new Error('Env file is incomplete; restore it from a backup or create a new one');
	}
	if (env.VAELGUARD_DB_KIND !== db) throw new Error('Database does not match the existing env file; use a separate env file');
	const config = path.join(path.dirname(file), `server-${port}.toml`);
	if (action === 'up') ensureConfig(config, port);
	const composeEnv = { VAELGUARD_PORT: portText, VAELGUARD_ENV_FILE: file, VAELGUARD_CONFIG_FILE: config };
	const base = ['compose', '--env-file', file, ...(db === 'sqlite' ? [] : ['--profile', db])];
	const service = db === 'sqlite' ? 'vaelguard' : `vaelguard-${db}`;
	if (action === 'up') {
		await command('docker', [...base, 'up', '-d', ...(flags.has('--build') ? ['--build'] : []), service], composeEnv);
		for (let attempt = 0; attempt < 90; attempt++) {
			if (await health(port)) {
				console.log(`Server ready: http://127.0.0.1:${port}/`);
				console.log('Sign in via the web UI and create an API key, then:');
				console.log(`  VAELGUARD_API_KEY='<your-api-key>' vaelguard --server http://127.0.0.1:${port} vault list`);
				return;
			}
			await new Promise((resolve) => setTimeout(resolve, 1000));
		}
		throw new Error('Server did not become healthy; inspect logs');
	}
	if (action === 'down') return command('docker', [...base, 'down', ...(flags.has('--volumes') ? ['--volumes'] : [])], composeEnv);
	if (action === 'logs') return command('docker', [...base, 'logs', '-f', service], composeEnv);
	if (action === 'dev') {
		if (port !== 8787) throw new Error('dev currently requires port 8787 (host/origin allowlists need TOML configuration)');
		if (db !== 'sqlite') {
			await command('docker', [...base, 'up', '-d', '--wait', db], composeEnv);
			env.VAELGUARD_DATABASE_URL = env.VAELGUARD_DATABASE_URL.replace(`@${db}:`, '@127.0.0.1:');
			const hostPort = process.env.VAELGUARD_DB_PORT;
			if (hostPort) {
				const number = Number(hostPort);
				if (!/^\d+$/.test(hostPort) || number < 1 || number > 65535) throw new Error('Invalid VAELGUARD_DB_PORT');
				env.VAELGUARD_DATABASE_URL = env.VAELGUARD_DATABASE_URL.replace(
					`@127.0.0.1:${db === 'postgres' ? 5432 : 3306}/`, `@127.0.0.1:${hostPort}/`
				);
			}
		}
		const dir = path.join(root, '.vaelguard');
		mkdirSync(dir, { recursive: true });
		await command('cargo', ['run', '--locked', '--manifest-path', path.join(root, 'Cargo.toml'), '-p', 'vaelguard-server'], { ...env, VAELGUARD_LISTEN: `127.0.0.1:${port}` }, dir);
		return;
	}
	throw new Error(`Unknown command: ${action}`);
}

main().catch((error: unknown) => {
	console.error(error instanceof Error ? error.message : String(error));
	process.exitCode = 1;
});
