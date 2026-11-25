import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
	REPO_ROOT,
	buildPathEnv,
	checkPortFree,
	ensureDir0700,
	findBin,
	hasOfflineFlag,
	parseFlags,
	runCapture,
	runStep,
	waitForHttp
} from './lib.ts';

const DEMO_HOST = '127.0.0.1';
const DEMO_PORT = 8787;
const DEMO_URL = `http://${DEMO_HOST}:${DEMO_PORT}`;
const DEMO_DIR = path.join(REPO_ROOT, '.demo');
const FIXTURES_DIR = path.join(DEMO_DIR, 'fixtures');
const KEYS_FILE = path.join(DEMO_DIR, 'demo-keys.json');
const SERVER_LOG = path.join(DEMO_DIR, 'server.log');
const LOCAL_DB = path.join(DEMO_DIR, 'local-personal.sqlite');
const LOCAL_BACKUP_DB = path.join(DEMO_DIR, 'local-personal-backup.sqlite');
const USB_KEYFILE = path.join(DEMO_DIR, 'usb-keyfile.bin');
const LITESTREAM_CFG = path.join(DEMO_DIR, 'litestream.yml');

const ADMIN_EMAIL = 'admin@demo.vaelsguard.local';
const ADMIN_PASS = 'DemoAdminPass!2026';
const MEMBER_EMAIL = 'dev@demo.vaelsguard.local';
const MEMBER_PASS = 'DemoMemberPass!2026';
const UNLOCK_PASSPHRASE = 'DemoUnlockPassphrase!2026';
const LOCAL_PASSPHRASE = 'DemoLocalPassphrase!2026';

interface DemoKeys {
	cliKeyId: string;
	cliKey: string;
	ciKeyId: string;
	ciKey: string;
}

interface HealthDto {
	status: string;
	vault: boolean;
	locked?: boolean | null;
}

interface SystemStatusDto {
	locked: boolean;
	kek_id?: string | null;
	db_mode?: string;
}

interface ApiKeyInfo {
	id: string;
	name: string;
	scopes: string[];
	revoked_at?: string | null;
}

interface CreateApiKeyResponse {
	api_key: ApiKeyInfo;
	key: string;
}

interface MemberInfo {
	user_id: string;
	email: string;
	status: string;
	roles: string[];
}

interface VaultInfo {
	id: string;
	slug: string;
	name: string;
}

interface ItemSummary {
	id: string;
	path: string;
	item_kind: string;
}

interface ItemLinkInfo {
	link_kind: string;
	source_id: string;
	target_id: string;
}

class SessionClient {
	private sessionCookie = '';
	private csrfToken = '';

	private captureCookies(resp: Response): void {
		const setCookies =
			typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
		for (const raw of setCookies) {
			const pair = raw.split(';', 1)[0] ?? '';
			const eqIdx = pair.indexOf('=');
			if (eqIdx <= 0) {
				continue;
			}
			const name = pair.slice(0, eqIdx).trim();
			const value = pair.slice(eqIdx + 1).trim();
			if (name === 'neotales.csrf' && value.length > 0) {
				this.csrfToken = value;
			} else if (name === 'neotales.session' && value.length > 0) {
				this.sessionCookie = value;
			}
		}
	}

	private cookieHeader(): string {
		const parts: string[] = [];
		if (this.sessionCookie) {
			parts.push(`neotales.session=${this.sessionCookie}`);
		}
		if (this.csrfToken) {
			parts.push(`neotales.csrf=${this.csrfToken}`);
		}
		return parts.join('; ');
	}

	async request(method: string, reqPath: string, body?: unknown): Promise<Response> {
		const headers: Record<string, string> = {};
		const cookie = this.cookieHeader();
		if (cookie) {
			headers.Cookie = cookie;
		}
		if (method !== 'GET' && method !== 'HEAD') {
			headers.Origin = DEMO_URL;
			if (this.csrfToken) {
				headers['x-csrf-token'] = this.csrfToken;
			}
		}
		let serializedBody: string | undefined;
		if (body !== undefined) {
			headers['Content-Type'] = 'application/json';
			serializedBody = JSON.stringify(body);
		}
		const resp = await fetch(`${DEMO_URL}${reqPath}`, {
			method,
			headers,
			body: serializedBody,
			redirect: 'manual'
		});
		this.captureCookies(resp);
		return resp;
	}

	async json<T>(method: string, reqPath: string, body?: unknown): Promise<T> {
		const resp = await this.request(method, reqPath, body);
		const text = await resp.text();
		if (!resp.ok) {
			throw new Error(`${method} ${reqPath} failed (${resp.status}): ${text}`);
		}
		return text.length > 0 ? (JSON.parse(text) as T) : (undefined as T);
	}

	async signIn(email: string, password: string): Promise<void> {
		const sessionProbe = await this.request('GET', '/session');
		if (!sessionProbe.ok && sessionProbe.status !== 401) {
			throw new Error(`GET /session failed (${sessionProbe.status})`);
		}
		if (!this.csrfToken) {
			throw new Error('Server did not return neotales.csrf cookie on GET /session');
		}
		const resp = await this.request('POST', '/sign-in', { email, password });
		if (!resp.ok) {
			const text = await resp.text();
			throw new Error(`POST /sign-in failed (${resp.status}): ${text}`);
		}
	}
}

function printHelp(): void {
	console.log(`Usage: node --experimental-strip-types eng/demo.ts [options]

Options:
  --reset      Wipe .demo/ before starting and re-seed from scratch
  --smoke      Seed, run end-to-end verification, shut down server, clean .demo/, and exit 0
  --split-db   Store auth_* in .demo/vaelsguard.sqlite and vault_* in .demo/vaelsguard-vault.sqlite
  --offline    Pass --offline to Cargo if an auto-build is needed (also VAELSGUARD_OFFLINE=1)
  --no-build   Skip automatic build check for missing web/server/cli artifacts
  -h, --help   Show this help message
`);
}

async function ensureArtifactsBuilt(offline: boolean): Promise<void> {
	const webIndex = path.join(REPO_ROOT, 'web', 'build', 'index.html');
	const serverBin = path.join(REPO_ROOT, 'target', 'debug', 'vaelsguard-server');
	const cliBin = path.join(REPO_ROOT, 'target', 'debug', 'vaelsguard');
	const offlineArgs: string[] = offline ? ['--offline'] : [];

	if (!fs.existsSync(webIndex)) {
		await runStep('Demo preflight: Web UI static build', 'pnpm', ['build'], {
			cwd: path.join(REPO_ROOT, 'web'),
			env: { VAELSGUARD_UI: 'static' }
		});
	}
	if (!fs.existsSync(serverBin)) {
		await runStep('Demo preflight: vaelsguard-server (embed-ui)', 'cargo', [
			'build',
			'-p',
			'vaelsguard-server',
			'--features',
			'embed-ui',
			'--locked',
			...offlineArgs
		]);
	}
	if (!fs.existsSync(cliBin)) {
		await runStep('Demo preflight: vaelsguard CLI', 'cargo', [
			'build',
			'-p',
			'vaelsguard',
			'--locked',
			...offlineArgs
		]);
	}
}

function readServerLogTail(): string {
	try {
		const content = fs.readFileSync(SERVER_LOG, 'utf8');
		const lines = content.trim().split('\n');
		return lines.slice(-30).join('\n');
	} catch {
		return '(server.log unavailable)';
	}
}

function spawnServer(splitDb: boolean): {
	proc: ChildProcess;
	earlyExit: Promise<never>;
	stop: () => Promise<void>;
} {
	const serverBin = path.join(REPO_ROOT, 'target', 'debug', 'vaelsguard-server');
	const logFd = fs.openSync(SERVER_LOG, 'a', 0o600);

	const env: NodeJS.ProcessEnv = {
		...process.env,
		PATH: buildPathEnv(process.env.PATH),
		VAELSGUARD_ADMIN_EMAIL: ADMIN_EMAIL,
		VAELSGUARD_ADMIN_PASSWORD: ADMIN_PASS
	};
	if (splitDb) {
		env.VAELSGUARD_VAULT_DB = path.join(DEMO_DIR, 'vaelsguard-vault.sqlite');
	} else {
		delete env.VAELSGUARD_VAULT_DB;
	}

	const proc = spawn(serverBin, [], {
		cwd: DEMO_DIR,
		env,
		stdio: ['ignore', logFd, logFd]
	});
	fs.closeSync(logFd);

	let stopping = false;
	const earlyExit = new Promise<never>((_resolve, reject) => {
		proc.once('error', (err) => {
			reject(new Error(`vaelsguard-server failed to spawn: ${err.message}`));
		});
		proc.once('exit', (code, signal) => {
			if (!stopping) {
				reject(
					new Error(
						`vaelsguard-server exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})\n${readServerLogTail()}`
					)
				);
			}
		});
	});
	// Avoid unhandled rejection if the server exits cleanly after startup checks.
	earlyExit.catch(() => undefined);

	const stop = async (): Promise<void> => {
		if (stopping) {
			return;
		}
		stopping = true;
		if (proc.exitCode !== null || proc.signalCode !== null) {
			return;
		}
		await new Promise<void>((resolve) => {
			const timer = setTimeout(() => {
				if (proc.exitCode === null && proc.signalCode === null) {
					proc.kill('SIGKILL');
				}
			}, 3000);
			proc.once('exit', () => {
				clearTimeout(timer);
				resolve();
			});
			proc.kill('SIGTERM');
		});
	};

	return { proc, earlyExit, stop };
}

async function ensureDemoApiKeys(session: SessionClient): Promise<DemoKeys> {
	let cached: Partial<DemoKeys> = {};
	if (fs.existsSync(KEYS_FILE)) {
		try {
			cached = JSON.parse(fs.readFileSync(KEYS_FILE, 'utf8')) as Partial<DemoKeys>;
		} catch {
			cached = {};
		}
	}

	const listed = await session.json<{ api_keys: ApiKeyInfo[] }>('GET', '/api/v1/api-keys');
	const activeById = new Map<string, ApiKeyInfo>();
	for (const k of listed.api_keys) {
		if (!k.revoked_at) {
			activeById.set(k.id, k);
		}
	}

	let cliKeyId = cached.cliKeyId ?? '';
	let cliKey = cached.cliKey ?? '';
	if (!cliKey || !activeById.has(cliKeyId)) {
		const created = await session.json<CreateApiKeyResponse>('POST', '/api/v1/api-keys', {
			name: 'demo-cli',
			scopes: ['*']
		});
		cliKeyId = created.api_key.id;
		cliKey = created.key;
	}

	let ciKeyId = cached.ciKeyId ?? '';
	let ciKey = cached.ciKey ?? '';
	if (!ciKey || !activeById.has(ciKeyId)) {
		const created = await session.json<CreateApiKeyResponse>('POST', '/api/v1/api-keys', {
			name: 'demo-ci-readonly',
			scopes: ['vault:read']
		});
		ciKeyId = created.api_key.id;
		ciKey = created.key;
	}

	const keys: DemoKeys = { cliKeyId, cliKey, ciKeyId, ciKey };
	fs.writeFileSync(KEYS_FILE, `${JSON.stringify(keys, null, 2)}\n`, { mode: 0o600 });
	fs.chmodSync(KEYS_FILE, 0o600);
	return keys;
}

async function ensureDemoMember(session: SessionClient): Promise<void> {
	const membersResp = await session.json<{ members: MemberInfo[] }>('GET', '/api/v1/members');
	let member = membersResp.members.find((m) => m.email === MEMBER_EMAIL);
	let userId = member?.user_id;

	if (!userId) {
		const usersResp = await session.json<{ users: Array<{ id: string; email: string }> }>(
			'GET',
			'/users'
		);
		const existingUser = usersResp.users.find((u) => u.email === MEMBER_EMAIL);
		if (existingUser) {
			userId = existingUser.id;
		} else {
			const signedUp = await session.json<{ user: { id: string; email: string } }>(
				'POST',
				'/sign-up',
				{ email: MEMBER_EMAIL, password: MEMBER_PASS }
			);
			userId = signedUp.user.id;
		}

		await session.json('POST', '/memberships', {
			user_id: userId,
			status: 'active'
		});
		member = { user_id: userId, email: MEMBER_EMAIL, status: 'active', roles: [] };
	}

	if (!member?.roles.includes('member')) {
		await session.json('POST', `/api/v1/members/${userId}/roles`, { role: 'member' });
	}
}

async function ensureFixtures(): Promise<{
	certPemPath: string;
	tlsKeyPemPath: string;
	sshKeyPath: string;
	notePath: string;
}> {
	const certPemPath = path.join(FIXTURES_DIR, 'api-gateway.crt.pem');
	const tlsKeyPemPath = path.join(FIXTURES_DIR, 'api-gateway.key.pem');
	const sshKeyPath = path.join(FIXTURES_DIR, 'deploy-prod.ed25519');
	const notePath = path.join(FIXTURES_DIR, 'incident-recovery.md');

	if (!fs.existsSync(certPemPath) || !fs.existsSync(tlsKeyPemPath)) {
		let generated = false;
		try {
			findBin('openssl');
			await runCapture('openssl', [
				'req',
				'-x509',
				'-newkey',
				'ec',
				'-pkeyopt',
				'ec_paramgen_curve:prime256v1',
				'-nodes',
				'-keyout',
				tlsKeyPemPath,
				'-out',
				certPemPath,
				'-days',
				'730',
				'-subj',
				'/CN=api.demo.vaelsguard.local'
			]);
			generated = true;
		} catch {
			generated = false;
		}

		if (!generated) {
			const { privateKey } = crypto.generateKeyPairSync('ec', {
				namedCurve: 'prime256v1',
				privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
				publicKeyEncoding: { type: 'spki', format: 'pem' }
			});
			const placeholderDer = crypto.createHash('sha256').update('vaelsguard-demo-cert').digest();
			const b64 = placeholderDer.toString('base64');
			const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
			fs.writeFileSync(tlsKeyPemPath, privateKey, { mode: 0o600 });
			fs.writeFileSync(certPemPath, certPem, { mode: 0o644 });
		}
		fs.chmodSync(tlsKeyPemPath, 0o600);
		fs.chmodSync(certPemPath, 0o644);
	}

	if (!fs.existsSync(sshKeyPath)) {
		let generated = false;
		try {
			findBin('ssh-keygen');
			await runCapture('ssh-keygen', [
				'-t',
				'ed25519',
				'-N',
				'',
				'-C',
				'deploy@prod-infra',
				'-f',
				sshKeyPath
			]);
			generated = true;
		} catch {
			generated = false;
		}

		if (generated) {
			// pem_rfc7468 requires strict 64-char base64 lines; ssh-keygen writes 70-char lines.
			const rawPem = fs.readFileSync(sshKeyPath, 'utf8');
			const lines = rawPem
				.replace(/\r/g, '')
				.split('\n')
				.map((l) => l.trim())
				.filter((l) => l.length > 0 && !l.startsWith('-----'));
			const b64 = lines.join('');
			const wrapped = b64.match(/.{1,64}/g)?.join('\n') ?? b64;
			fs.writeFileSync(
				sshKeyPath,
				`-----BEGIN OPENSSH PRIVATE KEY-----\n${wrapped}\n-----END OPENSSH PRIVATE KEY-----\n`,
				{ mode: 0o600 }
			);
		} else {
			fs.writeFileSync(sshKeyPath, crypto.randomBytes(32), { mode: 0o600 });
		}
		fs.chmodSync(sshKeyPath, 0o600);
	}

	if (!fs.existsSync(notePath)) {
		const noteBody = [
			'# Incident Recovery Runbook (Demo)',
			'',
			'1. Check `GET /health` and `vaelsguard server status`.',
			'2. If `locked: true`, unlock with the operator passphrase or recovery key.',
			'3. Verify `prod-infra` TLS cert/key link (`tls/api-gateway` -> `tls/api-gateway-key`).',
			'4. Restore local 1-file SQLite replica from `.demo/local-personal-backup.sqlite` if needed.',
			''
		].join('\n');
		fs.writeFileSync(notePath, noteBody, { mode: 0o644 });
	}

	return { certPemPath, tlsKeyPemPath, sshKeyPath, notePath };
}

async function cliJson<T>(
	cliBin: string,
	args: readonly string[],
	env?: Record<string, string | undefined>
): Promise<T> {
	const res = await runCapture(cliBin, ['--json', ...args], { env });
	return JSON.parse(res.stdout) as T;
}

async function cliItemExists(
	cliBin: string,
	globalArgs: readonly string[],
	kindCmd: string,
	itemPath: string,
	env?: Record<string, string | undefined>
): Promise<boolean> {
	const res = await runCapture(cliBin, ['--json', ...globalArgs, kindCmd, 'get', itemPath], {
		env,
		allowFailure: true
	});
	return res.code === 0;
}

function printCheatSheet(keys: DemoKeys, splitDb: boolean): void {
	const authDbPath = path.relative(REPO_ROOT, path.join(DEMO_DIR, 'vaelsguard.sqlite'));
	const vaultDbPath = splitDb
		? path.relative(REPO_ROOT, path.join(DEMO_DIR, 'vaelsguard-vault.sqlite'))
		: `${authDbPath} (shared)`;
	const localDbRel = path.relative(REPO_ROOT, LOCAL_DB);
	const backupRel = path.relative(REPO_ROOT, LOCAL_BACKUP_DB);
	const keyfileRel = path.relative(REPO_ROOT, USB_KEYFILE);
	const litestreamRel = path.relative(REPO_ROOT, LITESTREAM_CFG);

	console.log(`
========================================================================
vaelsguard Live Demo Cheat Sheet
========================================================================
Web UI & API:        ${DEMO_URL}
Admin Login:         ${ADMIN_EMAIL} / ${ADMIN_PASS}
Member Login:        ${MEMBER_EMAIL} / ${MEMBER_PASS}
Server Unlock Pass:  ${UNLOCK_PASSPHRASE}

API Keys (local demo only):
  demo-cli (*):             ${keys.cliKey}
  demo-ci-readonly (read):  ${keys.ciKey}

Server Databases:
  Auth DB:   ${authDbPath}
  Vault DB:  ${vaultDbPath}
  Server Log: ${path.relative(REPO_ROOT, SERVER_LOG)}

Local 1-File SQLite Vault (2FA: passphrase + USB keyfile):
  DB File:          ${localDbRel}
  Passphrase:       ${LOCAL_PASSPHRASE}
  Keyfile:          ${keyfileRel}
  Verified Backup:  ${backupRel}
  Litestream YAML:  ${litestreamRel}

Seeded Vaults & Typed Items:
  Remote: prod-infra, team-shared (synced with personal-laptop)
    - Secret (v1 + v2): prod-infra -> db/postgres
    - Secret (opaque):  prod-infra -> stripe/webhook-secret
    - Certificate:      prod-infra -> tls/api-gateway
    - SSH Key:          prod-infra -> ssh/deploy-prod
    - TLS Key (linked): prod-infra -> tls/api-gateway-key
    - Login:            prod-infra -> ops/grafana-admin
    - Note:             prod-infra -> runbooks/incident-recovery
  Local:  personal-laptop
    - Secret (KV):      personal-laptop -> laptop/wifi-recovery

Sample CLI Commands:
  VAELSGUARD_API_KEY='${keys.cliKey}' ./target/debug/vaelsguard \\
    --server ${DEMO_URL} --vault prod-infra secret list

  VAELSGUARD_API_KEY='${keys.cliKey}' ./target/debug/vaelsguard \\
    --server ${DEMO_URL} run \\
    --env DEMO_DB_PASS=vg://prod-infra/secrets/db/postgres#password \\
    -- env

  DEMO_LOCAL_PASS='${LOCAL_PASSPHRASE}' ./target/debug/vaelsguard \\
    --local-db ${localDbRel} --password-env DEMO_LOCAL_PASS \\
    --keyfile ${keyfileRel} --vault personal-laptop secret list

Rune Desktop Client:
  cargo run --manifest-path desktop/Cargo.toml
========================================================================`);
}

async function runSmokeChecks(keys: DemoKeys, cliBin: string): Promise<void> {
	console.log('\n==> Running --smoke end-to-end verification');

	const rootResp = await fetch(`${DEMO_URL}/`, { redirect: 'manual' });
	const rootHtml = await rootResp.text();
	if (rootResp.status !== 200) {
		throw new Error(`Smoke check GET / returned ${rootResp.status}`);
	}
	const contentType = rootResp.headers.get('content-type') ?? '';
	if (!contentType.includes('text/html') || !rootHtml.toLowerCase().includes('<html')) {
		throw new Error(`Smoke check GET / did not return embedded HTML (content-type: ${contentType})`);
	}

	const healthResp = await fetch(`${DEMO_URL}/health`);
	const health = (await healthResp.json()) as HealthDto;
	if (
		healthResp.status !== 200 ||
		health.status !== 'ok' ||
		health.vault !== true ||
		health.locked !== false
	) {
		throw new Error(`Smoke check GET /health unexpected body: ${JSON.stringify(health)}`);
	}

	const authHeaders = {
		Authorization: `Bearer ${keys.cliKey}`
	};

	const secretsResp = await fetch(`${DEMO_URL}/api/v1/vaults/prod-infra/secrets`, {
		headers: authHeaders
	});
	if (secretsResp.status !== 200) {
		throw new Error(
			`Smoke check GET /api/v1/vaults/prod-infra/secrets failed (${secretsResp.status})`
		);
	}
	const secretsList = (await secretsResp.json()) as { items: ItemSummary[] };
	const paths = new Set(secretsList.items.map((i) => i.path));
	if (!paths.has('db/postgres') || !paths.has('stripe/webhook-secret')) {
		throw new Error(`Smoke check missing expected secrets in prod-infra: ${[...paths].join(', ')}`);
	}

	const revealResp = await fetch(
		`${DEMO_URL}/api/v1/vaults/prod-infra/secrets/db%2Fpostgres/1/reveal`,
		{
			method: 'POST',
			headers: authHeaders
		}
	);
	if (revealResp.status !== 200) {
		throw new Error(
			`Smoke check POST .../db%2Fpostgres/1/reveal failed (${revealResp.status}): ${await revealResp.text()}`
		);
	}
	const revealed = (await revealResp.json()) as {
		payload?: { fields?: Array<{ name: string; value: string }> };
	};
	const v1PassField = revealed.payload?.fields?.find((f) => f.name === 'password');
	const v1Pass = v1PassField ? Buffer.from(v1PassField.value, 'base64').toString('utf8') : '';
	if (v1Pass !== 'DemoPgPass!v1') {
		throw new Error('Smoke check v1 secret reveal did not match expected version 1 password');
	}

	// Verify local VACUUM INTO backup opens cleanly with 2FA factors.
	const backupItems = await cliJson<{ items?: ItemSummary[] } | ItemSummary[]>(
		cliBin,
		[
			'--local-db',
			LOCAL_BACKUP_DB,
			'--password-env',
			'DEMO_LOCAL_PASS',
			'--keyfile',
			USB_KEYFILE,
			'--vault',
			'personal-laptop',
			'secret',
			'list'
		],
		{ DEMO_LOCAL_PASS: LOCAL_PASSPHRASE }
	);
	const backupList = Array.isArray(backupItems) ? backupItems : (backupItems.items ?? []);
	if (!backupList.some((i) => i.path === 'laptop/wifi-recovery')) {
		throw new Error('Smoke check failed: backup DB missing laptop/wifi-recovery');
	}

	console.log('    ok: embedded UI (/), /health, typed secrets route, v1 reveal, and local backup verified');
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
	const parsed = parseFlags(argv);
	if (parsed.flags.has('--help') || parsed.flags.has('-h')) {
		printHelp();
		return;
	}

	const reset = parsed.flags.has('--reset');
	const smoke = parsed.flags.has('--smoke');
	const splitDb = parsed.flags.has('--split-db');
	const offline = hasOfflineFlag(parsed);
	const noBuild = parsed.flags.has('--no-build');

	if (!noBuild) {
		await ensureArtifactsBuilt(offline);
	}

	const cliBin = path.join(REPO_ROOT, 'target', 'debug', 'vaelsguard');
	const serverBin = path.join(REPO_ROOT, 'target', 'debug', 'vaelsguard-server');
	if (!fs.existsSync(serverBin) || !fs.existsSync(cliBin)) {
		throw new Error('Missing compiled binaries in target/debug/. Run without --no-build first.');
	}

	if (reset) {
		console.log('==> Resetting .demo/ directory');
		fs.rmSync(DEMO_DIR, { recursive: true, force: true });
	}

	ensureDir0700(DEMO_DIR);
	ensureDir0700(FIXTURES_DIR);
	await checkPortFree(DEMO_HOST, DEMO_PORT);

	console.log(`==> Starting vaelsguard-server on ${DEMO_URL} (split-db=${splitDb})`);
	const server = spawnServer(splitDb);

	const onSignal = (): void => {
		void server.stop().finally(() => {
			process.exit(0);
		});
	};
	process.on('SIGINT', onSignal);
	process.on('SIGTERM', onSignal);

	try {
		await Promise.race([waitForHttp(`${DEMO_URL}/health`, 15_000), server.earlyExit]);

		const session = new SessionClient();
		await session.signIn(ADMIN_EMAIL, ADMIN_PASS);

		const status = await session.json<SystemStatusDto>('GET', '/api/v1/system/status');
		if (status.locked) {
			console.log('==> Unlocking server KEK');
			await session.json<SystemStatusDto>('POST', '/api/v1/system/unlock', {
				passphrase: UNLOCK_PASSPHRASE
			});
		}

		console.log('==> Ensuring demo API keys and users');
		const keys = await ensureDemoApiKeys(session);
		await ensureDemoMember(session);

		const remoteEnv: Record<string, string | undefined> = {
			VAELSGUARD_API_KEY: keys.cliKey
		};
		const remoteGlobal = ['--server', DEMO_URL];

		console.log('==> Seeding server vaults (prod-infra, team-shared)');
		const vaults = await cliJson<VaultInfo[]>(cliBin, [...remoteGlobal, 'vault', 'list'], remoteEnv);
		let prodVault = vaults.find((v) => v.slug === 'prod-infra');
		if (!prodVault) {
			prodVault = await cliJson<VaultInfo>(
				cliBin,
				[
					...remoteGlobal,
					'vault',
					'create',
					'prod-infra',
					'--name',
					'Production Infrastructure',
					'--description',
					'Production secrets, TLS certificates, deploy keys, and runbooks',
					'--kind',
					'shared'
				],
				remoteEnv
			);
		}
		if (!vaults.some((v) => v.slug === 'team-shared')) {
			await cliJson<VaultInfo>(
				cliBin,
				[
					...remoteGlobal,
					'vault',
					'create',
					'team-shared',
					'--name',
					'Team Shared',
					'--description',
					'Shared team vault synchronized with local single-user SQLite',
					'--kind',
					'shared'
				],
				remoteEnv
			);
		}

		console.log('==> Seeding all 5 typed item kinds in prod-infra');
		const prodArgs = [...remoteGlobal, '--vault', 'prod-infra'];
		const fixtures = await ensureFixtures();

		// 1. Secrets: db/postgres (v1 then v2) and stripe/webhook-secret
		const existingVersions = await runCapture(
			cliBin,
			['--json', ...prodArgs, 'secret', 'versions', 'db/postgres'],
			{ env: remoteEnv, allowFailure: true }
		);
		const versionCount =
			existingVersions.code === 0 ? (JSON.parse(existingVersions.stdout) as unknown[]).length : 0;
		if (versionCount < 2) {
			if (versionCount === 0) {
				await runCapture(
					cliBin,
					[
						...prodArgs,
						'secret',
						'set',
						'db/postgres',
						'--title',
						'Primary Postgres',
						'--kv',
						'host=pg-prod.internal',
						'--kv',
						'port=5432',
						'--kv',
						'database=vaelsguard_prod',
						'--kv',
						'username=app_rw',
						'--kv',
						'password=DemoPgPass!v1'
					],
					{ env: remoteEnv }
				);
			}
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'secret',
					'set',
					'db/postgres',
					'--title',
					'Primary Postgres',
					'--kv',
					'host=pg-prod.internal',
					'--kv',
					'port=5432',
					'--kv',
					'database=vaelsguard_prod',
					'--kv',
					'username=app_rw',
					'--kv',
					'password=DemoPgPass!v2-rotated'
				],
				{ env: remoteEnv }
			);
		}

		if (!(await cliItemExists(cliBin, prodArgs, 'secret', 'stripe/webhook-secret', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'secret',
					'set',
					'stripe/webhook-secret',
					'--title',
					'Stripe Webhook Signing Secret',
					'--value-env',
					'DEMO_STRIPE_SECRET'
				],
				{
					env: {
						...remoteEnv,
						DEMO_STRIPE_SECRET: 'whsec_demo_9f8e7d6c5b4a3210'
					}
				}
			);
		}

		// 2. Certificate: tls/api-gateway
		if (!(await cliItemExists(cliBin, prodArgs, 'cert', 'tls/api-gateway', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'cert',
					'import',
					'tls/api-gateway',
					'--file',
					fixtures.certPemPath,
					'--encoding',
					'pem',
					'--subject',
					'CN=api.demo.vaelsguard.local',
					'--issuer',
					'CN=api.demo.vaelsguard.local',
					'--serial',
					'01A2B3C4',
					'--not-before',
					'2026-01-01T00:00:00Z',
					'--not-after',
					'2028-01-01T00:00:00Z',
					'--title',
					'API Gateway TLS Cert'
				],
				{ env: remoteEnv }
			);
		}

		// 3. Keys: ssh/deploy-prod & tls/api-gateway-key linked via cert_key
		if (!(await cliItemExists(cliBin, prodArgs, 'key', 'ssh/deploy-prod', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'key',
					'import',
					'ssh/deploy-prod',
					'--file',
					fixtures.sshKeyPath,
					'--usage',
					'ssh_auth',
					'--algorithm',
					'ssh-ed25519',
					'--visibility',
					'private',
					'--comment',
					'deploy@prod-infra',
					'--title',
					'Production Deploy SSH Key'
				],
				{ env: remoteEnv }
			);
		}

		if (!(await cliItemExists(cliBin, prodArgs, 'key', 'tls/api-gateway-key', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'key',
					'import',
					'tls/api-gateway-key',
					'--file',
					fixtures.tlsKeyPemPath,
					'--usage',
					'tls_private',
					'--algorithm',
					'ec-p256',
					'--visibility',
					'private',
					'--title',
					'API Gateway TLS Private Key'
				],
				{ env: remoteEnv }
			);
		}

		const certItem = await cliJson<{ item: ItemSummary }>(
			cliBin,
			[...prodArgs, 'cert', 'get', 'tls/api-gateway'],
			remoteEnv
		);
		const tlsKeyItem = await cliJson<{ item: ItemSummary }>(
			cliBin,
			[...prodArgs, 'key', 'get', 'tls/api-gateway-key'],
			remoteEnv
		);
		const linksResp = await session.json<{ links: ItemLinkInfo[] }>(
			'GET',
			`/api/v1/vaults/${prodVault.id}/links`
		);
		const alreadyLinked = linksResp.links.some(
			(l) =>
				l.link_kind === 'cert_key' &&
				l.source_id === certItem.item.id &&
				l.target_id === tlsKeyItem.item.id
		);
		if (!alreadyLinked) {
			await runCapture(
				cliBin,
				[...prodArgs, 'cert', 'link-key', 'tls/api-gateway', 'tls/api-gateway-key'],
				{ env: remoteEnv }
			);
		}

		// 4. Login: ops/grafana-admin
		if (!(await cliItemExists(cliBin, prodArgs, 'login', 'ops/grafana-admin', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'--password-env',
					'DEMO_LOGIN_PASS',
					'login',
					'set',
					'ops/grafana-admin',
					'--username',
					'grafana-admin',
					'--url',
					'https://grafana.demo.vaelsguard.local',
					'--notes',
					'Break-glass Grafana operator login',
					'--title',
					'Grafana Admin'
				],
				{
					env: {
						...remoteEnv,
						DEMO_LOGIN_PASS: 'DemoGrafanaPass!2026'
					}
				}
			);
		}

		// 5. Note: runbooks/incident-recovery
		if (!(await cliItemExists(cliBin, prodArgs, 'note', 'runbooks/incident-recovery', remoteEnv))) {
			await runCapture(
				cliBin,
				[
					...prodArgs,
					'note',
					'set',
					'runbooks/incident-recovery',
					'--body-file',
					fixtures.notePath,
					'--tag',
					'runbook',
					'--tag',
					'incident',
					'--title',
					'Incident Recovery Runbook'
				],
				{ env: remoteEnv }
			);
		}

		// Local 1-file SQLite vault with 2FA (passphrase + USB keyfile)
		console.log('==> Setting up local 1-file SQLite vault (2FA), backup, Litestream, and sync');
		if (!fs.existsSync(USB_KEYFILE)) {
			fs.writeFileSync(USB_KEYFILE, crypto.randomBytes(32), { mode: 0o600 });
			fs.chmodSync(USB_KEYFILE, 0o600);
		}

		const localEnv: Record<string, string | undefined> = {
			...remoteEnv,
			DEMO_LOCAL_PASS: LOCAL_PASSPHRASE
		};
		const localGlobal = [
			'--local-db',
			LOCAL_DB,
			'--password-env',
			'DEMO_LOCAL_PASS',
			'--keyfile',
			USB_KEYFILE
		];

		if (!fs.existsSync(LOCAL_DB)) {
			await runCapture(cliBin, [...localGlobal, 'local', 'init', '--label', 'passphrase+usb'], {
				env: localEnv
			});
		}

		const localVaults = await cliJson<VaultInfo[]>(
			cliBin,
			[...localGlobal, 'vault', 'list'],
			localEnv
		);
		if (!localVaults.some((v) => v.slug === 'personal-laptop')) {
			await runCapture(
				cliBin,
				[
					...localGlobal,
					'vault',
					'create',
					'personal-laptop',
					'--name',
					'Personal Laptop',
					'--kind',
					'personal'
				],
				{ env: localEnv }
			);
		}

		const localVaultArgs = [...localGlobal, '--vault', 'personal-laptop'];
		if (!(await cliItemExists(cliBin, localVaultArgs, 'secret', 'laptop/wifi-recovery', localEnv))) {
			await runCapture(
				cliBin,
				[
					...localVaultArgs,
					'secret',
					'set',
					'laptop/wifi-recovery',
					'--title',
					'Office Backup Wi-Fi',
					'--kv',
					'ssid=Vaelsguard-Lab',
					'--kv',
					'psk=DemoLocalWifi!2026'
				],
				{ env: localEnv }
			);
		}

		fs.rmSync(LOCAL_BACKUP_DB, { force: true });
		await runCapture(cliBin, [...localGlobal, 'local', 'backup', '--out', LOCAL_BACKUP_DB], {
			env: localEnv
		});

		const litestreamRes = await runCapture(cliBin, [
			'--local-db',
			LOCAL_DB,
			'local',
			'litestream-config',
			'--replica',
			`file://${path.join(DEMO_DIR, 'litestream-replica')}`
		]);
		fs.writeFileSync(LITESTREAM_CFG, litestreamRes.stdout, { mode: 0o600 });

		await runCapture(
			cliBin,
			[
				...localGlobal,
				...remoteGlobal,
				'sync',
				'--local-vault',
				'personal-laptop',
				'--remote-vault',
				'team-shared'
			],
			{ env: localEnv }
		);

		console.log('==> Verifying `vaelsguard run` secret injection and VAELSGUARD_* env scrubbing');
		const runCheck = await runCapture(
			cliBin,
			[
				...remoteGlobal,
				'run',
				'--env',
				'DEMO_DB_PASS=vg://prod-infra/secrets/db/postgres#password',
				'--',
				process.execPath,
				'-e',
				[
					"if (process.env.DEMO_DB_PASS !== 'DemoPgPass!v2-rotated') process.exit(2);",
					"if (Object.keys(process.env).some((k) => k.startsWith('VAELSGUARD_'))) process.exit(3);",
					"console.log('vaelsguard run ok: injected DEMO_DB_PASS and scrubbed VAELSGUARD_*');"
				].join(' ')
			],
			{ env: remoteEnv }
		);
		console.log(`    ${runCheck.stdout.trim()}`);

		printCheatSheet(keys, splitDb);

		if (smoke) {
			await runSmokeChecks(keys, cliBin);
			return;
		}

		console.log('\nDemo server is running. Press Ctrl+C to stop.');
		await new Promise<void>(() => {
			// Keep running until SIGINT/SIGTERM triggers graceful shutdown.
		});
	} finally {
		process.off('SIGINT', onSignal);
		process.off('SIGTERM', onSignal);
		await server.stop();
		if (smoke) {
			fs.rmSync(DEMO_DIR, { recursive: true, force: true });
		}
	}
}

const isMain =
	process.argv[1] !== undefined &&
	path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
	main().catch((err: unknown) => {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\nDemo failed: ${msg}`);
		process.exit(1);
	});
}
