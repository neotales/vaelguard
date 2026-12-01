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

const LOCAL_V2_CONFIG_DIR = path.join(DEMO_DIR, 'local-config');
const LOCAL_V2_DATA_DIR = path.join(DEMO_DIR, 'local-data');
const LOCAL_V2_SOCK_DIR = path.join(DEMO_DIR, 'sock');
const DAEMON_LOG = path.join(DEMO_DIR, 'daemon.log');
const PERSONAL_VGDB = path.join(DEMO_DIR, 'personal.vgdb');
const WORK_VGDB = path.join(DEMO_DIR, 'work.vgdb');
const FIPS_VGDB = path.join(DEMO_DIR, 'fips.vgdb');
const V2_EXPORT_AGE = path.join(DEMO_DIR, 'personal-backup.age');
const V2_ATTACHMENT_PATH = path.join(FIXTURES_DIR, 'prod-db-ca.pem');
const V2_HASHLIST_PATH = path.join(FIXTURES_DIR, 'demo-hibp-hashlist.txt');
const V2_DOTENV_PATH = path.join(FIXTURES_DIR, 'demo.env');
const TRUSTED_PROJECT_DIR = path.join(DEMO_DIR, 'trusted-project');
const TRUSTED_PROJECT_TOML = path.join(TRUSTED_PROJECT_DIR, '.vaelsguard.toml');
const V2_AGENT_PROBE_SRC = path.join(FIXTURES_DIR, 'agent-probe.rs');
const V2_AGENT_PROBE_BIN = path.join(FIXTURES_DIR, 'agent-probe');

const ADMIN_EMAIL = 'admin@demo.vaelsguard.local';
const ADMIN_PASS = 'DemoAdminPass!2026';
const MEMBER_EMAIL = 'dev@demo.vaelsguard.local';
const MEMBER_PASS = 'DemoMemberPass!2026';
const UNLOCK_PASSPHRASE = 'DemoUnlockPassphrase!2026';
const LOCAL_PASSPHRASE = 'DemoLocalPassphrase!2026';
const PERSONAL_VGDB_PASS = 'DemoPersonalVgdb!2026';
const WORK_VGDB_PASS = 'DemoWorkVgdb!2026';
const FIPS_VGDB_PASS = 'DemoFipsVgdb!2026';
const AGE_ARCHIVE_PASS = 'DemoAgeExportPass!2026';
const DEMO_AGENT_DB_SECRET = 'DemoLocalProdPgSecret!2026';
const DEMO_LEAKED_PW = 'DemoBreachedSample!123';
const DEMO_TOTP_URI =
	'otpauth://totp/VaelsguardDemo:ops@vaelsguard.local?secret=JBSWY3DPEHPK3PXP&issuer=VaelsguardDemo';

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

interface SecretSummary {
	id: string;
	path: string;
	secret_kind: string;
}

interface SecretLinkInfo {
	link_kind: string;
	source_id: string;
	target_id: string;
}

interface DbProfileInfo {
	alias: string;
	path: string;
	active: boolean;
	is_vgdb1?: boolean;
	fips_mode?: boolean;
}

interface GroupInfo {
	id: string;
	path: string;
}

interface FieldMetaInfo {
	name: string;
	kind: string;
}

interface FileMetaInfo {
	id: string;
	filename: string;
}

interface PasskeyInfo {
	id: string;
	path: string;
}

interface GenSecretInfo {
	secret: string;
	entropy_bits: number;
}

interface OtpResultInfo {
	kind: string;
	code: string;
	remaining_secs?: number;
}

interface LeakResultInfo {
	path: string;
	compromised: boolean;
	count: number;
}

interface AgentPolicyInfo {
	id: string;
	name: string;
	revoked_at?: string | null;
}

interface IssuedTokenInfo {
	token_id: string;
	token_prefix: string;
	token: string;
}

interface DaemonStatusInfo {
	unlocked_dbs: string[];
	clipboard_armed: boolean;
}

interface MergeResultInfo {
	created: number;
	updated: number;
	skipped: number;
	conflicts: unknown[];
}

interface DaemonHandle {
	proc: ChildProcess;
	earlyExit: Promise<never>;
	stop: () => Promise<void>;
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

async function cliSecretExists(
	cliBin: string,
	globalArgs: readonly string[],
	kindCmd: string,
	secretPath: string,
	env?: Record<string, string | undefined>
): Promise<boolean> {
	const res = await runCapture(cliBin, ['--json', ...globalArgs, kindCmd, 'get', secretPath], {
		env,
		allowFailure: true
	});
	return res.code === 0;
}

function buildLocalV2Env(
	extra?: Record<string, string | undefined>
): Record<string, string | undefined> {
	return {
		VAELSGUARD_SERVER: undefined,
		VAELSGUARD_API_KEY: undefined,
		VAELSGUARD_LOCAL_DB: undefined,
		VAELSGUARD_VAULT: undefined,
		VAELSGUARD_FIPS: undefined,
		__VAELSGUARD_EXPORTED: undefined,
		VAELSGUARD_CONFIG_DIR: LOCAL_V2_CONFIG_DIR,
		VAELSGUARD_DATA_DIR: LOCAL_V2_DATA_DIR,
		VAELSGUARD_RUNTIME_DIR: LOCAL_V2_SOCK_DIR,
		...extra
	};
}

function assertVgdb1Container(dbPath: string): void {
	const fd = fs.openSync(dbPath, 'r');
	try {
		const magic = Buffer.alloc(6);
		const bytesRead = fs.readSync(fd, magic, 0, 6, 0);
		if (bytesRead < 6 || !magic.equals(Buffer.from('VGDB1\0', 'ascii'))) {
			throw new Error(`Expected VGDB1\\0 container magic in ${dbPath}`);
		}
	} finally {
		fs.closeSync(fd);
	}
	for (const suffix of ['-wal', '-shm']) {
		if (fs.existsSync(`${dbPath}${suffix}`)) {
			throw new Error(`Unexpected SQLite sidecar ${dbPath}${suffix} for VGDB1 container`);
		}
	}
}

function fnv1a64Hex(input: string): string {
	let hash = 0xcbf29ce484222325n;
	const prime = 0x100000001b3n;
	const mask = 0xffffffffffffffffn;
	for (const byte of Buffer.from(input, 'utf8')) {
		hash ^= BigInt(byte);
		hash = (hash * prime) & mask;
	}
	return hash.toString(16).padStart(16, '0');
}

function readDaemonLogTail(): string {
	try {
		const content = fs.readFileSync(DAEMON_LOG, 'utf8');
		const lines = content.trim().split('\n');
		return lines.slice(-30).join('\n');
	} catch {
		return '(daemon.log unavailable)';
	}
}

async function ensureNoStaleDaemon(cliBin: string): Promise<void> {
	const sockPath = path.join(LOCAL_V2_SOCK_DIR, 'daemon.sock');
	if (!fs.existsSync(sockPath)) {
		return;
	}
	await runCapture(cliBin, ['daemon', 'stop', '--socket-dir', LOCAL_V2_SOCK_DIR], {
		env: buildLocalV2Env(),
		allowFailure: true
	});
	const deadline = Date.now() + 3000;
	while (Date.now() < deadline && fs.existsSync(sockPath)) {
		await new Promise<void>((resolve) => {
			setTimeout(resolve, 100);
		});
	}
}

function spawnDaemon(cliBin: string): DaemonHandle {
	const logFd = fs.openSync(DAEMON_LOG, 'a', 0o600);
	const env: NodeJS.ProcessEnv = { ...process.env };
	for (const [k, v] of Object.entries(buildLocalV2Env())) {
		if (v === undefined) {
			delete env[k];
		} else {
			env[k] = v;
		}
	}
	env.PATH = buildPathEnv(env.PATH);

	const proc = spawn(cliBin, ['daemon', 'start', '--socket-dir', LOCAL_V2_SOCK_DIR], {
		cwd: DEMO_DIR,
		env,
		stdio: ['ignore', logFd, logFd]
	});
	fs.closeSync(logFd);

	let stopping = false;
	const earlyExit = new Promise<never>((_resolve, reject) => {
		proc.once('error', (err) => {
			reject(new Error(`vaelsguard daemon failed to spawn: ${err.message}`));
		});
		proc.once('exit', (code, signal) => {
			if (!stopping) {
				reject(
					new Error(
						`vaelsguard daemon exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})\n${readDaemonLogTail()}`
					)
				);
			}
		});
	});
	earlyExit.catch(() => undefined);

	const stop = async (): Promise<void> => {
		if (stopping) {
			return;
		}
		stopping = true;
		if (proc.exitCode !== null || proc.signalCode !== null) {
			return;
		}
		await runCapture(cliBin, ['daemon', 'stop', '--socket-dir', LOCAL_V2_SOCK_DIR], {
			env: buildLocalV2Env(),
			allowFailure: true
		});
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

async function waitForDaemon(cliBin: string, earlyExit: Promise<never>): Promise<void> {
	const deadline = Date.now() + 10_000;
	let lastErr = 'daemon did not respond';
	const raceTick = async (): Promise<boolean> => {
		const res = await runCapture(
			cliBin,
			['--json', 'daemon', 'status', '--socket-dir', LOCAL_V2_SOCK_DIR],
			{ env: buildLocalV2Env(), allowFailure: true }
		);
		if (res.code === 0) {
			return true;
		}
		lastErr = res.stderr.trim() || `exit ${res.code}`;
		return false;
	};

	while (Date.now() < deadline) {
		const ready = await Promise.race([raceTick(), earlyExit]);
		if (ready) {
			return;
		}
		await new Promise<void>((resolve) => {
			setTimeout(resolve, 100);
		});
	}
	throw new Error(`Timed out waiting for vaelsguard daemon in ${LOCAL_V2_SOCK_DIR}: ${lastErr}`);
}

async function ensureLocalV2Fixtures(): Promise<string> {
	if (!fs.existsSync(V2_ATTACHMENT_PATH)) {
		fs.writeFileSync(
			V2_ATTACHMENT_PATH,
			'# Demo Root CA Bundle (non-sensitive demo fixture)\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
			{ mode: 0o600 }
		);
	}

	if (!fs.existsSync(V2_HASHLIST_PATH)) {
		const sha1Upper = crypto
			.createHash('sha1')
			.update(DEMO_LEAKED_PW, 'utf8')
			.digest('hex')
			.toUpperCase();
		fs.writeFileSync(V2_HASHLIST_PATH, `${sha1Upper}:7\n`, { mode: 0o600 });
	}

	if (!fs.existsSync(V2_DOTENV_PATH)) {
		fs.writeFileSync(
			V2_DOTENV_PATH,
			[
				'# Demo .env fixture (vg:// reference + literal)',
				'DEMO_ENV_REGION=vg://default/secrets/prod/db/primary#region',
				'DEMO_ENV_LITERAL=from-demo-env',
				''
			].join('\n'),
			{ mode: 0o600 }
		);
	}

	if (!fs.existsSync(V2_AGENT_PROBE_BIN)) {
		const probeSrc = [
			'fn main() {',
			'    let val = std::env::var("DEMO_DB_SECRET").unwrap_or_default();',
			'    let leaked = std::env::vars().any(|(k, _)| {',
			'        let u = k.to_ascii_uppercase();',
			'        u.starts_with("VG_")',
			'            || u.starts_with("VGC_")',
			'            || u.starts_with("VAELSGUARD_")',
			'            || u == "DEMO_AGENT_TOK"',
			'    });',
			'    let mut hash: u64 = 0xcbf29ce484222325;',
			'    for b in val.as_bytes() {',
			'        hash ^= u64::from(*b);',
			'        hash = hash.wrapping_mul(0x100000001b3);',
			'    }',
			'    println!("AGENT_EXEC_OK len={} fnv1a={:016x} leaked={}", val.len(), hash, leaked);',
			'}',
			''
		].join('\n');
		fs.writeFileSync(V2_AGENT_PROBE_SRC, probeSrc, { mode: 0o600 });
		const rustcBin = findBin('rustc');
		await runCapture(rustcBin, [
			'--edition=2024',
			V2_AGENT_PROBE_SRC,
			'-o',
			V2_AGENT_PROBE_BIN
		]);
		fs.chmodSync(V2_AGENT_PROBE_BIN, 0o700);
	}

	return fs.realpathSync(V2_AGENT_PROBE_BIN);
}

function buildExecProbeScript(expectedLiteral: string, label: string): string {
	const expectedHash = fnv1a64Hex(DEMO_AGENT_DB_SECRET);
	return [
		'let h = 0xcbf29ce484222325n;',
		"for (const b of Buffer.from(process.env.DEMO_DB_SECRET ?? '', 'utf8')) {",
		'  h = ((h ^ BigInt(b)) * 0x100000001b3n) & 0xffffffffffffffffn;',
		'}',
		`if (h.toString(16).padStart(16, '0') !== '${expectedHash}') process.exit(2);`,
		`if (process.env.DEMO_LITERAL !== '${expectedLiteral}') process.exit(3);`,
		"if (process.env.DEMO_ENV_REGION !== 'us-east-1') process.exit(4);",
		"if (process.env.DEMO_ENV_LITERAL !== 'from-demo-env') process.exit(5);",
		"if (Object.keys(process.env).some((k) => /^(VG|VGC|VAELSGUARD)_/i.test(k))) process.exit(6);",
		`console.log('${label} ok');`
	].join(' ');
}

async function verifyErgonomicExec(cliBin: string): Promise<void> {
	const implicitRes = await runCapture(
		cliBin,
		[
			'x',
			'--socket-dir',
			LOCAL_V2_SOCK_DIR,
			'DEMO_DB_SECRET=vg://default/secrets/prod/db/primary',
			'DEMO_LITERAL=hello',
			V2_DOTENV_PATH,
			process.execPath,
			'-e',
			buildExecProbeScript('hello', 'vaelsguard x implicit')
		],
		{ env: buildLocalV2Env() }
	);
	if (implicitRes.stdout.trim() !== 'vaelsguard x implicit ok') {
		throw new Error(`Implicit \`vaelsguard x\` verification failed: ${implicitRes.stdout}`);
	}

	const explicitRes = await runCapture(
		cliBin,
		[
			'x',
			'--socket-dir',
			LOCAL_V2_SOCK_DIR,
			'-e',
			'DEMO_DB_SECRET=vg://default/secrets/prod/db/primary',
			'-e',
			'DEMO_LITERAL=hello-explicit',
			'-E',
			V2_DOTENV_PATH,
			process.execPath,
			'-e',
			buildExecProbeScript('hello-explicit', 'vaelsguard x explicit')
		],
		{ env: buildLocalV2Env() }
	);
	if (explicitRes.stdout.trim() !== 'vaelsguard x explicit ok') {
		throw new Error(`Explicit \`vaelsguard x\` verification failed: ${explicitRes.stdout}`);
	}
}

async function verifyShellExportRoundtrip(cliBin: string): Promise<void> {
	const insideRes = await runCapture(
		cliBin,
		['shell', 'export', 'bash', '--socket-dir', LOCAL_V2_SOCK_DIR],
		{
			cwd: TRUSTED_PROJECT_DIR,
			env: buildLocalV2Env()
		}
	);
	if (
		!insideRes.stdout.includes(`export DEMO_DB_SECRET='${DEMO_AGENT_DB_SECRET}';`) ||
		!insideRes.stdout.includes("export DEMO_PROJECT_ENV='demo-trusted';") ||
		!insideRes.stdout.includes("export __VAELSGUARD_EXPORTED='DEMO_DB_SECRET,DEMO_PROJECT_ENV';")
	) {
		throw new Error(
			'`vaelsguard shell export bash` inside trusted directory did not resolve expected env exports'
		);
	}

	const outsideRes = await runCapture(
		cliBin,
		['shell', 'export', 'bash', '--socket-dir', LOCAL_V2_SOCK_DIR],
		{
			cwd: DEMO_DIR,
			env: buildLocalV2Env({ __VAELSGUARD_EXPORTED: 'DEMO_DB_SECRET,DEMO_PROJECT_ENV' })
		}
	);
	if (
		!outsideRes.stdout.includes('unset DEMO_DB_SECRET;') ||
		!outsideRes.stdout.includes('unset DEMO_PROJECT_ENV;') ||
		!outsideRes.stdout.includes('unset __VAELSGUARD_EXPORTED;') ||
		outsideRes.stdout.includes(DEMO_AGENT_DB_SECRET)
	) {
		throw new Error(
			'`vaelsguard shell export bash` outside trusted directory did not cleanly unset exported vars'
		);
	}
}

async function setupLocalV2Showcase(cliBin: string): Promise<{
	daemon: DaemonHandle;
	probeBinCanon: string;
	agentExecSummary: string;
}> {
	console.log('\n==> Setting up Local-First .vgdb + Shared Daemon + age + Agent Policy showcase');
	ensureDir0700(LOCAL_V2_CONFIG_DIR);
	ensureDir0700(LOCAL_V2_DATA_DIR);
	ensureDir0700(LOCAL_V2_SOCK_DIR);
	await ensureNoStaleDaemon(cliBin);

	const probeBinCanon = await ensureLocalV2Fixtures();

	// 1. Initialize personal.vgdb + work.vgdb + fips.vgdb, verify VGDB1\0 magic, create `ops` vault, list DB profiles
	if (!fs.existsSync(PERSONAL_VGDB)) {
		await runCapture(
			cliBin,
			[
				'--json',
				'init',
				PERSONAL_VGDB,
				'--alias',
				'personal',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS'
			],
			{ env: buildLocalV2Env({ DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS }) }
		);
	}
	if (!fs.existsSync(WORK_VGDB)) {
		await runCapture(
			cliBin,
			[
				'--json',
				'init',
				WORK_VGDB,
				'--alias',
				'work',
				'--password-env',
				'DEMO_WORK_VGDB_PASS'
			],
			{ env: buildLocalV2Env({ DEMO_WORK_VGDB_PASS: WORK_VGDB_PASS }) }
		);
	}
	if (!fs.existsSync(FIPS_VGDB)) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--fips',
				'init',
				FIPS_VGDB,
				'--alias',
				'fips',
				'--password-env',
				'DEMO_FIPS_VGDB_PASS'
			],
			{ env: buildLocalV2Env({ DEMO_FIPS_VGDB_PASS: FIPS_VGDB_PASS }) }
		);
	}
	assertVgdb1Container(PERSONAL_VGDB);
	assertVgdb1Container(FIPS_VGDB);

	await runCapture(cliBin, ['--json', 'use', 'personal', 'default'], {
		env: buildLocalV2Env()
	});

	const personalPassEnv = buildLocalV2Env({ DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS });
	const existingVaults = await cliJson<VaultInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'v', 'ls'],
		personalPassEnv
	);
	if (!existingVaults.some((v) => v.slug === 'ops')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				'v',
				'add',
				'ops',
				'--name',
				'Operations'
			],
			{ env: personalPassEnv }
		);
	}

	const dbProfiles = await cliJson<DbProfileInfo[]>(cliBin, ['db', 'ls'], buildLocalV2Env());
	const personalProfile = dbProfiles.find((d) => d.alias === 'personal' && d.active);
	const workProfile = dbProfiles.find((d) => d.alias === 'work');
	const fipsProfile = dbProfiles.find((d) => d.alias === 'fips');
	if (!personalProfile?.is_vgdb1 || !workProfile || !fipsProfile?.is_vgdb1 || !fipsProfile.fips_mode) {
		throw new Error(
			`Expected personal (active, VGDB1), work, and fips (VGDB1+FIPS) in db ls, got: ${JSON.stringify(dbProfiles)}`
		);
	}

	// 2. Direct-local seeding BEFORE starting/unlocking the daemon on personal.vgdb
	//    (single-writer VGDB1 generation CAS requires all disk mutations to complete before daemon load)
	let groups = await cliJson<GroupInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'grp', 'ls'],
		personalPassEnv
	);
	let prodDbGroup = groups.find((g) => g.path === 'prod/db');
	if (!prodDbGroup) {
		await runCapture(
			cliBin,
			['--json', '--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'grp', 'add', 'prod/db'],
			{ env: personalPassEnv }
		);
		groups = await cliJson<GroupInfo[]>(
			cliBin,
			['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'grp', 'ls'],
			personalPassEnv
		);
		prodDbGroup = groups.find((g) => g.path === 'prod/db');
	}
	if (!prodDbGroup) {
		throw new Error('Failed to create or locate prod/db group');
	}

	const localSecrets = await cliJson<SecretSummary[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'ls'],
		personalPassEnv
	);
	if (!localSecrets.some((i) => i.path === 'prod/db/primary')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				's',
				'prod/db/primary',
				'--group',
				'prod/db',
				'--tag',
				'env=prod',
				'--tag',
				'tier=primary',
				'--title',
				'Primary Prod DB (Local)',
				'--env',
				'DEMO_AGENT_DB_SECRET'
			],
			{
				env: buildLocalV2Env({
					DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS,
					DEMO_AGENT_DB_SECRET
				})
			}
		);
	}

	// Custom field
	const existingFields = await cliJson<FieldMetaInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'f', 'ls', 'prod/db/primary'],
		personalPassEnv
	);
	if (!existingFields.some((f) => f.name === 'region')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				'f',
				'set',
				'prod/db/primary',
				'region',
				'--env',
				'DEMO_REGION_VAL'
			],
			{
				env: buildLocalV2Env({
					DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS,
					DEMO_REGION_VAL: 'us-east-1'
				})
			}
		);
	}

	// Encrypted attachment
	const existingFiles = await cliJson<FileMetaInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'files', 'ls', 'prod/db/primary'],
		personalPassEnv
	);
	if (!existingFiles.some((f) => f.filename === 'prod-db-ca.pem')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				'files',
				'add',
				'prod/db/primary',
				V2_ATTACHMENT_PATH,
				'-n',
				'prod-db-ca.pem'
			],
			{ env: personalPassEnv }
		);
	}

	// Built-in icons
	const icons = await cliJson<Array<{ id: string }>>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'icon', 'ls'],
		personalPassEnv
	);
	if (!icons.some((ic) => ic.id === 'dragon')) {
		throw new Error('Expected built-in icon "dragon" in `vaelsguard icon ls`');
	}

	// Passkey
	const passkeys = await cliJson<PasskeyInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', 'pk', 'ls', '--rp', 'github.com'],
		personalPassEnv
	);
	if (passkeys.length === 0) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				'pk',
				'add',
				'passkeys/github',
				'--rp',
				'github.com',
				'--user',
				'demo@vaelsguard.local'
			],
			{ env: personalPassEnv }
		);
	}

	// Diceware generator (never print generated passphrase)
	const generated = await cliJson<GenSecretInfo>(
		cliBin,
		['gen', '--words', '4'],
		buildLocalV2Env()
	);
	if (generated.secret.split('-').length !== 4 || generated.entropy_bits <= 0) {
		throw new Error('`vaelsguard gen --words 4` did not return 4-word Diceware passphrase');
	}

	// TOTP login seeding (verified passwordlessly via daemon `vaelsguard otp` in step 4)
	if (!localSecrets.some((i) => i.path === 'logins/demo-totp')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				's',
				'logins/demo-totp',
				'--kind',
				'login',
				'--username',
				'demo-ops',
				'--env',
				'DEMO_TOTP_LOGIN_PASS',
				'--totp-uri',
				'DEMO_TOTP_URI'
			],
			{
				env: buildLocalV2Env({
					DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS,
					DEMO_TOTP_LOGIN_PASS: 'DemoTotpLogin!2026',
					DEMO_TOTP_URI
				})
			}
		);
	}

	// Offline HIBP breach check (`leak --all --hashlist`)
	if (!localSecrets.some((i) => i.path === 'logins/leaked-sample')) {
		await runCapture(
			cliBin,
			[
				'--json',
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				's',
				'logins/leaked-sample',
				'--kind',
				'login',
				'--username',
				'sample',
				'--env',
				'DEMO_LEAKED_PW'
			],
			{
				env: buildLocalV2Env({
					DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS,
					DEMO_LEAKED_PW
				})
			}
		);
	}
	const leakResults = await cliJson<LeakResultInfo[]>(
		cliBin,
		[
			'--password-env',
			'DEMO_PERSONAL_VGDB_PASS',
			'leak',
			'--all',
			'--hashlist',
			V2_HASHLIST_PATH
		],
		personalPassEnv
	);
	const leakedHit = leakResults.find((r) => r.path === 'logins/leaked-sample');
	const cleanHit = leakResults.find((r) => r.path === 'prod/db/primary');
	if (!leakedHit?.compromised || cleanHit?.compromised !== false) {
		throw new Error('Offline `vaelsguard leak` check did not match expected breach results');
	}

	// Encrypted `age` export + import into `work.vgdb` + `.vgdb` merge
	await runCapture(
		cliBin,
		[
			'--json',
			'--password-env',
			'DEMO_PERSONAL_VGDB_PASS',
			'exp',
			V2_EXPORT_AGE,
			'--passphrase-env',
			'DEMO_AGE_PASS',
			'--armor'
		],
		{
			env: buildLocalV2Env({
				DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS,
				DEMO_AGE_PASS: AGE_ARCHIVE_PASS
			})
		}
	);
	await runCapture(cliBin, ['--json', 'use', 'work', 'default'], {
		env: buildLocalV2Env()
	});
	const workPassEnv = buildLocalV2Env({
		DEMO_WORK_VGDB_PASS: WORK_VGDB_PASS,
		DEMO_AGE_PASS: AGE_ARCHIVE_PASS,
		DEMO_PERSONAL_VGDB_PASS: PERSONAL_VGDB_PASS
	});
	await runCapture(
		cliBin,
		[
			'--json',
			'--password-env',
			'DEMO_WORK_VGDB_PASS',
			'imp',
			V2_EXPORT_AGE,
			'--passphrase-env',
			'DEMO_AGE_PASS',
			'--strategy',
			'prefer-incoming'
		],
		{ env: workPassEnv }
	);
	const mergeRes = await cliJson<MergeResultInfo>(
		cliBin,
		[
			'--password-env',
			'DEMO_WORK_VGDB_PASS',
			'merge',
			PERSONAL_VGDB,
			'--other-password-env',
			'DEMO_PERSONAL_VGDB_PASS',
			'--strategy',
			'keep-both'
		],
		workPassEnv
	);
	if (mergeRes.created + mergeRes.updated + mergeRes.skipped + mergeRes.conflicts.length === 0) {
		throw new Error('Expected non-empty merge report into work.vgdb');
	}
	await runCapture(cliBin, ['--json', 'use', 'personal', 'default'], {
		env: buildLocalV2Env()
	});

	// Scoped Agent Policy + vgc_* token (seeded directly before daemon start)
	const policies = await cliJson<AgentPolicyInfo[]>(
		cliBin,
		['--password-env', 'DEMO_PERSONAL_VGDB_PASS', '--vault', 'default', 'pol', 'ls'],
		personalPassEnv
	);
	let ciReader = policies.find((p) => p.name === 'ci-reader' && !p.revoked_at);
	if (!ciReader) {
		ciReader = await cliJson<AgentPolicyInfo>(
			cliBin,
			[
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS',
				'--vault',
				'default',
				'pol',
				'add',
				'ci-reader',
				'--group',
				prodDbGroup.id,
				'--cap',
				'use',
				'--cmd',
				probeBinCanon
			],
			personalPassEnv
		);
	}

	const issuedTok = await cliJson<IssuedTokenInfo>(
		cliBin,
		[
			'--password-env',
			'DEMO_PERSONAL_VGDB_PASS',
			'--vault',
			'default',
			'pol',
			'token',
			'issue',
			'--policy',
			ciReader.id,
			'--label',
			'demo-ci',
			'--ttl',
			'300',
			'--max-uses',
			'3'
		],
		personalPassEnv
	);
	if (!issuedTok.token.startsWith('vgc_')) {
		throw new Error('Issued agent token did not start with vgc_');
	}

	// 3. Start split-socket daemon in background & unlock personal.vgdb once (`vaelsguard u`)
	//    From here on, the daemon is the sole unlocked owner of personal.vgdb.
	const daemon = spawnDaemon(cliBin);
	try {
		await waitForDaemon(cliBin, daemon.earlyExit);
		await runCapture(
			cliBin,
			[
				'--json',
				'u',
				'--socket-dir',
				LOCAL_V2_SOCK_DIR,
				'--password-env',
				'DEMO_PERSONAL_VGDB_PASS'
			],
			{ env: personalPassEnv }
		);

		const dStatus = await cliJson<DaemonStatusInfo>(
			cliBin,
			['daemon', 'status', '--socket-dir', LOCAL_V2_SOCK_DIR],
			buildLocalV2Env()
		);
		if (dStatus.unlocked_dbs.length === 0) {
			throw new Error('Daemon status reported zero unlocked databases after `vaelsguard u`');
		}

		// 4. Passwordless daemon-backed operations while the daemon owns personal.vgdb
		const daemonSecrets = await cliJson<SecretSummary[]>(
			cliBin,
			['ls', '--socket-dir', LOCAL_V2_SOCK_DIR],
			buildLocalV2Env()
		);
		if (!daemonSecrets.some((i) => i.path === 'prod/db/primary')) {
			throw new Error('Daemon `ls` missing seeded secret prod/db/primary');
		}
		if (!daemonSecrets.some((i) => i.path === 'ops/daemon-note')) {
			await runCapture(
				cliBin,
				[
					'--json',
					's',
					'ops/daemon-note',
					'--kind',
					'note',
					'--title',
					'Daemon Passwordless Note',
					'--env',
					'DEMO_NOTE_BODY',
					'--socket-dir',
					LOCAL_V2_SOCK_DIR
				],
				{
					env: buildLocalV2Env({
						DEMO_NOTE_BODY: 'Created passwordlessly via daemon.sock.'
					})
				}
			);
		}

		// Passwordless daemon-backed read/show/get/otp verification (never print secret)
		await cliJson<Record<string, unknown>>(
			cliBin,
			['show', 'prod/db/primary', '--socket-dir', LOCAL_V2_SOCK_DIR],
			buildLocalV2Env()
		);
		const gotSecret = await runCapture(
			cliBin,
			['g', 'prod/db/primary', '--socket-dir', LOCAL_V2_SOCK_DIR],
			{ env: buildLocalV2Env() }
		);
		if (gotSecret.stdout !== DEMO_AGENT_DB_SECRET) {
			throw new Error('Passwordless `vg g prod/db/primary` via daemon did not match expected secret');
		}

		const otpRes = await cliJson<OtpResultInfo>(
			cliBin,
			['otp', 'logins/demo-totp', '--socket-dir', LOCAL_V2_SOCK_DIR],
			buildLocalV2Env()
		);
		if (otpRes.kind !== 'totp' || otpRes.code.length !== 6) {
			throw new Error('Passwordless `vaelsguard otp` via daemon returned invalid TOTP');
		}

		// 5. Ergonomic `vaelsguard x` WITHOUT `--` (implicit KEY=vg:// / literal / .env, and explicit -e / -E)
		await verifyErgonomicExec(cliBin);
		console.log('    vaelsguard x (implicit & explicit -e/-E without --) ok');

		// 6. Directory-scoped `vaelsguard shell` (.vaelsguard.toml, trust, bash export/unset)
		ensureDir0700(TRUSTED_PROJECT_DIR);
		const tomlContent = [
			'db = "personal"',
			'vault = "default"',
			'',
			'[env]',
			'DEMO_DB_SECRET = "vg://default/secrets/prod/db/primary"',
			'DEMO_PROJECT_ENV = "demo-trusted"',
			''
		].join('\n');
		if (
			!fs.existsSync(TRUSTED_PROJECT_TOML) ||
			fs.readFileSync(TRUSTED_PROJECT_TOML, 'utf8') !== tomlContent
		) {
			fs.writeFileSync(TRUSTED_PROJECT_TOML, tomlContent, { mode: 0o600 });
		}
		fs.chmodSync(TRUSTED_PROJECT_TOML, 0o600);

		await runCapture(cliBin, ['--json', 'shell', 'trust', TRUSTED_PROJECT_DIR], {
			env: buildLocalV2Env()
		});
		await verifyShellExportRoundtrip(cliBin);
		console.log('    vaelsguard shell (trust + export bash inside/outside trusted dir) ok');

		// 7. AgentExec over agent.sock
		const execRes = await runCapture(
			cliBin,
			[
				'x',
				'-B',
				'DEMO_DB_SECRET=vg://default/secrets/prod/db/primary',
				'--token-env',
				'DEMO_AGENT_TOK',
				'--socket-dir',
				LOCAL_V2_SOCK_DIR,
				'--',
				probeBinCanon
			],
			{ env: buildLocalV2Env({ DEMO_AGENT_TOK: issuedTok.token }) }
		);
		const expectedLine = `AGENT_EXEC_OK len=${DEMO_AGENT_DB_SECRET.length} fnv1a=${fnv1a64Hex(DEMO_AGENT_DB_SECRET)} leaked=false`;
		const actualLine = execRes.stdout.trim();
		if (actualLine !== expectedLine) {
			throw new Error(`AgentExec verification mismatch: expected "${expectedLine}", got "${actualLine}"`);
		}
		console.log(`    ${actualLine}`);

		// Verify VGDB1\0 container integrity and absence of -wal/-shm sidecars after daemon writes
		assertVgdb1Container(PERSONAL_VGDB);

		return { daemon, probeBinCanon, agentExecSummary: actualLine };
	} catch (err) {
		await daemon.stop();
		throw err;
	}
}

function printCheatSheet(keys: DemoKeys, splitDb: boolean, probeBinCanon: string): void {
	const authDbPath = path.relative(REPO_ROOT, path.join(DEMO_DIR, 'vaelsguard.sqlite'));
	const vaultDbPath = splitDb
		? path.relative(REPO_ROOT, path.join(DEMO_DIR, 'vaelsguard-vault.sqlite'))
		: `${authDbPath} (shared)`;
	const localDbRel = path.relative(REPO_ROOT, LOCAL_DB);
	const backupRel = path.relative(REPO_ROOT, LOCAL_BACKUP_DB);
	const keyfileRel = path.relative(REPO_ROOT, USB_KEYFILE);
	const litestreamRel = path.relative(REPO_ROOT, LITESTREAM_CFG);

	const v2CfgRel = path.relative(REPO_ROOT, LOCAL_V2_CONFIG_DIR);
	const v2DataRel = path.relative(REPO_ROOT, LOCAL_V2_DATA_DIR);
	const v2SockRel = path.relative(REPO_ROOT, LOCAL_V2_SOCK_DIR);
	const personalVgdbRel = path.relative(REPO_ROOT, PERSONAL_VGDB);
	const workVgdbRel = path.relative(REPO_ROOT, WORK_VGDB);
	const fipsVgdbRel = path.relative(REPO_ROOT, FIPS_VGDB);
	const exportAgeRel = path.relative(REPO_ROOT, V2_EXPORT_AGE);
	const demoEnvRel = path.relative(REPO_ROOT, V2_DOTENV_PATH);
	const trustedProjRel = path.relative(REPO_ROOT, TRUSTED_PROJECT_DIR);
	const daemonLogRel = path.relative(REPO_ROOT, DAEMON_LOG);
	const probeBinRel = path.relative(REPO_ROOT, probeBinCanon);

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

Local-First .vgdb + Shared Daemon + age + Agent Policy:
  Config Dir:       ${v2CfgRel}
  Data Dir:         ${v2DataRel}
  Socket Dir:       ${v2SockRel} (daemon.sock + agent.sock)
  Daemon Log:       ${daemonLogRel}
  Databases:        ${personalVgdbRel} (active: personal), ${workVgdbRel} (work), ${fipsVgdbRel} (fips)
  Vaults:           default, ops
  age Archive:      ${exportAgeRel} (armored VGA1)
  Dotenv Fixture:   ${demoEnvRel}
  Trusted Project:  ${trustedProjRel} (.vaelsguard.toml)
  Passphrases/Tok:  <redacted>
  Agent Probe Bin:  ${probeBinRel}
  Seeded Local v2:  prod/db/primary (+ custom field 'region', attachment 'prod-db-ca.pem')
                    ops/daemon-note, logins/demo-totp, passkeys/github, policy 'ci-reader'

Seeded Remote Vaults & Typed Items:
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

Sample Local-First CLI Commands (daemon-backed, passwordless while unlocked):
  export VAELSGUARD_CONFIG_DIR=${v2CfgRel} VAELSGUARD_DATA_DIR=${v2DataRel} VAELSGUARD_RUNTIME_DIR=${v2SockRel}
  ./target/debug/vaelsguard db ls
  ./target/debug/vaelsguard ls
  ./target/debug/vaelsguard show prod/db/primary
  ./target/debug/vaelsguard otp logins/demo-totp
  ./target/debug/vaelsguard pol ls
  ./target/debug/vaelsguard daemon status
  ./target/debug/vaelsguard x DEMO_DB_SECRET=vg://default/secrets/prod/db/primary DEMO_LITERAL=hello ${demoEnvRel} env
  ./target/debug/vaelsguard x -e DEMO_DB_SECRET=vg://default/secrets/prod/db/primary -E ${demoEnvRel} env
  (cd ${trustedProjRel} && ./target/debug/vaelsguard shell status && ./target/debug/vaelsguard shell export bash)
  ./target/debug/vaelsguard shell hook pwsh
  ./target/debug/vaelsguard shell completion nushell
  DEMO_FIPS_VGDB_PASS='<redacted>' ./target/debug/vaelsguard --local-db ${fipsVgdbRel} --fips --password-env DEMO_FIPS_VGDB_PASS ls
  ./target/debug/vaelsguard l
  DEMO_AGENT_TOK='<redacted>' ./target/debug/vaelsguard x \\
    -B DEMO_DB_SECRET=vg://default/secrets/prod/db/primary \\
    --token-env DEMO_AGENT_TOK -- ${probeBinRel}

Sample Remote CLI Commands:
  VAELSGUARD_API_KEY='${keys.cliKey}' ./target/debug/vaelsguard \\
    --server ${DEMO_URL} --vault prod-infra secret list

  VAELSGUARD_API_KEY='${keys.cliKey}' ./target/debug/vaelsguard \\
    --server ${DEMO_URL} run \\
    --env DEMO_DB_PASS=vg://prod-infra/secrets/db/postgres#password \\
    -- env

  DEMO_LOCAL_PASS='${LOCAL_PASSPHRASE}' ./target/debug/vaelsguard \\
    --local-db ${localDbRel} --litestream --password-env DEMO_LOCAL_PASS \\
    --keyfile ${keyfileRel} --vault personal-laptop secret list

Rune Desktop Client:
  cargo run --manifest-path desktop/Cargo.toml
========================================================================`);
}

async function runSmokeChecks(
	keys: DemoKeys,
	cliBin: string,
	daemon: DaemonHandle,
	agentExecSummary: string
): Promise<void> {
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
	const secretsList = (await secretsResp.json()) as { items: SecretSummary[] };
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
	const backupItems = await cliJson<{ items?: SecretSummary[] } | SecretSummary[]>(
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

	// Verify age archive armor header and work.vgdb merge contents.
	const ageText = fs.readFileSync(V2_EXPORT_AGE, 'utf8');
	if (!ageText.includes('-----BEGIN AGE ENCRYPTED FILE-----')) {
		throw new Error('Smoke check failed: personal-backup.age missing armored age header');
	}
	const workSecrets = await cliJson<SecretSummary[]>(
		cliBin,
		['--local-db', WORK_VGDB, '--password-env', 'DEMO_WORK_VGDB_PASS', '--vault', 'default', 'ls'],
		buildLocalV2Env({ DEMO_WORK_VGDB_PASS: WORK_VGDB_PASS })
	);
	if (!workSecrets.some((i) => i.path === 'prod/db/primary')) {
		throw new Error('Smoke check failed: work.vgdb missing imported/merged prod/db/primary');
	}

	// Verify VGDB1\0 containers (and zero -wal/-shm sidecars) + FIPS refusal on fips.vgdb.
	assertVgdb1Container(PERSONAL_VGDB);
	assertVgdb1Container(FIPS_VGDB);
	const fipsLeakRes = await runCapture(
		cliBin,
		[
			'--local-db',
			FIPS_VGDB,
			'--fips',
			'--password-env',
			'DEMO_FIPS_VGDB_PASS',
			'leak',
			'--all',
			'--hashlist',
			V2_HASHLIST_PATH
		],
		{
			env: buildLocalV2Env({ DEMO_FIPS_VGDB_PASS: FIPS_VGDB_PASS }),
			allowFailure: true
		}
	);
	if (fipsLeakRes.code === 0 || !/fips/i.test(fipsLeakRes.stderr)) {
		throw new Error(
			`Smoke check failed: expected FIPS refusal on \`vaelsguard --fips leak\`, got code=${fipsLeakRes.code} stderr=${fipsLeakRes.stderr}`
		);
	}

	// Verify ergonomic `vaelsguard x` (implicit & explicit -e/-E without `--`), `shell` export/unset,
	// `shell hook pwsh` (ConvertFrom-Json, no Invoke-Expression), and `shell completion nushell`.
	await verifyErgonomicExec(cliBin);
	await verifyShellExportRoundtrip(cliBin);
	const pwshHookRes = await runCapture(cliBin, ['shell', 'hook', 'pwsh'], {
		env: buildLocalV2Env()
	});
	if (
		!pwshHookRes.stdout.includes('ConvertFrom-Json') ||
		pwshHookRes.stdout.includes('Invoke-Expression')
	) {
		throw new Error(
			'Smoke check failed: `vaelsguard shell hook pwsh` must use ConvertFrom-Json and never Invoke-Expression'
		);
	}
	const nuCompRes = await runCapture(cliBin, ['shell', 'completion', 'nushell'], {
		env: buildLocalV2Env()
	});
	for (const binName of ['vaelsguard', 'vg', 'vguard', 'vgd']) {
		if (!nuCompRes.stdout.includes(binName)) {
			throw new Error(
				`Smoke check failed: \`vaelsguard shell completion nushell\` missing completion for ${binName}`
			);
		}
	}

	// Verify negative AgentExec denial on disallowed shell (/bin/sh).
	const pols = await cliJson<AgentPolicyInfo[]>(
		cliBin,
		['--vault', 'default', 'pol', 'ls', '--socket-dir', LOCAL_V2_SOCK_DIR],
		buildLocalV2Env()
	);
	const ciReader = pols.find((p) => p.name === 'ci-reader' && !p.revoked_at);
	if (!ciReader) {
		throw new Error('Smoke check failed: ci-reader policy missing');
	}
	const deniedTok = await cliJson<IssuedTokenInfo>(
		cliBin,
		[
			'--vault',
			'default',
			'pol',
			'token',
			'issue',
			'--policy',
			ciReader.id,
			'--ttl',
			'60',
			'--max-uses',
			'1',
			'--socket-dir',
			LOCAL_V2_SOCK_DIR
		],
		buildLocalV2Env()
	);
	const deniedRes = await runCapture(
		cliBin,
		[
			'x',
			'-B',
			'DEMO_DB_SECRET=vg://default/secrets/prod/db/primary',
			'--token-env',
			'DEMO_AGENT_TOK',
			'--socket-dir',
			LOCAL_V2_SOCK_DIR,
			'--',
			'/bin/sh',
			'-c',
			'true'
		],
		{ env: buildLocalV2Env({ DEMO_AGENT_TOK: deniedTok.token }), allowFailure: true }
	);
	if (deniedRes.code === 0) {
		throw new Error('Smoke check failed: disallowed shell /bin/sh was not denied by AgentExec');
	}

	// Lock daemon session (`vaelsguard l`) and verify passwordless `ls` fails closed, then stop daemon.
	await runCapture(
		cliBin,
		['--json', 'l', '--socket-dir', LOCAL_V2_SOCK_DIR],
		{ env: buildLocalV2Env() }
	);
	const lockedLs = await runCapture(
		cliBin,
		['ls', '--socket-dir', LOCAL_V2_SOCK_DIR],
		{ env: buildLocalV2Env(), allowFailure: true }
	);
	if (lockedLs.code === 0) {
		throw new Error('Smoke check failed: passwordless `ls` succeeded after `vaelsguard l`');
	}
	await daemon.stop();

	console.log(
		`    ok: embedded UI (/), /health, typed secrets, local backup, VGDB1 + FIPS + x + shell + daemon + age + ${agentExecSummary}, lock & stop verified`
	);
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
	let daemon: DaemonHandle | undefined;

	const onSignal = (): void => {
		void Promise.allSettled([daemon?.stop() ?? Promise.resolve(), server.stop()]).finally(() => {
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

		if (!(await cliSecretExists(cliBin, prodArgs, 'secret', 'stripe/webhook-secret', remoteEnv))) {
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
		if (!(await cliSecretExists(cliBin, prodArgs, 'cert', 'tls/api-gateway', remoteEnv))) {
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
		if (!(await cliSecretExists(cliBin, prodArgs, 'key', 'ssh/deploy-prod', remoteEnv))) {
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

		if (!(await cliSecretExists(cliBin, prodArgs, 'key', 'tls/api-gateway-key', remoteEnv))) {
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

		const certSecret = await cliJson<{ secret: SecretSummary }>(
			cliBin,
			[...prodArgs, 'cert', 'get', 'tls/api-gateway'],
			remoteEnv
		);
		const tlsKeySecret = await cliJson<{ secret: SecretSummary }>(
			cliBin,
			[...prodArgs, 'key', 'get', 'tls/api-gateway-key'],
			remoteEnv
		);
		const linksResp = await session.json<{ links: SecretLinkInfo[] }>(
			'GET',
			`/api/v1/vaults/${prodVault.id}/links`
		);
		const alreadyLinked = linksResp.links.some(
			(l) =>
				l.link_kind === 'cert_key' &&
				l.source_id === certSecret.secret.id &&
				l.target_id === tlsKeySecret.secret.id
		);
		if (!alreadyLinked) {
			await runCapture(
				cliBin,
				[...prodArgs, 'cert', 'link-key', 'tls/api-gateway', 'tls/api-gateway-key'],
				{ env: remoteEnv }
			);
		}

		// 4. Login: ops/grafana-admin
		if (!(await cliSecretExists(cliBin, prodArgs, 'login', 'ops/grafana-admin', remoteEnv))) {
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
		if (!(await cliSecretExists(cliBin, prodArgs, 'note', 'runbooks/incident-recovery', remoteEnv))) {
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
			'--litestream',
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
		if (!(await cliSecretExists(cliBin, localVaultArgs, 'secret', 'laptop/wifi-recovery', localEnv))) {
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

		const localV2 = await setupLocalV2Showcase(cliBin);
		daemon = localV2.daemon;

		printCheatSheet(keys, splitDb, localV2.probeBinCanon);

		if (smoke) {
			await runSmokeChecks(keys, cliBin, localV2.daemon, localV2.agentExecSummary);
			return;
		}

		console.log('\nDemo server and local daemon are running. Press Ctrl+C to stop.');
		await new Promise<void>(() => {
			// Keep running until SIGINT/SIGTERM triggers graceful shutdown.
		});
	} finally {
		process.off('SIGINT', onSignal);
		process.off('SIGTERM', onSignal);
		await Promise.allSettled([daemon?.stop() ?? Promise.resolve(), server.stop()]);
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
