// Isolated browser smoke test against synthetic API fixtures; never contacts a vault.
// Run after the static build: node scripts/ui-smoke.mjs
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { resolve, extname } from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';

const root = resolve('build');
const artifacts = resolve('.svelte-kit/ui-smoke');
await mkdir(artifacts, { recursive: true });
const requests = [];
const policyRows = [];
const agentPolicies = [];
const vault = {
	id: '01900000-0000-7000-8000-000000000001',
	name: 'Operations',
	slug: 'operations',
	encryption_mode: 'server_sealed',
	description: null,
	row_version: 1
};
const ca = { id: '01900000-0000-7000-8000-000000000002', name: 'Test CA' };
const role = { id: '01900000-0000-7000-8000-000000000003', name: 'Test role', max_ttl_secs: 3600 };
const target = {
	id: '01900000-0000-7000-8000-000000000004',
	name: 'test-db',
	target_kind: 'postgres',
	status: 'active',
	max_ttl_secs: 3600
};
const nativeRows = ['First entry', 'Search target'].map((title, index) => ({
	id: `01900000-0000-7000-8000-00000000001${index}`,
	vault_id: vault.id,
	secret_kind: 'secret',
	title,
	path: `entry-${index}`,
	tags: [],
	row_version: 1,
	current_version_num: 1,
	created_at: '2026-12-01T00:00:00Z',
	updated_at: '2026-12-01T00:00:00Z',
	deleted_at: null,
	expires_at: null,
	disabled: false
}));
function fixture(path, method, body) {
	if (path === '/session') return {};
	if (path === '/health') return { status: 'ok', vault: true, locked: false };
	if (path.endsWith('/me'))
		return { is_admin: true, roles: ['owner'], user_id: vault.id, tenant_id: vault.id };
	if (path.endsWith('/system/status')) return { locked: false, kek_id: 'test', db_mode: 'shared' };
	if (path.endsWith('/members')) return { members: [] };
	if (path === '/api/v1/vaults') return { vaults: [vault] };
	if (path.endsWith('/folders')) return { folders: [] };
	if (path.endsWith('/items') && !path.includes('/backends/')) return { items: nativeRows };
	if (path.endsWith('/versions')) return { versions: [] };
	if (path.includes('/secrets/'))
		return { secret: nativeRows.find((row) => path.endsWith(row.id)), links: [] };
	if (path === '/api/v1/policies/evaluate') return { effect: 'deny', reason: 'no_matching_policy' };
	if (path === '/api/v1/policies') {
		if (method === 'POST') {
			const row = { ...body, id: ca.id, status: 'active', row_version: 1 };
			policyRows.push(row);
			return row;
		}
		return { policies: policyRows };
	}
	if (path.endsWith('/bindings')) return { bindings: [] };
	if (path === '/api/v1/backends')
		return { backends: [{ name: 'test-store', kind: 'kdbx_db', allow_writes: true }] };
	if (path.endsWith('/reveal')) return { value: 'synthetic-remote-value' };
	if (path.includes('/backends/') && path.endsWith('/items'))
		return { items: [{ path: 'team/item', title: 'Remote item' }] };
	if (path.includes('/backends/') && path.includes('/items/'))
		return { path: 'team/item', title: 'Remote item' };
	if (path.endsWith('/cas')) return { cas: [ca] };
	if (path.endsWith('/roles')) return { roles: [role] };
	if (path.endsWith('/certs')) return { certs: [] };
	if (path.endsWith('/issue') && path.includes('/pki/'))
		return { certificate_pem: 'SYNTHETIC CERTIFICATE', private_key_pem: 'synthetic-private-key' };
	if (path === '/api/v1/jit/targets') return method === 'GET' ? [target] : target;
	if (path === '/api/v1/jit/requests' || path === '/api/v1/jit/leases') return [];
	if (path.endsWith('/issue') && path.includes('/jit/'))
		return { lease: { id: ca.id }, secret: 'synthetic-jit-credential' };
	if (path.endsWith('/agent-policies')) {
		if (method === 'POST') {
			const policy = { ...body, id: role.id };
			agentPolicies.push(policy);
			return { policy };
		}
		return { policies: agentPolicies };
	}
	if (path.endsWith('/agent-tokens'))
		return method === 'POST'
			? { token: 'vgc_synthetic_test_token', meta: { id: ca.id, label: body.label } }
			: { tokens: [] };
	if (path.endsWith('/passkeys'))
		return { passkeys: [{ credential_id: 'test-key', label: 'Test passkey', alg: 'ed25519' }] };
	if (path.endsWith('/mfa/enroll')) return { otpauth_uri: 'otpauth://totp/test?secret=SYNTHETIC' };
	if (path.endsWith('/mfa/recovery')) return { recovery_code: 'synthetic-recovery-code' };
	if (path.endsWith('/quorum/init'))
		return { shares: ['synthetic-share-one', 'synthetic-share-two'] };
	if (path === '/api/v1/search')
		return {
			hits: [
				{
					source: 'vault',
					source_id: vault.id,
					source_name: vault.slug,
					id: nativeRows[1].id,
					kind: 'secret',
					path: nativeRows[1].path,
					title: 'Search target',
					tags: [],
					status: 'live'
				},
				{
					source: 'backend',
					source_id: null,
					source_name: 'test-store',
					id: 'team/item',
					kind: 'secret',
					path: 'team/item',
					title: 'Remote search target',
					tags: [],
					status: 'live'
				}
			],
			incomplete: false
		};
	return {};
}
const server = createServer(async (req, res) => {
	try {
		const url = new URL(req.url, 'http://localhost');
		if (url.pathname.startsWith('/api/') || ['/session', '/health'].includes(url.pathname)) {
			let raw = '';
			for await (const chunk of req) raw += chunk;
			const body = raw ? JSON.parse(raw) : undefined;
			requests.push({ path: url.pathname, query: url.search, method: req.method, body });
			if (req.method !== 'GET') assert.equal(req.headers['x-csrf-token'], 'synthetic-csrf');
			res.setHeader('set-cookie', 'neotales.csrf=synthetic-csrf; Path=/; SameSite=Strict');
			res.setHeader('content-type', 'application/json');
			res.end(JSON.stringify(fixture(url.pathname, req.method, body)));
			return;
		}
		const path = resolve(root, `.${url.pathname === '/' ? '/index.html' : url.pathname}`);
		if (!path.startsWith(`${root}/`)) {
			res.writeHead(404).end();
			return;
		}
		res.setHeader(
			'content-type',
			{
				'.js': 'text/javascript',
				'.css': 'text/css',
				'.html': 'text/html',
				'.json': 'application/json'
			}[extname(path)] ?? 'application/octet-stream'
		);
		res.end(await readFile(path));
	} catch (error) {
		res.writeHead(500).end(String(error));
	}
});
server.listen(0, '127.0.0.1');
await once(server, 'listening');
const browser = spawn(
	process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
	[
		'--headless',
		'--no-sandbox',
		'--disable-gpu',
		'--remote-debugging-port=0',
		`--user-data-dir=${artifacts}/profile`,
		'about:blank'
	],
	{ stdio: ['ignore', 'ignore', 'pipe'] }
);
let socket;
try {
	const endpoint = await new Promise((accept, reject) => {
		let output = '';
		const timeout = setTimeout(() => reject(new Error('Chrome startup timed out')), 15000);
		browser.stderr.on('data', (chunk) => {
			output += chunk;
			const found = output.match(/DevTools listening on (ws:\/\/[^\s]+)/);
			if (found) {
				clearTimeout(timeout);
				accept(found[1]);
			}
		});
		browser.once('error', reject);
	});
	socket = new WebSocket(endpoint);
	await once(socket, 'open');
	let sequence = 0;
	const pending = new Map();
	const exceptions = [];
	socket.addEventListener('message', ({ data }) => {
		const message = JSON.parse(data);
		if (message.method === 'Runtime.exceptionThrown')
			exceptions.push(message.params.exceptionDetails);
		if (message.id) {
			const callback = pending.get(message.id);
			pending.delete(message.id);
			if (message.error) callback.reject(new Error(message.error.message));
			else callback.accept(message.result);
		}
	});
	function send(method, params = {}, sessionId) {
		return new Promise((accept, reject) => {
			const id = ++sequence;
			pending.set(id, { accept, reject });
			socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
		});
	}
	const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
	const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
	const cdp = (method, params) => send(method, params, sessionId);
	await cdp('Runtime.enable');
	async function evaluate(expression) {
		const result = await cdp('Runtime.evaluate', {
			expression,
			awaitPromise: true,
			returnByValue: true
		});
		if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
		return result.result.value;
	}
	await cdp('Page.navigate', { url: `http://127.0.0.1:${server.address().port}` });
	await evaluate(`new Promise((resolve, reject) => {
		let frames = 0;
		function check() { if (document.querySelector('nav button')) resolve(); else if (++frames > 600) reject(Error('UI did not load')); else requestAnimationFrame(check); }
		check();
	})`);
	await evaluate(`window.smoke = {
		async settle() { await new Promise(r => setTimeout(r, 150)); },
		async tab(name) { const button = [...document.querySelectorAll('nav button')].find(b => b.textContent.trim() === name); if (!button) throw Error('Missing tab '+name); button.click(); await this.settle(); },
		form(name) { const form = [...document.querySelectorAll('form')].find(f => f.querySelector('h3')?.textContent === name); if (!form) throw Error('Missing form '+name); return form; },
		set(name, field, value) { const input = this.form(name).elements.namedItem(field); input.value = value; input.dispatchEvent(new Event(input.tagName === 'SELECT' ? 'change' : 'input', {bubbles:true})); },
		async submit(name) { this.form(name).requestSubmit(); await this.settle(); },
		async select(label, value) { const select = [...document.querySelectorAll('label')].find(l => l.querySelector('select') && l.textContent.trim().startsWith(label))?.querySelector('select'); if (!select) throw Error('Missing select '+label); select.value = value; select.dispatchEvent(new Event('change',{bubbles:true})); await this.settle(); }
	}`);
	await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'k', code: 'KeyK', modifiers: 2 });
	await evaluate('smoke.settle()');
	assert.equal(
		await evaluate(`document.activeElement?.getAttribute('aria-label')`),
		'Search all vaults and remote stores'
	);
	await evaluate(
		`(async () => { document.querySelector('[aria-label="Global search"] li button').click(); await smoke.settle(); })()`
	);
	assert.equal(
		await evaluate(
			`[...document.querySelectorAll('button[aria-pressed="true"]')].some(button => button.textContent.includes('Search target'))`
		),
		true
	);
	await evaluate(
		`(async () => { await smoke.tab('Search'); document.querySelectorAll('[aria-label="Global search"] li button')[1].click(); await smoke.settle(); })()`
	);
	assert.equal(await evaluate(`document.querySelector('.workflow select').value`), 'test-store');
	assert.equal(
		await evaluate(`document.querySelector('.workflow > label input')?.value`),
		'team/item'
	);
	await evaluate(
		`(async () => { await smoke.tab('Policies'); smoke.set('Create policy','name','test-policy'); await smoke.submit('Create policy'); })()`
	);
	assert.deepEqual(
		requests.find((r) => r.path === '/api/v1/policies' && r.method === 'POST').body.document
			.rules[0].capabilities,
		['read']
	);
	assert.equal(
		await evaluate(`smoke.form('Save policy').elements.namedItem('name').value`),
		'test-policy'
	);
	await evaluate(
		`(async () => { await smoke.tab('Remote Stores'); await smoke.select('Store','test-store'); document.querySelector('.workflow li button').click(); await smoke.settle(); [...document.querySelectorAll('button')].find(b=>b.textContent.trim()==='Reveal value').click(); await smoke.settle(); })()`
	);
	assert.equal(
		await evaluate(`document.querySelector('.secret-result pre')?.textContent`),
		'synthetic-remote-value'
	);
	await evaluate(
		`(async () => { await smoke.tab('PKI'); await smoke.select('Authority', ${JSON.stringify(ca.id)}); smoke.set('Issue leaf certificate','common_name','example.com'); await smoke.submit('Issue leaf certificate'); })()`
	);
	assert.match(
		await evaluate(`document.querySelector('.secret-result pre')?.textContent ?? ''`),
		/synthetic-private-key/
	);
	await evaluate(
		`(async () => { await smoke.tab('JIT Access'); await smoke.select('Target', ${JSON.stringify(target.id)}); await smoke.submit('Issue ephemeral credential'); })()`
	);
	assert.match(
		await evaluate(`document.querySelector('.secret-result pre')?.textContent ?? ''`),
		/synthetic-jit-credential/
	);
	await evaluate(
		`(async () => { await smoke.tab('Security'); await smoke.submit('Enroll TOTP'); })()`
	);
	assert.match(
		await evaluate(`document.querySelector('.secret-result pre')?.textContent ?? ''`),
		/otpauth:/
	);
	await evaluate(`(async () => { await smoke.submit('Issue recovery code'); })()`);
	assert.equal(await evaluate(`document.querySelectorAll('.secret-result').length`), 1);
	await evaluate(
		`smoke.form('Issue recovery code').querySelector('button[type="button"]').click()`
	);
	assert.equal(await evaluate(`document.querySelectorAll('.secret-result').length`), 0);
	await evaluate(
		`(async () => { await smoke.select('Vault', ${JSON.stringify(vault.id)}); smoke.set('Create agent policy', 'name', 'test-agent'); await smoke.submit('Create agent policy'); smoke.set('Issue agent token', 'label', 'test-token'); await smoke.submit('Issue agent token'); })()`
	);
	assert.equal(
		await evaluate(`document.querySelector('.secret-result pre')?.textContent`),
		'vgc_synthetic_test_token'
	);
	await evaluate(`smoke.form('Issue agent token').querySelector('button[type="button"]').click()`);
	for (const [width, theme] of [
		[1440, 'dark'],
		[390, 'light']
	]) {
		await cdp('Emulation.setDeviceMetricsOverride', {
			width,
			height: 1000,
			deviceScaleFactor: 1,
			mobile: width < 500
		});
		await evaluate(
			`document.documentElement.classList.toggle('dark', ${theme === 'dark'}); smoke.settle()`
		);
		assert.equal(await evaluate(`document.documentElement.scrollWidth <= innerWidth`), true);
		const shot = await cdp('Page.captureScreenshot', { format: 'png' });
		await writeFile(`${artifacts}/${theme}-${width}.png`, Buffer.from(shot.data, 'base64'));
	}
	assert.deepEqual(exceptions, []);
	console.log(
		`Browser smoke passed: search shortcut and native/remote navigation, policy create/edit hydration, remote reveal, X.509 issuance, JIT issuance, MFA enrollment/recovery/dismissal; ${requests.length} fixture requests; two responsive screenshots; no runtime exceptions.`
	);
} finally {
	socket?.close();
	browser.kill();
	server.close();
}
