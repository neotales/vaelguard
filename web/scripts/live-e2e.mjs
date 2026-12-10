// Real Chromium -> embedded SvelteKit -> Axum -> disposable SQLite. No route mocks.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, writeFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repo = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
const target = join(repo, 'target');
const home = await mkdtemp(join(tmpdir(), 'vaelguard-live-e2e-'));
const password = 'DisposableWebPassword123!';
let server;
let browser;
let socket;
const failures = [];
const requests = [];
const exceptions = [];
const consoleErrors = [];
const inflight = new Set();
const requestMethods = new Map();
const pending = new Map();
let serverLogBytes = 0;
let serverSpawnFailed = false;
const securityErrors = [];

async function stop(child) {
	if (!child || !child.pid || child.exitCode !== null || child.signalCode !== null) return;
	const exited = once(child, 'exit');
	child.kill('SIGTERM');
	const timeout = setTimeout(() => child.kill('SIGKILL'), 5000);
	try {
		await exited;
	} finally {
		clearTimeout(timeout);
	}
}

try {
	// Always rebuild: include_dir must embed the current web/build, not stale assets.
	const build = spawn(
		'cargo',
		['build', '-p', 'vaelguard-server', '--features', 'embed-ui', '--locked'],
		{
			cwd: repo,
			env: { ...process.env, CARGO_BUILD_JOBS: '1', CARGO_TARGET_DIR: target },
			stdio: 'inherit'
		}
	);
	const [code] = await once(build, 'exit');
	assert.equal(code, 0, 'embedded server build failed');
	const reservation = createServer();
	reservation.listen(0, '127.0.0.1');
	await once(reservation, 'listening');
	const port = reservation.address().port;
	await new Promise((accept, reject) => reservation.close((e) => (e ? reject(e) : accept())));
	const host = `127.0.0.1:${port}`;
	const url = `http://${host}`;
	const config = join(home, 'server.toml');
	await writeFile(
		config,
		`listen_addr = "${host}"\nallowed_hosts = ["${host}"]\nallowed_origins = ["${url}"]\n`
	);
	// Do not inherit another vault, auth provider, or host configuration.
	const env = Object.fromEntries(
		Object.entries(process.env).filter(([key]) => !key.startsWith('VAELGUARD_'))
	);
	server = spawn(join(target, 'debug/vaelguard-server'), [], {
		cwd: home,
		env: {
			...env,
			VAELGUARD_CONFIG: config,
			VAELGUARD_AUTH_KEY: '43'.repeat(32),
			VAELGUARD_VAULT_KEK: '44'.repeat(32),
			VAELGUARD_ADMIN_EMAIL: 'admin@web.test',
			VAELGUARD_ADMIN_PASSWORD: password
		},
		stdio: ['ignore', 'pipe', 'pipe']
	});
	server.stdout.on('data', (chunk) => (serverLogBytes += chunk.length));
	server.stderr.on('data', (chunk) => (serverLogBytes += chunk.length));
	server.once('error', () => (serverSpawnFailed = true));
	let ready = false;
	for (let attempt = 0; attempt < 200; attempt++) {
		if (serverSpawnFailed) throw new Error('Live server spawn failed');
		if (server.exitCode !== null) throw new Error(`Server exited (${server.exitCode})`);
		try {
			const response = await fetch(`${url}/health`, { signal: AbortSignal.timeout(1000) });
			if (response.ok) {
				const health = await response.json();
				assert.equal(health.vault, true);
				assert.equal(health.locked, false);
				ready = true;
				break;
			}
		} catch {
			// Only bounded startup readiness retries; workflow errors never retry.
		}
		await new Promise((accept) => setTimeout(accept, 100));
	}
	assert.ok(ready, `Live server did not start (${serverLogBytes} log bytes withheld)`);
	browser = spawn(
		process.env.CHROMIUM ?? '/usr/bin/chromium-browser',
		[
			'--headless',
			'--no-sandbox',
			'--disable-gpu',
			'--remote-debugging-port=0',
			`--user-data-dir=${join(home, 'chromium')}`,
			'about:blank'
		],
		{ stdio: ['ignore', 'ignore', 'pipe'] }
	);
	const endpoint = await new Promise((accept, reject) => {
		let output = '';
		const timeout = setTimeout(() => reject(Error('Chromium startup timed out')), 15000);
		browser.once('error', reject);
		browser.stderr.on('data', (chunk) => {
			output += chunk;
			const match = output.match(/DevTools listening on (ws:\/\/[^\s]+)/);
			if (match) {
				clearTimeout(timeout);
				accept(match[1]);
			}
		});
	});
	socket = new WebSocket(endpoint);
	await once(socket, 'open');
	let sequence = 0;
	socket.addEventListener('message', ({ data }) => {
		const message = JSON.parse(data);
		if (message.method === 'Network.requestWillBeSent') {
			inflight.add(message.params.requestId);
			requestMethods.set(message.params.requestId, message.params.request.method);
		}
		if (['Network.loadingFinished', 'Network.loadingFailed'].includes(message.method)) {
			inflight.delete(message.params.requestId);
		}
		if (message.method === 'Runtime.exceptionThrown') {
			exceptions.push('uncaught page exception');
		}
		if (message.method === 'Runtime.consoleAPICalled' && message.params.type === 'error') {
			consoleErrors.push('console.error');
		}
		if (message.method === 'Log.entryAdded' && message.params.entry.level === 'error') {
			const entry = message.params.entry;
			if (entry.source === 'security') {
				securityErrors.push(
					entry.text.includes('Content Security Policy')
						? 'CSP violation'
						: 'browser security error'
				);
			}
		}
		if (message.method === 'Network.responseReceived') {
			const response = message.params.response;
			const path = new URL(response.url).pathname;
			if (path.startsWith('/api/') || ['/session', '/sign-in'].includes(path)) {
				requests.push({
					path,
					method: requestMethods.get(message.params.requestId),
					expectedSearch:
						path === '/api/v1/search' &&
						new URL(response.url).searchParams.get('q') === 'Live Browser Secret',
					status: response.status
				});
				// The initial signed-out session probe is the sole expected denial.
				if (response.status >= 400 && !(path === '/session' && response.status === 401)) {
					failures.push({ path, status: response.status });
				}
			}
		}
		if (message.method === 'Network.loadingFailed' && !message.params.canceled) {
			failures.push({ network: message.params.errorText });
		}
		if (message.id) {
			const callback = pending.get(message.id);
			pending.delete(message.id);
			clearTimeout(callback.timeout);
			if (message.error) callback.reject(Error(message.error.message));
			else callback.accept(message.result);
		}
	});
	function send(method, params = {}, sessionId) {
		return new Promise((accept, reject) => {
			const id = ++sequence;
			const timeout = setTimeout(() => reject(Error(`CDP timeout: ${method}`)), 20000);
			pending.set(id, { accept, reject, timeout });
			socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
		});
	}
	const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
	const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
	const cdp = (method, params) => send(method, params, sessionId);
	await cdp('Runtime.enable');
	await cdp('Network.enable');
	await cdp('Log.enable');
	await cdp('Page.enable');
	await cdp('Page.addScriptToEvaluateOnNewDocument', {
		source: `window.cspViolations = [];
			document.addEventListener('securitypolicyviolation', event => {
				window.cspViolations.push({directive: event.effectiveDirective, blocked: event.blockedURI});
			});`
	});
	async function evaluate(expression) {
		const result = await cdp('Runtime.evaluate', {
			expression,
			awaitPromise: true,
			returnByValue: true
		});
		if (result.exceptionDetails) throw Error('Browser evaluation failed (details withheld)');
		return result.result.value;
	}
	async function wait(expression, label) {
		const completed = await evaluate(`(async () => {
			const deadline = Date.now() + 10000;
			while (!(${expression})) {
				if (Date.now() > deadline) return false;
				await new Promise(r => setTimeout(r, 50));
			}
			return true;
		})()`);
		assert.ok(completed, `Timed out: ${label}`);
	}
	async function click(text, selector = 'button') {
		const expression = `[...document.querySelectorAll(${JSON.stringify(selector)})].find(b => b.textContent.trim() === ${JSON.stringify(text)} && !b.disabled)`;
		await wait(expression, `button ${text}`);
		await evaluate(`(${expression}).click()`);
	}
	async function fill(selector, value) {
		await wait(`document.querySelector(${JSON.stringify(selector)})`, `field ${selector}`);
		await evaluate(`(() => {
			const input = document.querySelector(${JSON.stringify(selector)});
			input.value = ${JSON.stringify(value)};
			input.dispatchEvent(new Event(input.tagName === 'SELECT' ? 'change' : 'input', {bubbles:true}));
		})()`);
	}
	async function workflow(title, fields) {
		await wait(
			`[...document.querySelectorAll('form')].some(f => f.querySelector('h3')?.textContent === ${JSON.stringify(title)})`,
			title
		);
		await evaluate(`(() => {
			const form = [...document.querySelectorAll('form')].find(f => f.querySelector('h3')?.textContent === ${JSON.stringify(title)});
			for (const [name,value] of Object.entries(${JSON.stringify(fields)})) {
				const input = form.elements.namedItem(name);
				if (!input) throw Error('Missing field '+name);
				input.value = value;
				input.dispatchEvent(new Event(input.tagName === 'SELECT' ? 'change' : 'input',{bubbles:true}));
			}
		})()`);
		// Let Svelte flush bindings before requestSubmit constructs FormData.
		await evaluate(`new Promise(r => requestAnimationFrame(r))`);
		await evaluate(
			`[...document.querySelectorAll('form')].find(f => f.querySelector('h3')?.textContent === ${JSON.stringify(title)}).requestSubmit()`
		);
	}
	await cdp('Page.navigate', { url });
	await fill('#signin-email', 'admin@web.test');
	await fill('#signin-password', password);
	await click('Sign in');
	await wait(`document.querySelector('nav button')`, 'signed-in workspace');
	await click('+ New');
	await fill('#new-vault-name', 'Live Browser Vault');
	await fill('#new-vault-slug', 'live-browser');
	await click('Create Vault');
	await wait(
		`document.body.textContent.includes('Created vault Live Browser Vault')`,
		'created vault'
	);
	await click('+ New Entry');
	await fill('#secret-path', 'live/browser-secret');
	await fill('#secret-title', 'Live Browser Secret');
	await fill('#secret-opaque', 'live-browser-disposable-value');
	await click('Create Entry');
	await wait(
		`document.querySelector('#secret-path') === null && document.body.textContent.includes('Live Browser Secret')`,
		'created secret'
	);
	await click('Reveal');
	await wait(
		`[...document.querySelectorAll('pre')].some(p => p.textContent === 'live-browser-disposable-value')`,
		'real decrypted value'
	);
	await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key: 'k', code: 'KeyK', modifiers: 2 });
	await fill('[aria-label="Search all vaults and remote stores"]', 'Live Browser Secret');
	await click('Search', '[aria-label="Global search"] button');
	await wait(
		`document.querySelector('[aria-label="Global search"] li button')?.textContent.includes('Live Browser Secret')`,
		'real search hit'
	);
	await click('Policies', 'nav button');
	const document = {
		version: 1,
		rules: [
			{
				effect: 'allow',
				targets: ['*'],
				entry_ids: [],
				path_patterns: [],
				kinds: ['*'],
				capabilities: [
					'admin',
					'read',
					'reveal',
					'write',
					'delete',
					'issue_cert',
					'sign',
					'revoke_cert',
					'jit_request',
					'jit_approve',
					'jit_revoke'
				]
			}
		]
	};
	await workflow('Create policy', {
		name: 'live-browser-admin',
		document: JSON.stringify(document)
	});
	await wait(
		`document.body.textContent.includes('Bindings for live-browser-admin')`,
		'persisted named policy'
	);
	await click('Remote Stores', 'nav button');
	await wait(`document.querySelector('[aria-label="Remote stores"]')`, 'remote stores');
	await click('PKI', 'nav button');
	await workflow('Create root or intermediate CA', {
		name: 'live-root',
		common_name: 'Live Root CA'
	});
	await wait(
		`document.body.textContent.includes('Authority certificate and chain')`,
		'root certificate'
	);
	assert.ok(
		await evaluate(
			`document.querySelector('.workflow pre')?.textContent.includes('BEGIN CERTIFICATE')`
		),
		'Missing root certificate'
	);
	await evaluate(`(() => {
		const select = [...document.querySelectorAll('label')].find(l => l.textContent.trim().startsWith('Certificate family')).querySelector('select');
		select.selectedIndex = 1; select.dispatchEvent(new Event('change',{bubbles:true}));
	})()`);
	await workflow('Create SSH CA', { name: 'live-ssh' });
	await wait(
		`[...document.querySelectorAll('.workflow select option')].some(o => o.textContent.includes('live-ssh'))`,
		'SSH CA'
	);
	await click('JIT Access', 'nav button');
	await wait(`document.querySelector('[aria-label="Just-in-time access"]')`, 'JIT access');
	await click('Security', 'nav button');
	await wait(`document.querySelector('[aria-label="Security settings"]')`, 'security settings');
	// Drain in-flight requests by waiting for the security panel's real list calls.
	const deadline = Date.now() + 10000;
	while (inflight.size || !requests.some((r) => r.path === '/api/v1/passkeys')) {
		assert.ok(Date.now() < deadline, 'Security requests did not settle');
		await new Promise((accept) => setTimeout(accept, 50));
	}
	for (const path of [
		'/api/v1/auth/mode',
		'/sign-in',
		'/api/v1/vaults',
		'/api/v1/search',
		'/api/v1/policies',
		'/api/v1/backends',
		'/api/v1/pki/cas',
		'/api/v1/ssh-ca/cas',
		'/api/v1/jit/targets',
		'/api/v1/passkeys'
	]) {
		assert.ok(
			requests.some((r) => r.path === path && r.status < 400),
			`No successful live request: ${path}`
		);
	}
	for (const path of [
		'/sign-in',
		'/api/v1/vaults',
		'/api/v1/policies',
		'/api/v1/pki/cas',
		'/api/v1/ssh-ca/cas'
	]) {
		assert.ok(
			requests.some((r) => r.path === path && r.method === 'POST' && r.status < 400),
			`No successful live mutation: ${path}`
		);
	}
	assert.ok(
		requests.some((r) => r.path === '/api/v1/search' && r.expectedSearch && r.status === 200),
		'Search query was not sent to Axum'
	);
	assert.deepEqual(failures, [], 'unexpected API/network failures');
	assert.deepEqual(consoleErrors, [], 'console.error');
	assert.deepEqual(exceptions, [], 'uncaught pageerror');
	assert.deepEqual(await evaluate('window.cspViolations'), [], 'CSP directives blocked');
	assert.deepEqual(securityErrors, [], 'browser security errors');
	console.log(
		`Live E2E passed: login, vault/secret create/reveal, global search, named policy, remote stores, root X.509 and SSH CAs, JIT and security; ${requests.length} real API responses; zero console errors, page errors, or unexpected API failures.`
	);
} catch (error) {
	console.error('Live E2E diagnostics:', {
		failures,
		exceptions,
		consoleErrors,
		securityErrors,
		requests
	});
	throw error;
} finally {
	for (const callback of pending.values()) clearTimeout(callback.timeout);
	socket?.close();
	const cleanup = await Promise.allSettled([stop(browser), stop(server)]);
	await rm(home, { recursive: true, force: true });
	assert.ok(
		cleanup.every((result) => result.status === 'fulfilled'),
		'Child cleanup failed'
	);
}
