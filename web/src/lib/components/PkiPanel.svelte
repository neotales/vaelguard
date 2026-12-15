<script lang="ts">
	import { onMount } from 'svelte';
	import {
		workflowRequest,
		workflowDownload,
		describeVaultError,
		type WorkflowRecord
	} from '#lib/vault-api';
	import { downloadBlob, text, type Field } from '#lib/workflow';
	import WorkflowForm from './WorkflowForm.svelte';
	import { wipeWorkflowSecrets } from '#lib/workflow-secrets';
	let ssh = $state(false);
	let cas = $state<WorkflowRecord[]>([]);
	let ca = $state('');
	let roles = $state<WorkflowRecord[]>([]);
	let roleId = $state('');
	let certs = $state<WorkflowRecord[]>([]);
	let certificate = $state('');
	let error = $state('');
	let generation = 0;
	const prefix = $derived(ssh ? 'ssh-ca' : 'pki');
	const base = $derived(`${prefix}/cas/${encodeURIComponent(ca)}`);
	const caFields = $derived<Field[]>([
		{ name: 'name', label: 'Name' },
		{
			name: 'algorithm',
			label: 'Algorithm',
			options: ['ed25519', 'ec-p256'],
			optionLabels: { ed25519: 'Ed25519', 'ec-p256': 'EC P-256' }
		},
		...(!ssh
			? [
					{ name: 'common_name', label: 'Common name' },
					{ name: 'parent_ca_id', label: 'Parent CA UUID (omit for root)', optional: true },
					{
						name: 'path_len',
						label: 'Path length',
						type: 'number' as const,
						min: 0,
						max: 255,
						optional: true
					}
				]
			: [])
	]);
	const roleFields = $derived<Field[]>([
		{ name: 'name', label: 'Role name' },
		{ name: 'ttl_secs', label: 'Default TTL (seconds)', type: 'number', min: 1, value: 3600 },
		{ name: 'max_ttl_secs', label: 'Maximum TTL (seconds)', type: 'number', min: 1, value: 86400 },
		...(ssh
			? [
					{ name: 'cert_type', label: 'Certificate type', options: ['user', 'host'] },
					{
						name: 'allowed_principals',
						label: 'Allowed principals',
						type: 'json' as const,
						value: ['operator']
					},
					{
						name: 'allowed_extensions',
						label: 'Allowed extensions',
						type: 'json' as const,
						value: ['permit-pty']
					},
					{ name: 'force_command', label: 'Force command', optional: true },
					{ name: 'source_address', label: 'Source addresses', optional: true }
				]
			: [
					{ name: 'algorithms', label: 'Algorithms', type: 'json' as const, value: ['ed25519'] },
					{
						name: 'allowed_domains',
						label: 'Allowed domains',
						type: 'json' as const,
						value: ['example.com']
					},
					{ name: 'allow_any_name', label: 'Allow any name', type: 'checkbox' as const },
					{
						name: 'server_flag',
						label: 'Server certificate',
						type: 'checkbox' as const,
						value: true
					},
					{ name: 'client_flag', label: 'Client certificate', type: 'checkbox' as const }
				])
	]);
	const issuanceFields = $derived<Field[]>([
		{ name: 'ttl_secs', label: 'TTL (seconds)', type: 'number', min: 1, value: 3600 },
		...(ssh
			? [
					{ name: 'public_key', label: 'OpenSSH public key', type: 'textarea' as const },
					{ name: 'principals', label: 'Principals', type: 'json' as const, value: ['operator'] }
				]
			: [
					{ name: 'common_name', label: 'Common name' },
					{
						name: 'sans',
						label: 'Subject alternative names',
						type: 'json' as const,
						value: ['example.com']
					}
				])
	]);
	async function refresh() {
		const ticket = ++generation;
		const route = prefix;
		try {
			const response = await workflowRequest<{ cas: WorkflowRecord[] }>(`${route}/cas`);
			if (ticket !== generation) return;
			cas = response.cas;
			error = '';
		} catch (e) {
			if (ticket === generation) error = describeVaultError(e);
		}
	}
	async function detail() {
		const ticket = ++generation;
		certs = [];
		certificate = '';
		if (!ca) return;
		try {
			const [roleResult, certResult, caResult] = await Promise.all([
				workflowRequest<{ roles: WorkflowRecord[] }>(`${base}/roles`),
				workflowRequest<{ certs: WorkflowRecord[] }>(`${base}/certs`),
				ssh ? Promise.resolve(null) : workflowRequest(`${base}`)
			]);
			if (ticket !== generation) return;
			if (!roleResult.roles.some((role) => text(role.id) === roleId)) {
				wipeWorkflowSecrets();
				roleId = text(roleResult.roles[0]?.id);
			}
			roles = roleResult.roles;
			certs = certResult.certs;
			certificate = caResult ? JSON.stringify(caResult, null, 2) : '';
		} catch (e) {
			if (ticket === generation) error = describeVaultError(e);
		}
	}
	async function download(format: string) {
		try {
			downloadBlob(
				await workflowDownload(`${base}/${ssh ? 'krl' : `crl?format=${format}`}`),
				ssh ? 'revocations.krl' : `revocations.${format}`
			);
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	onMount(() => {
		void refresh();
		return () => {
			generation++;
		};
	});
</script>

<section class="workflow" aria-label="Certificate authorities">
	<h2>Certificate authorities</h2>
	<label>
		Certificate family <select
			class="max-w-md"
			bind:value={ssh}
			onchange={() => {
				ca = '';
				cas = [];
				roles = [];
				certs = [];
				certificate = '';
				void refresh();
			}}
		>
			<option value={false}>X.509</option><option value={true}>SSH</option>
		</select>
	</label>
	{#if error}<p role="alert">{error}</p>{/if}
	{#key ssh}
		<WorkflowForm
			title={ssh ? 'Create SSH CA' : 'Create root or intermediate CA'}
			fields={caFields}
			submit={async (body) => {
				const created = await workflowRequest(`${prefix}/cas`, 'POST', body);
				await refresh();
				ca = String(created.id);
				await detail();
			}}
		/>
	{/key}
	<label>
		Authority <select
			class="max-w-md"
			bind:value={ca}
			onchange={() => {
				wipeWorkflowSecrets();
				roles = [];
				roleId = '';
				void detail();
			}}
		>
			<option value="">Choose an authority</option>{#each cas as row (text(row.id))}<option
					value={String(row.id)}
				>
					{String(row.name)}
				</option>{/each}
		</select>
	</label>
	{#if ca}
		{#if certificate}<h3>Authority certificate and chain</h3>
			<pre>{certificate}</pre>{/if}
		<div class="workflow-actions">
			{#if ssh}<button onclick={() => void download('krl')}>Download KRL</button>
			{:else}<button onclick={() => void download('pem')}>Download CRL (PEM)</button><button
					onclick={() => void download('der')}
				>
					Download CRL (DER)
				</button>{/if}
		</div>
		<h3>Roles</h3>
		<ul>
			{#each roles as role (text(role.id))}<li>
					{String(role.name)} · maximum TTL {String(role.max_ttl_secs)}s
				</li>{/each}
		</ul>
		<label>
			Issuance role <select bind:value={roleId} onchange={wipeWorkflowSecrets}>
				<option value="">Choose a role</option>
				{#each roles as role (text(role.id))}<option value={text(role.id)}>
						{text(role.name)}
					</option>{/each}
			</select>
		</label>
		{#key `${ssh}:${ca}`}
			<WorkflowForm
				title="Create role"
				fields={roleFields}
				submit={async (body) => {
					await workflowRequest(`${base}/roles`, 'POST', body);
					await detail();
				}}
			/>
			<WorkflowForm
				title={ssh ? 'Sign SSH public key' : 'Issue leaf certificate'}
				fields={issuanceFields}
				sensitive={!ssh}
				secretField={ssh ? '' : 'private_key_pem'}
				publicFields={['serial', 'certificate_pem']}
				disabled={!roleId}
				submit={(body) =>
					workflowRequest(`${base}/${ssh ? 'sign' : 'issue'}`, 'POST', {
						...body,
						role_id: roleId
					})}
				oncomplete={() => void detail()}
			/>
			{#if !ssh}
				<WorkflowForm
					title="Sign CSR"
					fields={[...issuanceFields, { name: 'csr_pem', label: 'CSR PEM', type: 'textarea' }]}
					disabled={!roleId}
					submit={(body) =>
						workflowRequest(`${base}/sign-csr`, 'POST', { ...body, role_id: roleId })}
					oncomplete={() => void detail()}
				/>
				<WorkflowForm
					title="Sign uploaded CSR"
					fields={[
						...issuanceFields,
						{ name: 'csr_pem', label: 'CSR file', type: 'textfile', accept: '.pem,.csr' }
					]}
					disabled={!roleId}
					submit={(body) =>
						workflowRequest(`${base}/sign-csr`, 'POST', { ...body, role_id: roleId })}
					oncomplete={() => void detail()}
				/>
			{/if}
			<h3>Certificates</h3>
			<button onclick={() => void detail()}>Refresh certificates</button>
			<ul>
				{#each certs as cert (text(cert.serial))}<li>
						{String(cert.serial)} · {text(cert.common_name ?? cert.subject ?? '')} · {text(
							cert.status ?? ''
						)}
						<WorkflowForm
							title="Check status"
							submit={() =>
								workflowRequest(
									`${prefix}/certs/${encodeURIComponent(String(cert.serial))}/status?ca_id=${encodeURIComponent(ca)}`
								)}
						/>
						<WorkflowForm
							title="Revoke certificate"
							confirm={`Revoke certificate ${String(cert.serial)}?`}
							fields={ssh
								? []
								: [
										{
											name: 'reason',
											label:
												'Reason code (0 unspecified, 1 compromised, 4 superseded, 5 cessation)',
											type: 'number',
											min: 0,
											max: 10,
											value: 0
										}
									]}
							submit={async (body) => {
								await workflowRequest(
									`${prefix}/certs/${encodeURIComponent(String(cert.serial))}/revoke?ca_id=${encodeURIComponent(ca)}`,
									'POST',
									body
								);
								await detail();
							}}
						/>
					</li>{/each}
			</ul>
		{/key}
	{/if}
</section>
