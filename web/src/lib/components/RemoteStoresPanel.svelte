<script lang="ts">
	import { onMount, onDestroy } from 'svelte';
	import {
		listBackends,
		listRemoteItems,
		listVaults,
		uploadRemoteKdbx,
		workflowRequest,
		exportKdbx,
		importKdbx,
		describeVaultError,
		type BackendDto,
		type KdbxExportRequestDto,
		type KdbxImportRequestDto,
		type VaultDto,
		type WorkflowRecord
	} from '#lib/vault-api';
	import { SecretBuffer } from '#lib/secret-buffer';
	import { remoteItemRoute, text } from '#lib/workflow';
	import WorkflowForm from './WorkflowForm.svelte';
	import SecretResult from './SecretResult.svelte';
	import { wipeWorkflowSecrets, registerWorkflowWipe } from '#lib/workflow-secrets';
	let {
		initialBackend = '',
		initialPath = '',
		initialKind = 'secret'
	}: { initialBackend?: string; initialPath?: string; initialKind?: string } = $props();
	let backends = $state<BackendDto[]>([]);
	let vaults = $state<VaultDto[]>([]);
	let selected = $state('');
	let kind = $state('secret');
	let items = $state<WorkflowRecord[]>([]);
	let path = $state('');
	let query = $state('');
	let metadata = $state('');
	let reveal = $state<SecretBuffer | null>(null);
	let error = $state('');
	let busy = $state(false);
	let epoch = 0;
	let alive = true;
	const backend = $derived(backends.find((row) => row.name === selected));
	function itemRoute() {
		return remoteItemRoute(selected, path);
	}
	function clearReveal() {
		epoch++;
		reveal?.wipe();
		reveal = null;
		metadata = '';
	}
	function hide() {
		wipeWorkflowSecrets();
	}
	async function browse() {
		hide();
		const ticket = epoch;
		items = [];
		if (!selected) return;
		try {
			const rows = await listRemoteItems(selected, { kind, prefix: query, limit: 200 });
			if (alive && ticket === epoch) items = rows as WorkflowRecord[];
		} catch (e) {
			if (alive && ticket === epoch) error = describeVaultError(e);
		}
	}
	async function inspect(show = false) {
		hide();
		const ticket = epoch;
		busy = true;
		try {
			if (show) {
				const response = await workflowRequest<{ value: string }>(
					`${itemRoute()}/reveal?kind=${kind}`,
					'POST'
				);
				if (alive && ticket === epoch) reveal = SecretBuffer.fromUtf8(response.value);
				response.value = '';
			} else {
				const response = await workflowRequest(`${itemRoute()}?kind=${kind}`);
				if (alive && ticket === epoch) metadata = JSON.stringify(response, null, 2);
			}
		} catch (e) {
			if (alive && ticket === epoch) error = describeVaultError(e);
		} finally {
			if (alive) busy = false;
		}
	}
	onMount(() => {
		const unregister = registerWorkflowWipe(clearReveal);
		selected = initialBackend;
		path = initialPath;
		kind =
			initialKind === 'certificate'
				? 'cert'
				: ['secret', 'cert', 'key'].includes(initialKind)
					? initialKind
					: 'secret';
		void (async () => {
			try {
				[backends, vaults] = await Promise.all([listBackends(), listVaults()]);
				await browse();
			} catch (e) {
				if (alive) error = describeVaultError(e);
			}
		})();
		return unregister;
	});
	onDestroy(() => {
		alive = false;
		clearReveal();
	});
</script>

<section class="workflow" aria-label="Remote stores">
	<h2>Remote stores</h2>
	<div class="workflow-actions">
		<label>
			Store <select
				bind:value={selected}
				onchange={() => {
					path = '';
					void browse();
				}}
			>
				<option value="">Choose a store</option>{#each backends as row (row.name)}<option
						value={row.name}
					>
						{row.name} · {row.kind === 'kdbx_db'
							? 'KeePass DB'
							: (row.kind ?? '').replaceAll('_', ' ')}
					</option>{/each}
			</select>
		</label>
		<label>
			Kind <select bind:value={kind} onchange={() => void browse()}>
				<option value="secret">Secret</option><option value="cert">Certificate</option><option
					value="key"
				>
					Key
				</option>
			</select>
		</label>
		<label>Path prefix <input bind:value={query} /></label>
		<button disabled={!selected} onclick={() => void browse()}>List items</button>
	</div>
	{#if error}<p role="alert">{error}</p>{/if}
	<h3>Remote items</h3>
	<ul>
		{#each items as item, i (i)}<li>
				<button
					aria-pressed={path === text(item.path ?? item.id ?? '')}
					onclick={() => {
						hide();
						path = text(item.path ?? item.id ?? '');
						void inspect();
					}}
				>
					{String(item.title ?? item.path ?? item.id)}
				</button>
			</li>{:else}<li>{selected ? 'No items found.' : 'Choose a store to list items.'}</li>{/each}
	</ul>
	{#if selected}
		<label>Item path <input bind:value={path} oninput={hide} /></label>
		<div class="workflow-actions">
			<button disabled={!path || busy} onclick={() => void inspect()}>View metadata</button>
			<button disabled={!path || busy} onclick={() => void inspect(true)}>Reveal value</button>
			<button onclick={hide}>Hide and wipe</button>
		</div>
		{#if metadata}<pre>{metadata}</pre>{/if}
		{#if reveal}<SecretResult value={reveal} />{/if}
		{#key `${selected}:${kind}:${path}`}
			{#if backend?.allow_writes === true}
				<WorkflowForm
					title="Create or update item"
					fields={[{ name: 'value', label: 'Value', type: 'secret' }]}
					submit={async (body) => {
						hide();
						await workflowRequest(`${itemRoute()}?kind=${kind}`, 'PUT', body);
						await browse();
					}}
				/>
				{#if path}
					<WorkflowForm
						title="Delete item"
						confirm={`Delete ${path} from ${selected}?`}
						submit={async () => {
							hide();
							await workflowRequest(`${itemRoute()}?kind=${kind}`, 'DELETE');
							await browse();
						}}
					/>
				{/if}
			{:else}<p>This store does not allow writes.</p>{/if}
			{#if backend?.kind === 'kdbx_db'}
				<WorkflowForm
					title="Upload store database"
					fields={[
						{ name: 'bytes', label: 'KeePass database', type: 'file', accept: '.kdbx' },
						{ name: 'password', label: 'Database password', type: 'secret' },
						{ name: 'keyfile', label: 'Key file', type: 'file', optional: true }
					]}
					submit={async (body) => {
						await uploadRemoteKdbx(selected, body);
						await browse();
					}}
				/>
			{/if}
		{/key}
	{/if}
	<h3>KeePass transfer</h3>
	<WorkflowForm
		title="Import KeePass database"
		fields={[
			{
				name: 'vault_id',
				label: 'Target vault',
				options: vaults.map((vault) => vault.id),
				optionLabels: Object.fromEntries(
					vaults.map((vault) => [vault.id, `${vault.name} (${vault.slug})`])
				)
			},
			{ name: 'bytes', label: 'KeePass database', type: 'file', accept: '.kdbx' },
			{ name: 'password', label: 'Database password', type: 'secret' },
			{ name: 'keyfile', label: 'Key file', type: 'file', optional: true }
		]}
		submit={(body) => importKdbx(body as KdbxImportRequestDto)}
	/>
	<WorkflowForm
		title="Export KeePass database"
		downloadName="vault.kdbx"
		fields={[
			{
				name: 'vault_id',
				label: 'Source vault',
				options: vaults.map((vault) => vault.id),
				optionLabels: Object.fromEntries(
					vaults.map((vault) => [vault.id, `${vault.name} (${vault.slug})`])
				)
			},
			{ name: 'password', label: 'New database password', type: 'secret' }
		]}
		submit={(body) => exportKdbx(body as KdbxExportRequestDto)}
	/>
</section>
