<script lang="ts">
	import { onMount } from 'svelte';
	import { workflowRequest, describeVaultError, type WorkflowRecord } from '#lib/vault-api';
	import { jitKinds, jitTemplate, text, type Field } from '#lib/workflow';
	import WorkflowForm from './WorkflowForm.svelte';
	let targets = $state<WorkflowRecord[]>([]);
	let requests = $state<WorkflowRecord[]>([]);
	let leases = $state<WorkflowRecord[]>([]);
	let selected = $state('');
	let kind = $state('postgres');
	let leaseFilter = $state('all');
	let error = $state('');
	let alive = true;
	const fields = $derived<Field[]>([
		{ name: 'name', label: 'Target name' },
		{
			name: 'config',
			label: 'Provider configuration (includes maximum TTL in seconds)',
			type: 'json',
			value: jitTemplate(kind)
		},
		{ name: 'credential_env', label: 'Credential environment variable name', optional: true },
		{ name: 'approval_required', label: 'Require approval', type: 'checkbox', value: true }
	]);
	function leaseStatus(lease: WorkflowRecord) {
		if (lease.revoked_at || lease.status === 'revoked') return 'revoked';
		if (lease.status === 'expired' || new Date(String(lease.expires_at)).getTime() <= Date.now())
			return 'expired';
		return text(lease.status ?? 'active');
	}
	const visibleLeases = $derived(
		leases.filter((lease) => leaseFilter === 'all' || leaseStatus(lease) === leaseFilter)
	);
	async function refresh() {
		try {
			const [t, r, l] = await Promise.all([
				workflowRequest<WorkflowRecord[]>('jit/targets'),
				workflowRequest<WorkflowRecord[]>('jit/requests'),
				workflowRequest<WorkflowRecord[]>('jit/leases')
			]);
			if (!alive) return;
			targets = t;
			requests = r;
			leases = l;
			error = '';
		} catch (e) {
			if (alive) error = describeVaultError(e);
		}
	}
	onMount(() => {
		void refresh();
		return () => {
			alive = false;
		};
	});
</script>

<section class="workflow" aria-label="Just-in-time access">
	<h2>Just-in-time access</h2>
	<button onclick={() => void refresh()}>Refresh</button>
	{#if error}<p role="alert">{error}</p>{/if}
	<label>
		Configuration template <select bind:value={kind}>
			{#each jitKinds as provider (provider)}<option value={provider}>
					{provider.replaceAll('_', ' ')}
				</option>{/each}
		</select>
	</label>
	<p>
		Choose a provider template, then replace its endpoint, role and identity fields. Use environment
		variable names, never credentials.
	</p>
	{#key kind}
		<WorkflowForm
			title="Create target"
			{fields}
			submit={async (body) => {
				await workflowRequest('jit/targets', 'POST', body);
				await refresh();
			}}
		/>
	{/key}
	<h3>Targets</h3>
	<ul>
		{#each targets as target (text(target.id))}<li>
				{String(target.name)} · {String(target.target_kind)} · {String(target.status)} · maximum TTL {String(
					target.max_ttl_secs
				)}s
				<WorkflowForm
					title="Revoke target"
					confirm={`Revoke target ${String(target.name)}?`}
					submit={async () => {
						await workflowRequest(`jit/targets/${encodeURIComponent(String(target.id))}`, 'DELETE');
						await refresh();
					}}
				/>
			</li>{/each}
	</ul>
	<label>
		Target <select bind:value={selected}>
			<option value="">
				Choose a target
			</option>{#each targets.filter((target) => target.status === 'active') as target (text(target.id))}<option
					value={String(target.id)}
				>
					{String(target.name)}
				</option>{/each}
		</select>
	</label>
	{#if selected}
		{#key selected}
			<WorkflowForm
				title="Request access"
				fields={[
					{
						name: 'requested_ttl_secs',
						label: 'TTL (seconds)',
						type: 'number',
						min: 1,
						value: 3600
					},
					{ name: 'reason', label: 'Reason', type: 'textarea' }
				]}
				submit={async (body) => {
					await workflowRequest(
						`jit/targets/${encodeURIComponent(selected)}/requests`,
						'POST',
						body
					);
					await refresh();
				}}
			/>
			<WorkflowForm
				title="Issue ephemeral credential"
				sensitive
				fields={[
					{ name: 'ttl_secs', label: 'TTL (seconds)', type: 'number', min: 1, value: 3600 },
					{ name: 'request_id', label: 'Approved request UUID', optional: true },
					{
						name: 'public_key',
						label: 'SSH public key (required for VM)',
						type: 'textarea',
						optional: true
					},
					{ name: 'principals', label: 'SSH principals', type: 'json', value: [], optional: true },
					{ name: 'scopes', label: 'Cloud scope subset', type: 'json', value: [], optional: true }
				]}
				submit={(body) =>
					workflowRequest(`jit/targets/${encodeURIComponent(selected)}/issue`, 'POST', body)}
				oncomplete={() => void refresh()}
			/>
		{/key}
	{/if}
	<h3>Requests</h3>
	<ul>
		{#each requests as request (text(request.id))}<li>
				{String(request.id)} · {String(request.target_id)} · {String(request.status)} · {String(
					request.reason
				)}
				{#if request.status === 'pending'}
					<WorkflowForm
						title="Approve request"
						confirm="Approve this access request?"
						submit={async () => {
							await workflowRequest(
								`jit/requests/${encodeURIComponent(String(request.id))}/approve`,
								'POST'
							);
							await refresh();
						}}
					/>
					<WorkflowForm
						title="Deny request"
						confirm="Deny this access request?"
						submit={async () => {
							await workflowRequest(
								`jit/requests/${encodeURIComponent(String(request.id))}/deny`,
								'POST'
							);
							await refresh();
						}}
					/>
				{/if}
			</li>{/each}
	</ul>
	<h3>Leases</h3>
	<label>
		Status <select bind:value={leaseFilter}>
			<option value="all">All</option><option value="active">Active</option><option value="expired">
				Expired
			</option><option value="revoked">Revoked</option>
		</select>
	</label>
	<ul>
		{#each visibleLeases as lease (text(lease.id))}<li>
				{String(lease.id)} · {String(lease.target_id)} · {leaseStatus(lease)} · expires {String(
					lease.expires_at
				)}
				{#if leaseStatus(lease) === 'active'}<WorkflowForm
						title="Revoke lease"
						confirm="Revoke this credential at its provider?"
						submit={async () => {
							await workflowRequest(`jit/leases/${encodeURIComponent(String(lease.id))}`, 'DELETE');
							await refresh();
						}}
					/>{/if}
			</li>{/each}
	</ul>
</section>
