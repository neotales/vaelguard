<script lang="ts">
	import { onMount } from 'svelte';
	import {
		listPolicies,
		listPolicyBindings,
		revokePolicy,
		unbindPolicy,
		workflowRequest,
		describeVaultError,
		type PolicyDto,
		type PolicyBindingDto
	} from '#lib/vault-api';
	import { policyTemplate, type Field } from '#lib/workflow';
	import WorkflowForm from './WorkflowForm.svelte';
	let rows = $state<PolicyDto[]>([]);
	let selected = $state<PolicyDto | null>(null);
	let bindings = $state<PolicyBindingDto[]>([]);
	let remote = $state(false);
	let error = $state('');
	let bindingKind = $state('user');
	const fields = $derived<Field[]>([
		{ name: 'name', label: 'Name', value: selected?.name ?? '' },
		{
			name: 'description',
			label: 'Description',
			value: selected?.description ?? '',
			optional: true
		},
		{ name: 'priority', label: 'Priority', type: 'number', value: selected?.priority ?? 0 },
		{
			name: 'document',
			label: 'Policy document',
			type: 'json',
			value: selected?.document ?? policyTemplate(remote)
		},
		...(!selected
			? [
					{
						name: 'bind_caller',
						label: 'Bind to my identity',
						type: 'checkbox' as const,
						value: true
					}
				]
			: [])
	]);
	async function refresh() {
		try {
			rows = await listPolicies();
			error = '';
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function choose(row: PolicyDto) {
		selected = row;
		try {
			bindings = await listPolicyBindings(row.id);
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function remove(row: PolicyDto) {
		if (!confirm(`Revoke policy ${row.name}?`)) return;
		try {
			await revokePolicy(row.id);
			selected = null;
			bindings = [];
			await refresh();
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function unbind(binding: PolicyBindingDto) {
		if (!selected || !confirm('Remove this policy binding?')) return;
		try {
			await unbindPolicy(selected.id, binding.id);
			await choose(selected);
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	onMount(() => {
		void refresh();
	});
</script>

<section class="workflow" aria-label="Access policies">
	<h2>Access policies</h2>
	<button
		onclick={() => {
			selected = null;
			bindings = [];
		}}
	>
		New policy
	</button>
	{#if error}<p role="alert">{error}</p>{/if}
	<ul>
		{#each rows as row (row.id)}
			<li>
				<button onclick={() => void choose(row)}>{row.name}</button>
				{row.status} · priority {row.priority} · version {row.row_version}
				<button disabled={row.status !== 'active'} onclick={() => void remove(row)}>Revoke</button>
			</li>
		{/each}
	</ul>
	{#if !selected}
		<div class="workflow-actions">
			<button onclick={() => (remote = false)}>Template: vault1/2/3 read x,y,z; write a,b</button>
			<button onclick={() => (remote = true)}>Template: remote backend</button>
		</div>
	{/if}
	<p>
		Targets use slug:vault-name, vault:UUID, or backend:name. Read reveals metadata; reveal permits
		secret access. Edit the template before saving.
	</p>
	{#key `${selected?.id ?? 'new'}:${remote}:${selected?.row_version ?? 0}`}
		<WorkflowForm
			title={selected ? 'Save policy' : 'Create policy'}
			{fields}
			submit={async (body) => {
				const row = await workflowRequest<PolicyDto>(
					selected ? `policies/${selected.id}` : 'policies',
					selected ? 'PUT' : 'POST',
					{ ...body, ...(selected ? { row_version: selected.row_version } : {}) }
				);
				await refresh();
				await choose(row);
			}}
		/>
	{/key}
	{#if selected}
		<h3>Bindings for {selected.name}</h3>
		<ul>
			{#each bindings as binding (binding.id)}<li>
					{binding.principal_kind}: {binding.principal_id ?? binding.external_name}
					{binding.revoked_at ? '(revoked)' : ''}
					<button disabled={!!binding.revoked_at} onclick={() => void unbind(binding)}>
						Unbind
					</button>
				</li>{/each}
		</ul>
		<label>
			Principal kind <select bind:value={bindingKind}>
				<option value="user">User UUID</option><option value="group">Group UUID</option><option
					value="external"
				>
					Vaelspire / IdP group name
				</option><option value="service_account">Service account UUID</option><option
					value="agent_token"
				>
					Agent token UUID
				</option>
			</select>
		</label>
		{#key `${selected.id}:${bindingKind}`}
			<WorkflowForm
				title="Add binding"
				fields={[
					{
						name: bindingKind === 'external' ? 'external_name' : 'principal_id',
						label: bindingKind === 'external' ? 'External group name' : 'Principal UUID'
					}
				]}
				submit={async (body) => {
					if (!selected) return;
					await workflowRequest(`policies/${selected.id}/bindings`, 'POST', {
						...body,
						principal_kind: bindingKind === 'external' ? 'group' : bindingKind
					});
					await choose(selected);
				}}
			/>
		{/key}
	{/if}
	<WorkflowForm
		title="Evaluate policy"
		fields={[
			{ name: 'target', label: 'Target', value: 'slug:vault1' },
			{ name: 'entry_id', label: 'Entry ID', optional: true },
			{ name: 'path', label: 'Path', optional: true },
			{
				name: 'kind',
				label: 'Kind',
				options: ['secret', 'cert', 'key', 'login', 'note', 'passkey', 'pki', 'jit', '*']
			},
			{
				name: 'capability',
				label: 'Capability',
				options: [
					'read',
					'reveal',
					'write',
					'delete',
					'use',
					'sign',
					'issue_cert',
					'revoke_cert',
					'jit_request',
					'jit_approve',
					'jit_revoke',
					'admin'
				]
			},
			{
				name: 'principal',
				label: 'Principal JSON (omit to simulate my identity)',
				type: 'json',
				value: '',
				optional: true
			}
		]}
		submit={(body) => workflowRequest('policies/evaluate', 'POST', body)}
	/>
</section>
