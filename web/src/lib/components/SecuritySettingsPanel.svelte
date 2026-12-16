<script lang="ts">
	import { humanize } from '#lib/hierarchy';
	import { onMount } from 'svelte';
	import { deletePasskey } from '#lib/api';
	import {
		certKeyUiEnabled,
		workflowRequest,
		listPasskeys,
		listVaults,
		describeVaultError,
		type CapabilitiesDto,
		type InstanceFlavor,
		type WorkflowRecord,
		type VaultDto,
		type SystemStatusDto
	} from '#lib/vault-api';
	import WorkflowForm from './WorkflowForm.svelte';
	import { text } from '#lib/workflow';
	import { wipeWorkflowSecrets } from '#lib/workflow-secrets';
	let {
		systemStatus = null,
		capabilities = null,
		flavor = null,
		certKeyEnabled = false,
		oncertkeytoggle
	}: {
		systemStatus?: SystemStatusDto | null;
		capabilities?: CapabilitiesDto | null;
		flavor?: InstanceFlavor | null;
		certKeyEnabled?: boolean;
		oncertkeytoggle?: (enabled: boolean) => void;
	} = $props();
	const serverCertKeyDefault = $derived(capabilities ? certKeyUiEnabled(capabilities) : null);
	let vaults = $state<VaultDto[]>([]);
	let vault = $state('');
	let policies = $state<WorkflowRecord[]>([]);
	let tokens = $state<WorkflowRecord[]>([]);
	let passkeys = $state<WorkflowRecord[]>([]);
	let error = $state('');
	let passkeyStatus = $state('');
	let confirmingPasskey = $state('');
	let deletingPasskey = $state(false);
	let confirmingPolicyDelete = $state('');
	let confirmingTokenRevoke = $state('');
	let agentBusy = $state(false);
	let alive = true;
	let generation = 0;
	async function refreshPasskeys() {
		try {
			const rows = await listPasskeys();
			if (alive) passkeys = rows as WorkflowRecord[];
		} catch (e) {
			if (alive) error = describeVaultError(e);
		}
	}
	async function removePasskey(id: string) {
		deletingPasskey = true;
		error = '';
		passkeyStatus = '';
		try {
			await deletePasskey(id);
			if (!alive) return;
			passkeys = passkeys.filter((key) => text(key.credential_id) !== id);
			confirmingPasskey = '';
			passkeyStatus = 'Passkey deleted.';
			await refreshPasskeys();
		} catch (e) {
			if (alive) error = describeVaultError(e);
		} finally {
			if (alive) deletingPasskey = false;
		}
	}
	async function deleteAgentPolicy(id: string) {
		if (agentBusy || !vault) return;
		agentBusy = true;
		error = '';
		try {
			await workflowRequest(
				`vaults/${encodeURIComponent(vault)}/agent-policies/${encodeURIComponent(id)}`,
				'DELETE'
			);
			confirmingPolicyDelete = '';
			await refreshAgents();
		} catch (e) {
			if (alive) error = describeVaultError(e);
		} finally {
			if (alive) agentBusy = false;
		}
	}
	async function revokeAgentToken(id: string) {
		if (agentBusy || !vault) return;
		agentBusy = true;
		error = '';
		try {
			await workflowRequest(
				`vaults/${encodeURIComponent(vault)}/agent-tokens/${encodeURIComponent(id)}`,
				'DELETE'
			);
			confirmingTokenRevoke = '';
			await refreshAgents();
		} catch (e) {
			if (alive) error = describeVaultError(e);
		} finally {
			if (alive) agentBusy = false;
		}
	}
	async function refreshAgents() {
		const ticket = ++generation;
		policies = [];
		tokens = [];
		if (!vault) return;
		try {
			const [p, t] = await Promise.all([
				workflowRequest<{ policies: WorkflowRecord[] }>(
					`vaults/${encodeURIComponent(vault)}/agent-policies`
				),
				workflowRequest<{ tokens: WorkflowRecord[] }>(
					`vaults/${encodeURIComponent(vault)}/agent-tokens`
				)
			]);
			if (alive && ticket === generation) {
				policies = p.policies;
				tokens = t.tokens;
			}
		} catch (e) {
			if (alive && ticket === generation) error = describeVaultError(e);
		}
	}
	onMount(() => {
		void refreshPasskeys();
		void listVaults()
			.then((rows) => {
				if (alive) vaults = rows;
			})
			.catch((e) => {
				if (alive) error = describeVaultError(e);
			});
		return () => {
			alive = false;
			generation++;
		};
	});
</script>

<section class="workflow" aria-label="Security settings">
	<h2>Security</h2>
	<section class="rounded-lg border border-border bg-card p-4" aria-label="Instance">
		<h3>Instance</h3>
		<dl class="mt-3 flex flex-wrap gap-x-10 gap-y-3 text-sm">
			{#if flavor}
				<div>
					<dt class="text-muted-foreground">Flavor</dt>
					<dd>{humanize(flavor)}</dd>
				</div>
			{/if}
			{#if capabilities?.store_format}
				<div>
					<dt class="text-muted-foreground">Store</dt>
					<dd>{humanize(capabilities.store_format)}</dd>
				</div>
			{/if}
			{#if serverCertKeyDefault !== null}
				<div>
					<dt class="text-muted-foreground">Certs and Keys by default</dt>
					<dd>{serverCertKeyDefault ? 'Shown' : 'Hidden'}</dd>
				</div>
			{/if}
		</dl>
		{#if oncertkeytoggle}
			<label class="mt-4 flex items-center gap-2 text-sm">
				<input
					type="checkbox"
					checked={certKeyEnabled}
					onchange={(event) => oncertkeytoggle?.(event.currentTarget.checked)}
				/>
				Show Certs and Keys in navigation
			</label>
			<p class="mt-1 text-xs text-muted-foreground">
				This changes navigation visibility only. Access to certificates and keys still depends on
				your permissions.
			</p>
		{/if}
	</section>
	{#if systemStatus}
		<section class="rounded-lg border border-border bg-card p-4" aria-label="System status">
			<h3>System status</h3>
			<dl class="mt-3 flex flex-wrap gap-x-10 gap-y-3 text-sm">
				<div>
					<dt class="text-muted-foreground">Database mode</dt>
					<dd>{humanize(systemStatus.db_mode)}</dd>
				</div>
				{#if systemStatus.kek_id}
					<div>
						<dt class="text-muted-foreground">Active KEK</dt>
						<dd class="font-mono">{systemStatus.kek_id}</dd>
					</div>
				{/if}
			</dl>
		</section>
	{/if}
	{#if error}<p role="alert">{error}</p>{/if}
	<h3>KEK and quorum</h3>
	<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
		<WorkflowForm
			title="Rotate KEK"
			confirm="Rewrap all key slots with the new KEK?"
			fields={[
				{
					name: 'current_kek_hex',
					label: 'Current KEK (64 hexadecimal characters)',
					type: 'secret'
				},
				{ name: 'new_kek_hex', label: 'New KEK (64 hexadecimal characters)', type: 'secret' },
				{ name: 'new_kek_id', label: 'New KEK ID', optional: true }
			]}
			submit={(body) => workflowRequest('system/rotate-kek', 'POST', body)}
		/>
		<WorkflowForm
			title="Initialize Shamir quorum"
			sensitive
			confirm="Initialize quorum and display recovery shares once?"
			fields={[
				{ name: 'threshold', label: 'Required shares', type: 'number', min: 2, max: 255, value: 2 },
				{ name: 'total_shares', label: 'Total shares', type: 'number', min: 2, max: 255, value: 3 },
				{
					name: 'kek_hex',
					label: 'KEK hex (omit when server is unlocked)',
					type: 'secret',
					optional: true
				}
			]}
			submit={(body) => workflowRequest('system/quorum/init', 'POST', body)}
		/>
		<WorkflowForm
			title="Submit unlock share"
			fields={[
				{ name: 'share', label: 'Share', type: 'secret' },
				{ name: 'kek_id', label: 'KEK ID', optional: true }
			]}
			submit={(body) => workflowRequest('system/quorum/share', 'POST', body)}
		/>
		<WorkflowForm
			title="Reset quorum"
			confirm="Clear the quorum configuration and all submitted shares?"
			submit={() => workflowRequest('system/quorum/reset', 'POST')}
		/>
	</div>
	<h3>Authenticator</h3>
	<div class="grid grid-cols-1 gap-4 xl:grid-cols-2">
		<WorkflowForm
			title="Enroll TOTP"
			sensitive
			secretField="otpauth_uri"
			submit={() => workflowRequest('mfa/enroll', 'POST')}
		/>
		<WorkflowForm
			title="Confirm TOTP"
			fields={[{ name: 'code', label: 'Authenticator code', type: 'secret' }]}
			submit={(body) => workflowRequest('mfa/confirm', 'POST', body)}
		/>
		<WorkflowForm
			title="Issue recovery code"
			sensitive
			secretField="recovery_code"
			submit={() => workflowRequest('mfa/recovery', 'POST')}
		/>
	</div>
	<h3>Passkeys</h3>
	<button onclick={() => void refreshPasskeys()}>Refresh passkeys</button>
	{#if passkeyStatus}<p role="status">{passkeyStatus}</p>{/if}
	<ul>
		{#each passkeys as key (text(key.credential_id))}<li>
				{String(key.label)} · {humanize(String(key.alg))}
				{#if confirmingPasskey === text(key.credential_id)}
					<span>Delete this passkey?</span>
					<button
						disabled={deletingPasskey}
						onclick={() => void removePasskey(text(key.credential_id))}
					>
						Confirm delete
					</button>
					<button disabled={deletingPasskey} onclick={() => (confirmingPasskey = '')}>
						Cancel
					</button>
				{:else}
					<button
						disabled={deletingPasskey}
						onclick={() => (confirmingPasskey = text(key.credential_id))}
					>
						Delete
					</button>
				{/if}
			</li>{/each}
	</ul>
	<h3>Vault agent access</h3>
	<label>
		Vault <select
			class="max-w-md [border-width:var(--vael-border-width,1px)] bg-[var(--vael-bg-input)]"
			bind:value={vault}
			onchange={() => {
				wipeWorkflowSecrets();
				void refreshAgents();
			}}
		>
			<option value="">Choose a vault</option>{#each vaults as row (row.id)}<option value={row.id}>
					{row.name}
				</option>{/each}
		</select>
	</label>
	{#if vault}
		{#key vault}
			<h3>Agent policies</h3>
			<ul>
				{#each policies as policy (text(policy.id))}<li>
						{String(policy.name)} · {String(policy.id)}
						{#if confirmingPolicyDelete === text(policy.id)}
							<span>Delete this agent policy?</span>
							<button disabled={agentBusy} onclick={() => void deleteAgentPolicy(text(policy.id))}>
								Confirm delete
							</button>
							<button disabled={agentBusy} onclick={() => (confirmingPolicyDelete = '')}>
								Cancel
							</button>
						{:else}
							<button
								disabled={agentBusy}
								onclick={() => (confirmingPolicyDelete = text(policy.id))}
							>
								Delete
							</button>
						{/if}
					</li>{/each}
			</ul>
			<WorkflowForm
				title="Create agent policy"
				fields={[
					{ name: 'name', label: 'Name' },
					{ name: 'effect', label: 'Effect', options: ['allow', 'deny'] },
					{ name: 'description', label: 'Description', optional: true },
					{ name: 'group_id', label: 'Group UUID', optional: true },
					{ name: 'include_subgroups', label: 'Include subgroups', type: 'checkbox' },
					{ name: 'secret_id', label: 'Entry UUID', optional: true },
					{ name: 'path_pattern', label: 'Path pattern', optional: true },
					{ name: 'tag_key', label: 'Tag key', optional: true },
					{ name: 'tag_value', label: 'Tag value', optional: true },
					{ name: 'allowed_fields', label: 'Allowed fields', type: 'json', value: [] },
					{ name: 'allowed_commands', label: 'Allowed commands', type: 'json', value: [] },
					{ name: 'can_use', label: 'Allow use', type: 'checkbox' },
					{ name: 'can_read_meta', label: 'Allow metadata read', type: 'checkbox' },
					{ name: 'can_reveal', label: 'Allow reveal', type: 'checkbox' },
					{ name: 'can_write', label: 'Allow write', type: 'checkbox' },
					{ name: 'priority', label: 'Priority', type: 'number', value: 0 }
				]}
				submit={async (body) => {
					await workflowRequest(`vaults/${encodeURIComponent(vault)}/agent-policies`, 'POST', body);
					await refreshAgents();
				}}
			/>
			<h3>Agent tokens</h3>
			<ul>
				{#each tokens as token (text(token.id))}<li>
						{String(token.label)} · {String(token.token_prefix)}{#if token.revoked_at}
							· revoked{/if} · expires {text(token.expires_at ?? 'never')}
						{#if !token.revoked_at}
							{#if confirmingTokenRevoke === text(token.id)}
								<span>Revoke this agent token?</span>
								<button disabled={agentBusy} onclick={() => void revokeAgentToken(text(token.id))}>
									Confirm revoke
								</button>
								<button disabled={agentBusy} onclick={() => (confirmingTokenRevoke = '')}>
									Cancel
								</button>
							{:else}
								<button
									disabled={agentBusy}
									onclick={() => (confirmingTokenRevoke = text(token.id))}
								>
									Revoke
								</button>
							{/if}
						{/if}
					</li>{/each}
			</ul>
			<WorkflowForm
				title="Issue agent token"
				sensitive
				secretField="token"
				publicFields={['meta']}
				fields={[
					{ name: 'label', label: 'Label' },
					{
						name: 'policy_ids',
						label: 'Policy UUIDs',
						type: 'json',
						value: policies.map((policy) => policy.id)
					},
					{ name: 'ttl_secs', label: 'TTL (seconds)', type: 'number', min: 1, value: 3600 },
					{ name: 'max_uses', label: 'Maximum uses', type: 'number', min: 1, optional: true }
				]}
				submit={(body) =>
					workflowRequest(`vaults/${encodeURIComponent(vault)}/agent-tokens`, 'POST', body)}
				oncomplete={() => void refreshAgents()}
			/>
		{/key}
	{/if}
</section>
