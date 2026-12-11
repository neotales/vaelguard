<script lang="ts">
	/**
	 * Hash-chained `vault_audit` viewer filterable by vault.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import {
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listAudit,
		type AuditEntryDto,
		type AuditOutcome,
		type VaultDto
	} from '#lib/vault-api';

	type Props = {
		isAdmin: boolean;
		vaults: VaultDto[];
		locked: boolean;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let { isAdmin, vaults, locked, onlocked, onunauthorized }: Props = $props();

	let vaultFilter = $state('');
	let entries = $state<AuditEntryDto[]>([]);
	let loading = $state(false);
	let errorMsg = $state<string | null>(null);

	$effect(() => {
		if (!isAdmin && vaultFilter === '' && vaults.length > 0) {
			vaultFilter = vaults[0].id;
		}
	});

	async function loadAudit() {
		if (locked) {
			entries = [];
			return;
		}
		if (!isAdmin && vaultFilter === '') {
			entries = [];
			return;
		}
		loading = true;
		errorMsg = null;
		try {
			entries = await listAudit({
				vault_id: vaultFilter === '' ? undefined : vaultFilter,
				limit: 100
			});
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		const _vf = vaultFilter;
		const _locked = locked;
		void _vf;
		void _locked;
		void loadAudit();
	});

	function outcomeVariant(outcome: AuditOutcome): 'default' | 'destructive' | 'secondary' {
		if (outcome === 'ok') return 'default';
		if (outcome === 'denied') return 'destructive';
		return 'secondary';
	}

	function shortId(id: string | null): string {
		if (!id) return '—';
		return `${id.slice(0, 8)}…${id.slice(-4)}`;
	}
</script>

<Card.Root>
	<Card.Header>
		<div class="flex flex-wrap items-center justify-between gap-2">
			<div class="min-w-0">
				<Card.Title class="text-base">Audit Log</Card.Title>
				<Card.Description>
					Tamper-evident hash-chained <code>vault_audit</code> events (newest or sequential by
					<code>chain_seq</code>).
				</Card.Description>
			</div>

			<div class="flex min-w-0 flex-wrap items-center gap-2">
				<label for="audit-vault-filter" class="text-xs font-medium">Vault Filter</label>
				<select
					id="audit-vault-filter"
					bind:value={vaultFilter}
					class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none sm:w-auto"
				>
					{#if isAdmin}
						<option value="">All tenant events</option>
					{/if}
					{#each vaults as v (v.id)}
						<option value={v.id}>{v.name} ({v.slug})</option>
					{/each}
				</select>
				<Button
					size="sm"
					variant="outline"
					disabled={loading || locked}
					onclick={() => void loadAudit()}
				>
					Refresh
				</Button>
			</div>
		</div>
	</Card.Header>

	<Card.Content>
		{#if locked}
			<p class="text-sm text-muted-foreground">Unlock the server to view vault audit entries.</p>
		{:else if errorMsg}
			<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
		{:else if loading}
			<p class="text-sm text-muted-foreground">Loading audit log…</p>
		{:else if entries.length === 0}
			<p class="text-sm text-muted-foreground">No audit events recorded for this filter.</p>
		{:else}
			<div class="overflow-x-auto">
				<table class="w-full border-collapse text-left text-xs tabular-nums">
					<thead>
						<tr class="border-b border-border text-muted-foreground">
							<th class="py-2 pr-3 font-medium">Seq</th>
							<th class="py-2 pr-3 font-medium">Action</th>
							<th class="py-2 pr-3 font-medium">Actor</th>
							<th class="py-2 pr-3 font-medium">Outcome</th>
							<th class="py-2 pr-3 font-medium">Subject</th>
							<th class="py-2 pr-3 font-medium">Timestamp</th>
							<th class="py-2 font-medium">Entry ID</th>
						</tr>
					</thead>
					<tbody class="divide-y divide-border">
						{#each entries as entry (entry.id)}
							<tr>
								<td class="py-2 pr-3 font-mono text-[11px]">#{entry.chain_seq}</td>
								<td class="py-2 pr-3 font-mono font-medium">
									{entry.action}
									{#if entry.detail_code}
										<span class="ml-1 text-[11px] font-normal text-muted-foreground">
											({entry.detail_code})
										</span>
									{/if}
								</td>
								<td class="py-2 pr-3 text-[11px]">
									<Badge variant="outline" class="mr-1 text-[10px]">{entry.actor_kind}</Badge>
									<code class="text-muted-foreground">{shortId(entry.actor_id)}</code>
								</td>
								<td class="py-2 pr-3">
									<Badge variant={outcomeVariant(entry.outcome)}>{entry.outcome}</Badge>
								</td>
								<td class="py-2 pr-3 font-mono text-[11px] text-muted-foreground">
									{#if entry.subject_kind}
										{entry.subject_kind}:{shortId(entry.subject_id)}
									{:else}
										—
									{/if}
								</td>
								<td class="py-2 pr-3 font-mono text-[11px] text-muted-foreground">
									{entry.created_at}
								</td>
								<td class="py-2 font-mono text-[11px] text-muted-foreground" title={entry.id}>
									{shortId(entry.id)}
								</td>
							</tr>
						{/each}
					</tbody>
				</table>
			</div>
		{/if}
	</Card.Content>
</Card.Root>
