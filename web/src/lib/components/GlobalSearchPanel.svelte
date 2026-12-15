<script lang="ts">
	import { searchItems, type SearchHitDto } from '#lib/vault-api';
	import { onMount } from 'svelte';
	import { Search } from '@lucide/svelte';
	import { humanize } from '#lib/hierarchy';
	let query = $state('');
	let kind = $state('');
	let source = $state('');
	let vault = $state('');
	let backend = $state('');
	let folder = $state('');
	let days = $state<number | undefined>(undefined);
	let limit = $state(50);
	let status = $state('');
	let tag = $state('');
	let sort = $state('path');
	let hits = $state<SearchHitDto[]>([]);
	let visibleHits = $derived(
		hits.filter(
			(hit) => !source || (source === 'vaults' ? hit.source === 'vault' : hit.source !== 'vault')
		)
	);
	let incomplete = $state(false);
	let error = $state('');
	let busy = $state(false);
	let {
		onremote = () => {},
		onvault = () => {}
	}: { onremote?: (hit: SearchHitDto) => void; onvault?: (hit: SearchHitDto) => void } = $props();
	async function run() {
		busy = true;
		error = '';
		try {
			const filters = {
				q: query,
				kind: kind || undefined,
				status: status || undefined,
				tag: tag || undefined,
				vault: source === 'vaults' ? vault || undefined : undefined,
				backend: source === 'remote' ? backend || undefined : undefined,
				folder: folder || undefined,
				expiring_within_days: days,
				limit,
				sort
			};
			const result = await searchItems(filters);
			hits = result.hits;
			incomplete = result.incomplete;
		} catch {
			error = 'Search could not be completed.';
		} finally {
			busy = false;
		}
	}
	onMount(() => {
		void run();
	});
</script>

<section class="flex flex-col gap-4" aria-label="Global search">
	<form
		class="flex min-w-0 flex-wrap items-center gap-2 rounded-lg border border-border bg-card p-4"
		onsubmit={(e) => {
			e.preventDefault();
			void run();
		}}
	>
		<Search class="size-4 text-muted-foreground" aria-hidden="true" />
		<input
			aria-label="Search all vaults and remote stores"
			bind:value={query}
			placeholder="Search paths, titles, tags…"
			class="h-10 min-w-48 flex-1 rounded-md border border-input px-3 text-sm"
		/>
		<button
			class="h-10 rounded-md border border-border px-4 text-sm font-medium hover:bg-muted"
			disabled={busy}
		>
			Search
		</button>
		<details class="w-full">
			<summary class="cursor-pointer py-2 text-sm text-muted-foreground">Filters</summary>
			<div class="flex flex-wrap items-center gap-3">
				{#each [['Kind', kind, [['', 'All'], ['secret', 'Secret'], ['login', 'Login'], ['key', 'Key'], ['certificate', 'Certificate'], ['note', 'Note'], ['passkey', 'Passkey'], ['pki', 'PKI'], ['jit', 'JIT'], ['*', 'Any']]], ['Source', source, [['', 'All'], ['vaults', 'Vaults'], ['remote', 'Remote stores']]], ['Status', status, [['', 'All'], ['live', 'Live'], ['disabled', 'Disabled'], ['expired', 'Expired'], ['revoked', 'Revoked'], ['trashed', 'Trashed']]], ['Sort', sort, [['path', 'Path'], ['updated', 'Updated'], ['expiry', 'Expiry'], ['kind', 'Kind']]]] as facet (facet[0])}
					<label class="flex items-center gap-1 text-xs text-muted-foreground">
						{facet[0]}
						<select
							class="h-9 rounded-md border border-input px-2 text-foreground"
							value={facet[1]}
							onchange={(e) => {
								const v = e.currentTarget.value;
								if (facet[0] === 'Kind') kind = v;
								else if (facet[0] === 'Source') source = v;
								else if (facet[0] === 'Status') status = v;
								else sort = v;
							}}
						>
							{#each facet[2] as option (option[0])}<option value={option[0]}>
									{option[1]}
								</option>{/each}
						</select>
					</label>
				{/each}
				{#if source === 'vaults'}<label class="text-xs">
						Vault slug or UUID <input
							bind:value={vault}
							class="h-9 rounded-md border border-input px-2"
						/>
					</label>{/if}
				{#if source === 'remote'}<label class="text-xs">
						Backend name <input
							bind:value={backend}
							class="h-9 rounded-md border border-input px-2"
						/>
					</label>{/if}
				<label class="text-xs">
					Folder path or UUID <input
						bind:value={folder}
						class="h-9 rounded-md border border-input px-2"
					/>
				</label>
				<label class="text-xs">
					Expiring within days <input
						type="number"
						min="1"
						max="365"
						bind:value={days}
						class="h-9 w-20 rounded-md border border-input px-2"
					/>
				</label>
				<label class="text-xs">
					Result limit <input
						type="number"
						min="1"
						max="200"
						bind:value={limit}
						class="h-9 w-20 rounded-md border border-input px-2"
					/>
				</label>
				<label class="flex items-center gap-1 text-xs text-muted-foreground">
					Tag <input
						bind:value={tag}
						placeholder="key=value"
						class="h-9 w-32 rounded-md border border-input px-2 text-foreground"
					/>
				</label>
			</div>
		</details>
	</form>
	{#if error}<p role="alert" class="text-sm text-destructive">{error}</p>{/if}
	{#if incomplete}<p class="text-xs text-muted-foreground">
			Some remote listings are bounded and may be incomplete.
		</p>{/if}
	{#if visibleHits.length === 0 && !busy}<p class="py-8 text-center text-sm text-muted-foreground">
			No matching entries.
		</p>{/if}
	<ul class="divide-y divide-border">
		{#each visibleHits as hit (`${hit.source}:${hit.id}`)}
			<li>
				<button
					class="flex min-h-14 w-full items-center justify-between gap-3 py-2 text-left hover:bg-muted/40"
					onclick={() => (hit.source === 'vault' ? onvault(hit) : onremote(hit))}
				>
					<span class="min-w-0">
						<span class="block truncate text-sm font-medium">{hit.title ?? hit.path}</span><span
							class="block truncate font-mono text-xs text-muted-foreground"
						>
							{hit.source_name} · {hit.path}
						</span>
					</span>
					<span class="shrink-0 text-xs text-muted-foreground">
						{humanize(hit.kind)}{hit.status === 'live' ? '' : ` · ${humanize(hit.status)}`}
					</span>
				</button>
			</li>
		{/each}
	</ul>
</section>
