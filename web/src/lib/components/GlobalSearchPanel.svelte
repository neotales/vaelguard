<script lang="ts">
	/**
	 * Global search over Mark 2 custody: authorized hits only, with facets
	 * counted after authorization. Filters map onto the server query through
	 * `buildSearchQuery` (via `searchItems`).
	 */
	import { onMount } from 'svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import { humanize } from '#lib/hierarchy';
	import {
		describeVaultError,
		searchItems,
		type SearchHitDto,
		type SearchResponseDto
	} from '#lib/vault-api';

	let {
		onremote = () => {},
		onvault = () => {}
	}: {
		onremote?: (hit: SearchHitDto) => void;
		onvault?: (hit: SearchHitDto) => void;
	} = $props();

	const selectClass =
		'h-9 rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';
	const inputClass =
		'h-9 rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	let query = $state('');
	let kind = $state('');
	let vault = $state('');
	let backend = $state('');
	let group = $state('');
	let secretType = $state('');
	let urlOrigin = $state('');
	let tag = $state('');
	let status = $state('');
	let days = $state<string>('');
	let limit = $state('50');
	let sort = $state('path');

	let result = $state<SearchResponseDto | null>(null);
	let error = $state('');
	let busy = $state(false);
	let runSeq = 0;

	const hits = $derived(result?.hits ?? []);
	const facets = $derived(result?.facets ?? null);
	const facetEntries = $derived.by(() => {
		if (!facets) return [];
		const entries: Array<{ label: string; items: Array<[string, number]> }> = [];
		if (Object.keys(facets.secret_types).length > 0)
			entries.push({ label: 'Types', items: Object.entries(facets.secret_types) });
		if (Object.keys(facets.kinds).length > 0)
			entries.push({ label: 'Kinds', items: Object.entries(facets.kinds) });
		if (Object.keys(facets.vaults).length > 0)
			entries.push({ label: 'Vaults', items: Object.entries(facets.vaults) });
		if (Object.keys(facets.tags).length > 0)
			entries.push({ label: 'Tags', items: Object.entries(facets.tags) });
		return entries;
	});

	async function run() {
		const seq = ++runSeq;
		busy = true;
		error = '';
		try {
			const daysNum = days.trim() === '' ? undefined : Number(days);
			const limitNum = Number(limit);
			const response = await searchItems({
				q: query.trim() === '' ? undefined : query.trim(),
				kind: kind === '' ? undefined : kind,
				vault: vault.trim() === '' ? undefined : vault.trim(),
				backend: backend.trim() === '' ? undefined : backend.trim(),
				group: group.trim() === '' ? undefined : group.trim(),
				secret_type: secretType.trim() === '' ? undefined : secretType.trim(),
				url_origin: urlOrigin.trim() === '' ? undefined : urlOrigin.trim(),
				tag: tag.trim() === '' ? undefined : tag.trim(),
				status: status === '' ? undefined : status,
				expiring_within_days:
					daysNum !== undefined && Number.isFinite(daysNum) ? daysNum : undefined,
				sort,
				limit: Number.isFinite(limitNum) && limitNum > 0 ? limitNum : 50
			});
			if (seq !== runSeq) return;
			result = response;
		} catch (caught) {
			if (seq === runSeq) error = describeVaultError(caught);
		} finally {
			if (seq === runSeq) busy = false;
		}
	}

	onMount(() => {
		void run();
	});

	function openHit(hit: SearchHitDto) {
		if (hit.vault_id) onvault(hit);
		else onremote(hit);
	}
</script>

<section class="flex flex-col gap-4" aria-label="Search">
	<form
		class="flex min-w-0 flex-col gap-3 border-b border-border pb-4"
		onsubmit={(event) => {
			event.preventDefault();
			void run();
		}}
	>
		<div class="flex flex-wrap items-center gap-2">
			<label class="sr-only" for="global-search-q">Search all vaults and remote stores</label>
			<input
				id="global-search-q"
				aria-label="Search all vaults and remote stores"
				bind:value={query}
				placeholder="Search keys, names, and tags…"
				class="h-10 min-w-48 flex-1 rounded-md border [border-width:var(--vael-border-width,1px)] border-input bg-[var(--vael-bg-input)] px-3 text-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
			/>
			<Button type="submit" size="lg" class="h-10 px-4" disabled={busy}>Search</Button>
		</div>
		<details>
			<summary
				class="cursor-pointer py-1 text-sm text-muted-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
			>
				Filters
			</summary>
			<div class="mt-2 flex flex-wrap items-end gap-3">
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Kind
					<select class={selectClass} bind:value={kind}>
						<option value="">All</option>
						<option value="secret">Secret</option>
						<option value="cert">Cert</option>
						<option value="key">Key</option>
						<option value="login">Login</option>
						<option value="note">Note</option>
						<option value="passkey">Passkey</option>
						<option value="pki">PKI</option>
						<option value="jit">JIT</option>
						<option value="*">Any</option>
					</select>
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Status
					<select class={selectClass} bind:value={status}>
						<option value="">All</option>
						<option value="live">Active</option>
						<option value="disabled">Disabled</option>
						<option value="trashed">Trashed</option>
						<option value="expired">Expired</option>
						<option value="revoked">Revoked</option>
					</select>
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Sort
					<select class={selectClass} bind:value={sort}>
						<option value="path">Path</option>
						<option value="updated">Updated</option>
						<option value="expiry">Expiry</option>
						<option value="kind">Kind</option>
					</select>
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Vault slug or UUID
					<input class={inputClass} bind:value={vault} />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Remote store name
					<input class={inputClass} bind:value={backend} />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Group path or UUID
					<input class={inputClass} bind:value={group} placeholder="prod/api" />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Type
					<input
						class={inputClass}
						bind:value={secretType}
						placeholder="login"
						list="search-types"
					/>
					<datalist id="search-types">
						{#each ['login', 'api_key', 'ssh', 'device', 'wifi', 'database', 'credit_card', 'bank_account', 'ssn'] as t (t)}
							<option value={t}></option>
						{/each}
					</datalist>
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					URL origin
					<input class={inputClass} bind:value={urlOrigin} placeholder="https://example.com" />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Tag
					<input class={inputClass} bind:value={tag} placeholder="env=prod" />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Expiring within days
					<input type="number" min="1" max="365" class="{inputClass} w-24" bind:value={days} />
				</label>
				<label class="flex flex-col gap-1 text-xs text-muted-foreground">
					Result limit
					<input type="number" min="1" max="200" class="{inputClass} w-24" bind:value={limit} />
				</label>
			</div>
		</details>
	</form>

	{#if error}
		<p role="alert" class="text-sm text-destructive">{error}</p>
	{/if}
	{#if result?.incomplete}
		<p class="text-xs text-muted-foreground">
			Some remote listings are bounded and may be incomplete.
		</p>
	{/if}

	{#if facetEntries.length > 0}
		<div class="flex flex-wrap gap-x-6 gap-y-2" aria-label="Result facets">
			{#each facetEntries as facet (facet.label)}
				<div>
					<span class="text-xs font-medium text-muted-foreground">{facet.label}:</span>
					{#each facet.items as [name, count] (name)}
						<span class="ml-2 text-xs">
							{name} ({count})
						</span>
					{/each}
				</div>
			{/each}
		</div>
	{/if}

	{#if result && hits.length === 0 && !busy}
		<p class="py-8 text-center text-sm text-muted-foreground">No matching entries.</p>
	{/if}
	{#if busy}
		<p class="text-sm text-muted-foreground" role="status">Searching…</p>
	{/if}

	<ul class="divide-y divide-border">
		{#each hits as hit (hit.secret_id + ':' + hit.key)}
			<li>
				<button
					type="button"
					class="flex min-h-14 w-full items-center justify-between gap-3 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
					onclick={() => openHit(hit)}
				>
					<span class="min-w-0">
						<span class="block truncate text-sm font-medium">{hit.leaf_key}</span>
						<span class="block truncate font-mono text-xs text-muted-foreground">
							{hit.key}
							{#if hit.username}· {hit.username}{/if}
							{#if hit.url_origin}· {hit.url_origin}{/if}
						</span>
					</span>
					<span class="shrink-0 text-right text-xs text-muted-foreground">
						{humanize(hit.secret_type)}
						{#each hit.tags as tagPair (tagPair.key + '=' + tagPair.value)}
							<span class="block">{tagPair.key}={tagPair.value}</span>
						{/each}
					</span>
				</button>
			</li>
		{/each}
	</ul>
</section>
