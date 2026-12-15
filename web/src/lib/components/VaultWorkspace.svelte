<script lang="ts">
	/**
	 * Vaults & Entries workspace: responsive sidebar + kind filter tabs +
	 * search + create/new-version form + secret list + secret detail panel.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import * as Empty from '#lib/components/ui/empty/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { ChevronDown, ChevronRight } from '@lucide/svelte';
	import { buildGroupTree, humanize, type GroupTreeNode } from '#lib/hierarchy';
	import {
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listAllItems,
		listFolders,
		listTypedSecrets,
		type SecretDetailDto,
		type SecretSummaryDto,
		type FolderDto,
		type VaultDto,
		type VaultSecretKind
	} from '#lib/vault-api';
	import SecretDetailPanel from './SecretDetailPanel.svelte';
	import SecretForm from './SecretForm.svelte';
	import VaultSidebar from './VaultSidebar.svelte';

	type KindFilter =
		'all' | 'secret' | 'login' | 'certificate' | 'ssh_keys' | 'age_keys' | 'other_keys' | 'note';

	type Props = {
		initialSecretId?: string | null;
		initialTrashed?: boolean;
		vaults: VaultDto[];
		selectedVaultId: string | null;
		loadingVaults: boolean;
		locked: boolean;
		isAdmin: boolean;
		onselectvault: (vaultId: string | null) => void;
		onvaultschanged: () => void;
		onannounce: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		initialSecretId = null,
		initialTrashed = false,
		vaults,
		selectedVaultId,
		loadingVaults,
		locked,
		isAdmin,
		onselectvault,
		onvaultschanged,
		onannounce,
		onlocked,
		onunauthorized
	}: Props = $props();

	const KIND_TABS: Array<{ id: KindFilter; label: string }> = [
		{ id: 'all', label: 'All' },
		{ id: 'secret', label: 'Secrets' },
		{ id: 'login', label: 'Logins' },
		{ id: 'certificate', label: 'Certificates' },
		{ id: 'ssh_keys', label: 'SSH Keys' },
		{ id: 'age_keys', label: 'age Keys' },
		{ id: 'other_keys', label: 'Other Keys' },
		{ id: 'note', label: 'Notes' }
	];

	let kindFilter = $state<KindFilter>('all');
	let searchQuery = $state('');
	let includeDeleted = $state(false);

	let secrets = $state<SecretSummaryDto[]>([]);
	let allVaultSecrets = $state<SecretSummaryDto[]>([]);
	let folders = $state<FolderDto[]>([]);
	let selectedGroup = $state('');
	let expandedGroups = $state<string[]>([]);
	let loadingSecrets = $state(false);
	let secretsError = $state<string | null>(null);

	let selectedSecretId = $state<string | null>(null);
	let appliedInitialSelection = false;
	let formMode = $state<'closed' | 'create' | 'edit'>('closed');
	let editDetail = $state<SecretDetailDto | null>(null);

	const selectedVault = $derived(vaults.find((v) => v.id === selectedVaultId) ?? null);
	const groupTree = $derived(buildGroupTree(folders, allVaultSecrets));
	const visibleSecrets = $derived(
		secrets.filter((item) => !selectedGroup || item.path.startsWith(`${selectedGroup}/`))
	);
	const selectedSecret = $derived(visibleSecrets.find((i) => i.id === selectedSecretId) ?? null);
	const availableKeys = $derived(
		allVaultSecrets.filter((i) => i.secret_kind === 'key' && i.deleted_at === null)
	);

	$effect(() => {
		void selectedVaultId;
		selectedGroup = '';
		expandedGroups = [];
	});

	$effect(() => {
		function contains(nodes: GroupTreeNode[], path: string): boolean {
			return nodes.some((node) => node.path === path || contains(node.children, path));
		}
		if (selectedGroup && !contains(groupTree, selectedGroup)) selectedGroup = '';
	});

	async function loadSecrets() {
		if (!selectedVault || locked) {
			secrets = [];
			allVaultSecrets = [];
			folders = [];
			return;
		}
		loadingSecrets = true;
		secretsError = null;
		try {
			const opts = {
				q: searchQuery.trim() === '' ? undefined : searchQuery.trim(),
				include_deleted: includeDeleted || (!appliedInitialSelection && initialTrashed)
			};
			const apiKind: VaultSecretKind | null =
				kindFilter === 'all'
					? null
					: kindFilter === 'ssh_keys' || kindFilter === 'age_keys' || kindFilter === 'other_keys'
						? 'key'
						: kindFilter;
			const [rawFiltered, full, loadedFolders] = await Promise.all([
				apiKind === null
					? listAllItems(selectedVault.id, opts)
					: listTypedSecrets(selectedVault.id, apiKind, opts),
				listAllItems(selectedVault.id, { include_deleted: false }),
				listFolders(selectedVault.id)
			]);
			folders = loadedFolders;
			const filtered =
				kindFilter === 'ssh_keys'
					? rawFiltered.filter((s) => s.key_usage === 'ssh')
					: kindFilter === 'age_keys'
						? rawFiltered.filter((s) => s.key_usage === 'age')
						: kindFilter === 'other_keys'
							? rawFiltered.filter((s) => s.key_usage !== 'ssh' && s.key_usage !== 'age')
							: rawFiltered;
			secrets = filtered;
			allVaultSecrets = full;
			if (!appliedInitialSelection && initialSecretId) {
				selectedSecretId = initialSecretId;
				appliedInitialSelection = true;
			}
			if (selectedSecretId && !filtered.some((i) => i.id === selectedSecretId)) {
				selectedSecretId = filtered[0]?.id ?? null;
			} else if (!selectedSecretId && filtered.length > 0) {
				selectedSecretId = filtered[0].id;
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			secretsError = describeVaultError(error);
		} finally {
			loadingSecrets = false;
		}
	}

	$effect(() => {
		const _vid = selectedVaultId;
		const _kind = kindFilter;
		const _del = includeDeleted;
		const _locked = locked;
		void _vid;
		void _kind;
		void _del;
		void _locked;
		formMode = 'closed';
		editDetail = null;
		void loadSecrets();
	});

	function handleSearchSubmit(event: SubmitEvent) {
		event.preventDefault();
		void loadSecrets();
	}

	function openCreateForm() {
		editDetail = null;
		formMode = 'create';
	}

	function openEditForm(detail: SecretDetailDto) {
		editDetail = detail;
		formMode = 'edit';
	}

	async function handleSecretSaved(saved: SecretSummaryDto, isNew: boolean) {
		formMode = 'closed';
		editDetail = null;
		selectedSecretId = saved.id;
		onannounce(isNew ? `Created ${saved.path}.` : `Saved new version for ${saved.path}.`);
		await loadSecrets();
	}
</script>

<div class="grid gap-6 lg:grid-cols-[280px_1fr]">
	<VaultSidebar
		{vaults}
		{selectedVaultId}
		loading={loadingVaults}
		{locked}
		{isAdmin}
		onselect={(v: VaultDto) => {
			selectedSecretId = null;
			selectedGroup = '';
			onselectvault(v.id);
		}}
		oncreated={(v: VaultDto) => {
			onannounce(`Created vault ${v.name} (${v.slug}).`);
			onselectvault(v.id);
			onvaultschanged();
		}}
		ondeleted={(vaultId: string) => {
			onannounce('Vault deleted.');
			if (selectedVaultId === vaultId) {
				onselectvault(null);
			}
			onvaultschanged();
		}}
		{onlocked}
		{onunauthorized}
	/>

	<section class="flex min-w-0 flex-col gap-4" aria-label="Vault entries">
		{#if locked}
			<Empty.Root class="border border-dashed border-border">
				<Empty.Header>
					<Empty.Title>Vaults locked</Empty.Title>
					<Empty.Description>
						Unlock the server above to browse vaults, reveal secrets, or create new entries.
					</Empty.Description>
				</Empty.Header>
			</Empty.Root>
		{:else if !selectedVault}
			<Empty.Root class="border border-dashed border-border">
				<Empty.Header>
					<Empty.Title>No vault selected</Empty.Title>
					<Empty.Description>
						Select an existing vault from the sidebar or create a new vault to begin.
					</Empty.Description>
				</Empty.Header>
			</Empty.Root>
		{:else}
			<Card.Root>
				<Card.Header class="pb-3">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div>
							<div class="flex flex-wrap items-center gap-2">
								<Card.Title class="text-base">{selectedVault.name}</Card.Title>
								<Badge variant="outline" class="font-mono text-[11px]">
									{selectedVault.slug}
								</Badge>
								<Badge variant="secondary" class="text-[11px]">
									{selectedVault.encryption_mode === 'server_sealed'
										? 'Server-sealed'
										: 'Client E2EE'}
								</Badge>
							</div>
							{#if selectedVault.description}
								<Card.Description class="mt-1">{selectedVault.description}</Card.Description>
							{/if}
						</div>

						<div class="flex items-center gap-2">
							<Button
								size="sm"
								variant="outline"
								disabled={loadingSecrets}
								onclick={() => void loadSecrets()}
							>
								Refresh
							</Button>
							<Button
								size="sm"
								disabled={selectedVault.encryption_mode === 'client_e2ee_double'}
								onclick={openCreateForm}
							>
								+ New Entry
							</Button>
						</div>
					</div>
				</Card.Header>

				<Card.Content class="flex flex-col gap-3">
					{#if selectedVault.encryption_mode === 'client_e2ee_double'}
						<p
							class="rounded-lg border border-border bg-muted/40 px-3 py-2 text-xs text-muted-foreground"
						>
							This vault uses client E2EE. Server-side plaintext creation is disabled; you can
							browse secret metadata or unwrap ciphertext via CLI/desktop.
						</p>
					{/if}

					<div class="flex flex-wrap gap-1.5" role="group" aria-label="Filter by resource kind">
						{#each KIND_TABS as tab (tab.id)}
							<Button
								type="button"
								aria-pressed={kindFilter === tab.id}
								size="xs"
								variant={kindFilter === tab.id ? 'default' : 'outline'}
								onclick={() => {
									kindFilter = tab.id;
								}}
							>
								{tab.label}
							</Button>
						{/each}
					</div>

					<form class="flex flex-wrap items-center gap-2" onsubmit={handleSearchSubmit}>
						<div class="min-w-0 basis-full sm:min-w-48 sm:flex-1 sm:basis-auto">
							<label for="secret-search" class="sr-only">Search secrets by path or title</label>
							<Input
								id="secret-search"
								bind:value={searchQuery}
								placeholder="Filter by path or title…"
							/>
						</div>
						<Button type="submit" size="sm" variant="secondary">Search</Button>
						<label class="flex items-center gap-1.5 text-xs text-muted-foreground">
							<input type="checkbox" bind:checked={includeDeleted} />
							Include trashed
						</label>
					</form>

					{#if secretsError}
						<p class="text-sm text-destructive" role="alert">{secretsError}</p>
					{/if}
					<div aria-label="Entry groups" class="text-sm">
						<button
							type="button"
							aria-current={!selectedGroup ? 'true' : undefined}
							class="rounded-md border-l-2 px-2 py-1 text-left {selectedGroup === ''
								? 'border-primary bg-primary/5 font-semibold text-foreground'
								: 'border-transparent hover:bg-muted/40'}"
							onclick={() => (selectedGroup = '')}
						>
							All entries ({allVaultSecrets.length})
						</button>
						{@render groups(groupTree)}
					</div>
				</Card.Content>
			</Card.Root>

			{#if formMode !== 'closed'}
				{#key formMode === 'edit' ? `edit-${editDetail?.secret.id}-${editDetail?.secret.row_version}` : `create-${selectedVault.id}-${kindFilter}`}
					<SecretForm
						vaultId={selectedVault.id}
						defaultKind={kindFilter === 'all'
							? 'secret'
							: kindFilter === 'ssh_keys' ||
								  kindFilter === 'age_keys' ||
								  kindFilter === 'other_keys'
								? 'key'
								: kindFilter}
						editDetail={formMode === 'edit' ? editDetail : null}
						{availableKeys}
						{groupTree}
						items={allVaultSecrets}
						initialGroup={selectedGroup}
						onclose={() => {
							formMode = 'closed';
							editDetail = null;
						}}
						onsaved={(saved: SecretSummaryDto, isNew: boolean) =>
							void handleSecretSaved(saved, isNew)}
						{onlocked}
						{onunauthorized}
					/>
				{/key}
			{/if}

			<div class="grid min-w-0 gap-4 xl:grid-cols-[minmax(240px,340px)_1fr]">
				<Card.Root class="h-fit min-w-0">
					<Card.Header class="pb-2">
						<Card.Title class="text-sm">Entries ({visibleSecrets.length})</Card.Title>
					</Card.Header>
					<Card.Content class="min-w-0">
						{#if loadingSecrets}
							<p class="text-xs text-muted-foreground">Loading entries…</p>
						{:else if visibleSecrets.length === 0}
							<p class="text-xs text-muted-foreground">No matching entries in this vault.</p>
						{:else}
							<ul class="flex min-w-0 flex-col gap-1.5">
								{#each visibleSecrets as secret (secret.id)}
									{@const active = secret.id === selectedSecretId}
									<li class="min-w-0">
										<button
											type="button"
											aria-pressed={active}
											aria-current={active ? 'true' : undefined}
											class="flex w-full min-w-0 flex-col gap-1 rounded-lg border px-3 py-2 text-left transition-colors focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none {active
												? 'border-primary/60 bg-primary/5'
												: 'border-border hover:bg-muted/40'}"
											onclick={() => {
												selectedSecretId = secret.id;
												formMode = 'closed';
											}}
										>
											<div class="flex items-center justify-between gap-2">
												<span class="truncate text-sm font-medium">
													{secret.title ?? secret.path}
												</span>
												<Badge variant="outline" class="text-[10px]">
													{#if secret.secret_kind === 'key' && (secret.key_kind || secret.key_usage)}
														Key · {humanize(secret.key_kind ?? secret.key_usage ?? '')}
													{:else}
														{humanize(secret.secret_kind)}
													{/if}
												</Badge>
											</div>
											<div
												class="flex items-center justify-between gap-2 text-[11px] text-muted-foreground"
											>
												<code class="truncate">{secret.path}</code>
												<span class="shrink-0 font-mono">
													v{secret.current_version_num}
													{#if secret.deleted_at}
														· trashed
													{/if}
												</span>
											</div>
										</button>
									</li>
								{/each}
							</ul>
						{/if}
					</Card.Content>
				</Card.Root>

				{#if selectedSecret}
					<SecretDetailPanel
						vaultId={selectedVault.id}
						secretSummary={selectedSecret}
						vaultSecrets={allVaultSecrets}
						onedit={openEditForm}
						{onannounce}
						onmutated={(msg: string) => {
							onannounce(msg);
							void loadSecrets();
						}}
						ondeleted={(msg: string) => {
							onannounce(msg);
							selectedSecretId = null;
							void loadSecrets();
						}}
						{onlocked}
						{onunauthorized}
					/>
				{:else}
					<Empty.Root class="h-fit border border-dashed border-border">
						<Empty.Header>
							<Empty.Title>Select an entry</Empty.Title>
							<Empty.Description>
								Choose a secret on the left to view metadata, reveal secret values, inspect version
								history, or manage links.
							</Empty.Description>
						</Empty.Header>
					</Empty.Root>
				{/if}
			</div>
		{/if}
	</section>
</div>

{#snippet groups(nodes: GroupTreeNode[])}
	{#if nodes.length}
		<ul class="ml-3 border-l border-[var(--vael-border-subtle)] pl-2">
			{#each nodes as node (node.path)}
				<li>
					<div class="flex items-center gap-1">
						{#if node.children.length}
							<button
								type="button"
								aria-label={`${expandedGroups.includes(node.path) ? 'Collapse' : 'Expand'} ${node.name}`}
								aria-expanded={expandedGroups.includes(node.path)}
								onclick={() =>
									(expandedGroups = expandedGroups.includes(node.path)
										? expandedGroups.filter((p) => p !== node.path)
										: [...expandedGroups, node.path])}
							>
								{#if expandedGroups.includes(node.path)}<ChevronDown
										class="size-4"
									/>{:else}<ChevronRight class="size-4" />{/if}
							</button>
						{/if}
						<button
							type="button"
							aria-current={selectedGroup === node.path ? 'true' : undefined}
							class="rounded-md border-l-2 px-2 py-1 text-left {selectedGroup === node.path
								? 'border-primary bg-primary/5 font-semibold text-foreground'
								: 'border-transparent hover:bg-muted/40'}"
							onclick={() => (selectedGroup = node.path)}
						>
							{node.name} ({node.count})
						</button>
					</div>
					{#if expandedGroups.includes(node.path)}{@render groups(node.children)}{/if}
				</li>
			{/each}
		</ul>
	{/if}
{/snippet}
