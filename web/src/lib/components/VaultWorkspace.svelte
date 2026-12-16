<script lang="ts">
	/**
	 * Vault workspace (Mark 2): vault sidebar, Secrets/Certs/Keys domains,
	 * Tree (default) and Flat Key/Value secret views, group management, and
	 * the template-driven item form and detail panel.
	 */
	import { ChevronDown, ChevronRight } from '@lucide/svelte';
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import {
		buildGroupTree,
		flatKeyForSecret,
		flattenVisibleGroups,
		humanize,
		projectFlatSecrets,
		toggleGroup
	} from '#lib/hierarchy';
	import {
		createGroup,
		deleteGroup,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listGroups,
		listSecrets,
		listTemplates,
		reorderGroups,
		updateGroup,
		type GroupDto,
		type InstanceFlavor,
		type SecretDetailDto,
		type SecretSummaryDto,
		type TemplateDto,
		type VaultDto
	} from '#lib/vault-api';
	import CertsKeysPanel from './CertsKeysPanel.svelte';
	import SecretDetailPanel from './SecretDetailPanel.svelte';
	import SecretForm from './SecretForm.svelte';
	import VaultSidebar from './VaultSidebar.svelte';

	type Domain = 'secrets' | 'certs' | 'keys';
	type ViewMode = 'tree' | 'flat';

	type Props = {
		initialSecretId?: string | null;
		initialTrashed?: boolean;
		vaults: VaultDto[];
		selectedVaultId: string | null;
		loadingVaults: boolean;
		locked: boolean;
		isAdmin: boolean;
		flavor?: InstanceFlavor | null;
		certKeyEnabled?: boolean;
		mePrincipalId?: string | null;
		oncertkeytoggle?: (enabled: boolean) => void;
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
		flavor = null,
		certKeyEnabled = false,
		mePrincipalId = null,
		oncertkeytoggle,
		onselectvault,
		onvaultschanged,
		onannounce,
		onlocked,
		onunauthorized
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	let domain = $state<Domain>('secrets');
	let viewMode = $state<ViewMode>('tree');
	let groups = $state<GroupDto[]>([]);
	let secretsAll = $state<SecretSummaryDto[]>([]);
	let templates = $state<TemplateDto[]>([]);
	let templatesError = $state<string | null>(null);
	let loadingItems = $state(false);
	let itemsError = $state<string | null>(null);
	let filterText = $state('');
	let includeDeleted = $state(untrack(() => initialTrashed));
	let appliedInitial = false;

	let selectedGroupId = $state<string | null>(null);
	let expandedGroups = $state<Set<string>>(new Set());
	let selectedSecretId = $state<string | null>(null);
	let formMode = $state<'closed' | 'create' | 'edit'>('closed');
	let editDetail = $state<SecretDetailDto | null>(null);

	let newGroupName = $state('');
	let newGroupParent = $state('');
	let editingGroupId = $state<string | null>(null);
	let editGroupName = $state('');
	let editGroupSlug = $state('');
	let editGroupParent = $state('');
	let groupBusy = $state(false);
	let groupError = $state<string | null>(null);
	let confirmDeleteGroupId = $state<string | null>(null);

	const selectedVault = $derived(vaults.find((v) => v.id === selectedVaultId) ?? null);
	const filteredSecrets = $derived.by(() => {
		const needle = filterText.trim().toLowerCase();
		return secretsAll.filter((secret) => {
			if (needle === '') return true;
			const tags = secret.tags.map((t) => `${t.key}=${t.value}`).join(' ');
			const haystack =
				`${secret.key} ${secret.leaf_key} ${secret.secret_type} ${secret.username ?? ''} ${tags}`.toLowerCase();
			return haystack.includes(needle);
		});
	});
	const groupTree = $derived(buildGroupTree(groups, filteredSecrets));
	const visibleGroupRows = $derived(flattenVisibleGroups(groupTree, expandedGroups));
	const templateName = (secret: SecretSummaryDto): string =>
		templates.find(
			(t) => t.secret_type === secret.secret_type && t.revision === secret.template_revision
		)?.display_name ?? humanize(secret.secret_type);

	const treeSecrets = $derived(
		(filterText.trim() !== ''
			? [...filteredSecrets]
			: filteredSecrets.filter((secret) => secret.group_id === selectedGroupId)
		).sort((a, b) => a.sort_order - b.sort_order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
	);
	const flatRows = $derived(
		projectFlatSecrets(filteredSecrets, groups).sort((a, b) => a.key.localeCompare(b.key))
	);
	const selectedSecret = $derived(
		secretsAll.find((secret) => secret.id === selectedSecretId) ?? null
	);

	function fail(error: unknown): boolean {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return true;
		}
		if (isLockedError(error)) {
			onlocked();
			return true;
		}
		itemsError = describeVaultError(error);
		return false;
	}

	async function loadTemplates() {
		try {
			templates = await listTemplates();
			templatesError = null;
		} catch (error) {
			if (!fail(error)) {
				templatesError = 'Templates could not be loaded.';
			}
		}
	}

	async function loadItems() {
		const vault = selectedVault;
		if (!vault || locked) {
			groups = [];
			secretsAll = [];
			return;
		}
		loadingItems = true;
		itemsError = null;
		try {
			const [loadedGroups, loadedSecrets] = await Promise.all([
				listGroups(vault.id),
				listSecrets(vault.id, {
					include_deleted: includeDeleted || undefined
				})
			]);
			groups = loadedGroups;
			secretsAll = loadedSecrets;
			if (!appliedInitial && initialSecretId) {
				selectedSecretId = initialSecretId;
				const target = loadedSecrets.find((secret) => secret.id === initialSecretId);
				if (target) {
					selectedGroupId = target.group_id;
					const ancestors = new SvelteSet(expandedGroups);
					let currentId = target.group_id;
					while (currentId) {
						const current: GroupDto | undefined = loadedGroups.find(
							(group) => group.id === currentId
						);
						if (!current?.parent_id) break;
						ancestors.add(current.parent_id);
						currentId = current.parent_id;
					}
					expandedGroups = ancestors;
				}
				appliedInitial = true;
			}
			if (
				selectedSecretId !== null &&
				!loadedSecrets.some((secret) => secret.id === selectedSecretId)
			) {
				selectedSecretId = null;
			}
			if (templates.length === 0) {
				await loadTemplates();
			}
		} catch (error) {
			fail(error);
		} finally {
			loadingItems = false;
		}
	}

	$effect(() => {
		const currentVault = selectedVaultId;
		const currentLocked = locked;
		void currentVault;
		void currentLocked;
		selectedGroupId = null;
		expandedGroups = new Set();
		selectedSecretId = null;
		formMode = 'closed';
		editDetail = null;
		domain = 'secrets';
		appliedInitial = false;
		editingGroupId = null;
		confirmDeleteGroupId = null;
		void loadItems();
	});

	$effect(() => {
		if (!certKeyEnabled && domain !== 'secrets') domain = 'secrets';
	});

	function groupById(id: string | null): GroupDto | null {
		return id ? (groups.find((g) => g.id === id) ?? null) : null;
	}

	function siblingsOf(parentId: string | null): GroupDto[] {
		return groups
			.filter((g) => (parentId === null ? g.parent_id === null : g.parent_id === parentId))
			.sort((a, b) => a.sort_order - b.sort_order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
	}

	async function reloadGroups() {
		if (!selectedVault) return;
		groups = await listGroups(selectedVault.id);
	}

	async function handleCreateGroup(event: SubmitEvent) {
		event.preventDefault();
		if (groupBusy || !selectedVault) return;
		groupError = null;
		const groupName = newGroupName.trim();
		if (groupName === '') {
			groupError = 'Group name is required.';
			return;
		}
		groupBusy = true;
		try {
			const created = await createGroup(selectedVault.id, {
				name: groupName,
				parent_id: newGroupParent === '' ? undefined : newGroupParent
			});
			newGroupName = '';
			if (created.parent_id) {
				expandedGroups = toggleGroup(
					new Set([...expandedGroups].filter((id) => id !== created.parent_id)),
					created.parent_id
				);
			}
			onannounce(`Created group ${created.full_prefix}.`);
			await reloadGroups();
		} catch (error) {
			if (!fail(error)) groupError = describeVaultError(error);
		} finally {
			groupBusy = false;
		}
	}

	function startEditGroup(group: GroupDto) {
		editingGroupId = group.id;
		editGroupName = group.name;
		editGroupSlug = group.slug;
		editGroupParent = group.parent_id ?? '';
		groupError = null;
	}

	async function handleSaveGroup(group: GroupDto) {
		if (groupBusy || !selectedVault) return;
		groupError = null;
		if (editGroupName.trim() === '') {
			groupError = 'Group name is required.';
			return;
		}
		groupBusy = true;
		try {
			await updateGroup(selectedVault.id, group.id, {
				expected_row_version: group.row_version,
				name: editGroupName.trim(),
				slug: editGroupSlug.trim() === '' ? undefined : editGroupSlug.trim(),
				parent_id: editGroupParent === '' ? null : editGroupParent
			});
			editingGroupId = null;
			onannounce(`Saved group ${group.name}.`);
			await reloadGroups();
		} catch (error) {
			if (!fail(error)) groupError = describeVaultError(error);
		} finally {
			groupBusy = false;
		}
	}

	async function handleDeleteGroup(group: GroupDto) {
		if (groupBusy || !selectedVault) return;
		groupBusy = true;
		groupError = null;
		try {
			await deleteGroup(selectedVault.id, group.id, group.row_version);
			confirmDeleteGroupId = null;
			if (selectedGroupId === group.id) selectedGroupId = null;
			if (editingGroupId === group.id) editingGroupId = null;
			onannounce(`Deleted group ${group.full_prefix}.`);
			await reloadGroups();
			await loadItems();
		} catch (error) {
			if (!fail(error)) groupError = describeVaultError(error);
		} finally {
			groupBusy = false;
		}
	}

	async function moveGroup(group: GroupDto, direction: -1 | 1) {
		if (groupBusy || !selectedVault) return;
		const siblings = siblingsOf(group.parent_id);
		const index = siblings.findIndex((sibling) => sibling.id === group.id);
		const target = index + direction;
		if (index < 0 || target < 0 || target >= siblings.length) return;
		const ordered = siblings.map((sibling) => sibling.id);
		[ordered[index], ordered[target]] = [ordered[target], ordered[index]];
		groupBusy = true;
		groupError = null;
		try {
			groups = await reorderGroups(
				selectedVault.id,
				{ ordered_ids: ordered },
				group.parent_id ?? undefined
			);
		} catch (error) {
			if (!fail(error)) groupError = describeVaultError(error);
		} finally {
			groupBusy = false;
		}
	}

	function switchDomain(next: Domain) {
		if (next === domain) return;
		// Confirm nothing is left revealed behind the detail panel: closing the
		// form and clearing the selection unmounts it (and wipes its buffers).
		formMode = 'closed';
		editDetail = null;
		selectedSecretId = null;
		domain = next;
	}

	function openCreate() {
		editDetail = null;
		formMode = 'create';
	}

	function openEdit(detail: SecretDetailDto) {
		editDetail = detail;
		formMode = 'edit';
	}

	async function handleSecretSaved(saved: SecretSummaryDto, isNew: boolean) {
		formMode = 'closed';
		editDetail = null;
		domain = 'secrets';
		selectedSecretId = saved.id;
		onannounce(isNew ? `Created ${saved.key}.` : `Saved ${saved.key}.`);
		await loadItems();
	}

	function selectSecret(id: string) {
		selectedSecretId = id;
		formMode = 'closed';
		editDetail = null;
	}
</script>

<div class="grid min-w-0 gap-6 lg:grid-cols-[280px_1fr]">
	<VaultSidebar
		{vaults}
		{selectedVaultId}
		loading={loadingVaults}
		{locked}
		{isAdmin}
		{flavor}
		{certKeyEnabled}
		{oncertkeytoggle}
		onselect={(v: VaultDto) => {
			selectedSecretId = null;
			selectedGroupId = null;
			formMode = 'closed';
			editDetail = null;
			onselectvault(v.id);
		}}
		oncreated={(v: VaultDto) => {
			onannounce(`Created vault ${v.name} (${v.slug}).`);
			onselectvault(v.id);
			onvaultschanged();
		}}
		ondeleted={(vaultId: string) => {
			onannounce('Vault deleted.');
			if (selectedVaultId === vaultId) onselectvault(null);
			onvaultschanged();
		}}
		{onlocked}
		{onunauthorized}
	/>

	<section class="flex min-w-0 flex-col gap-4" aria-label="Vault workspace">
		{#if locked}
			<p class="text-sm text-muted-foreground">
				Unlock the server to browse vaults, reveal secrets, or create new items.
			</p>
		{:else if !selectedVault}
			<p class="text-sm text-muted-foreground">
				Select a vault from the sidebar or create a new vault to begin.
			</p>
		{:else}
			<div class="flex flex-wrap items-start justify-between gap-2 border-b border-border pb-3">
				<div class="min-w-0">
					<h2 class="text-base font-semibold">{selectedVault.name}</h2>
					<p class="mt-0.5 text-xs text-muted-foreground">
						<code class="font-mono">{selectedVault.slug}</code>
						· {selectedVault.encryption_mode === 'server_sealed' ? 'Server-sealed' : 'Client E2EE'}
						· {selectedVault.vault_kind === 'shared'
							? 'Shared'
							: selectedVault.vault_kind === 'service'
								? 'Service'
								: 'Personal'}
					</p>
					{#if selectedVault.description}
						<p class="mt-1 text-sm text-muted-foreground">{selectedVault.description}</p>
					{/if}
				</div>
				<div class="flex gap-2">
					<Button
						type="button"
						size="sm"
						variant="outline"
						disabled={loadingItems}
						onclick={() => void loadItems()}
					>
						Refresh
					</Button>
					{#if domain === 'secrets'}
						<Button
							type="button"
							size="sm"
							disabled={selectedVault.encryption_mode === 'client_e2ee_double'}
							onclick={openCreate}
						>
							New item
						</Button>
					{/if}
				</div>
			</div>

			{#if selectedVault.encryption_mode === 'client_e2ee_double' && domain === 'secrets'}
				<p class="text-sm text-muted-foreground">
					This vault uses client E2EE. Server-side plaintext creation is disabled; you can browse
					item metadata or use the CLI/desktop app to manage sealed values.
				</p>
			{/if}

			<div class="flex flex-wrap gap-1.5" role="group" aria-label="Domain">
				<Button
					type="button"
					size="sm"
					aria-pressed={domain === 'secrets'}
					variant={domain === 'secrets' ? 'default' : 'outline'}
					onclick={() => switchDomain('secrets')}
				>
					Secrets
				</Button>
				{#if certKeyEnabled}
					<Button
						type="button"
						size="sm"
						aria-pressed={domain === 'certs'}
						variant={domain === 'certs' ? 'default' : 'outline'}
						onclick={() => switchDomain('certs')}
					>
						Certs
					</Button>
					<Button
						type="button"
						size="sm"
						aria-pressed={domain === 'keys'}
						variant={domain === 'keys' ? 'default' : 'outline'}
						onclick={() => switchDomain('keys')}
					>
						Keys
					</Button>
				{/if}
			</div>

			{#if domain === 'certs' || domain === 'keys'}
				{#key `${selectedVault.id}:${domain}`}
					<CertsKeysPanel
						vaultId={selectedVault.id}
						domain={domain === 'certs' ? 'cert' : 'key'}
						{flavor}
						vaultEncryptionMode={selectedVault.encryption_mode}
						{mePrincipalId}
						{onannounce}
						{onlocked}
						{onunauthorized}
					/>
				{/key}
			{:else}
				<div class="flex flex-wrap items-center gap-2">
					<div class="flex gap-1.5" role="group" aria-label="View mode">
						<Button
							type="button"
							size="sm"
							aria-pressed={viewMode === 'tree'}
							variant={viewMode === 'tree' ? 'default' : 'outline'}
							onclick={() => (viewMode = 'tree')}
						>
							Tree
						</Button>
						<Button
							type="button"
							size="sm"
							aria-pressed={viewMode === 'flat'}
							variant={viewMode === 'flat' ? 'default' : 'outline'}
							onclick={() => (viewMode = 'flat')}
						>
							Flat key/value
						</Button>
					</div>
					<form
						class="flex min-w-0 flex-1 flex-wrap items-center gap-2"
						onsubmit={(event) => event.preventDefault()}
					>
						<label class="sr-only" for="workspace-filter">Filter items</label>
						<Input
							id="workspace-filter"
							bind:value={filterText}
							placeholder="Filter by key, type, or tag"
							class="min-w-40 flex-1"
						/>
						<label class="flex items-center gap-1.5 text-xs text-muted-foreground">
							<input
								type="checkbox"
								checked={includeDeleted}
								onchange={(event) => {
									includeDeleted = event.currentTarget.checked;
									void loadItems();
								}}
							/>
							Include trashed
						</label>
					</form>
				</div>

				{#if itemsError}
					<p class="text-sm text-destructive" role="alert">{itemsError}</p>
				{/if}
				{#if templatesError}
					<p class="text-sm text-destructive" role="alert">{templatesError}</p>
				{/if}
				{#if groupError}
					<p class="text-sm text-destructive" role="alert">{groupError}</p>
				{/if}

				{#if formMode !== 'closed'}
					{#key formMode === 'edit' ? `edit-${editDetail?.secret.id}-${editDetail?.secret.row_version}` : `create-${selectedVault.id}-${viewMode}-${selectedGroupId ?? 'root'}`}
						<SecretForm
							vaultId={selectedVault.id}
							vaultSlug={selectedVault.slug}
							{viewMode}
							{groups}
							{groupTree}
							items={secretsAll}
							{templates}
							initialGroupId={selectedGroupId}
							editDetail={formMode === 'edit' ? editDetail : null}
							vaultEncryptionMode={selectedVault.encryption_mode}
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

				<div class="grid min-w-0 gap-4 xl:grid-cols-[minmax(260px,360px)_1fr]">
					<div class="min-w-0">
						{#if viewMode === 'tree'}
							<div class="flex flex-col gap-2 border-b border-border pb-3">
								<h3 class="text-sm font-semibold">Groups</h3>
								<form class="flex flex-wrap items-end gap-2" onsubmit={handleCreateGroup}>
									<div class="flex min-w-40 flex-1 flex-col gap-1">
										<label for="new-group-name" class="text-xs font-medium">New group name</label>
										<Input
											id="new-group-name"
											bind:value={newGroupName}
											placeholder="api"
											disabled={groupBusy}
										/>
									</div>
									<div class="flex min-w-40 flex-col gap-1">
										<label for="new-group-parent" class="text-xs font-medium">Parent</label>
										<select
											id="new-group-parent"
											class={selectClass}
											bind:value={newGroupParent}
											disabled={groupBusy}
										>
											<option value="">Root</option>
											{#each groups as group (group.id)}
												<option value={group.id}>{group.full_prefix}</option>
											{/each}
										</select>
									</div>
									<Button type="submit" size="sm" variant="outline" disabled={groupBusy}>
										Create group
									</Button>
								</form>
							</div>

							<div class="py-2" aria-label="Group tree">
								<button
									type="button"
									aria-current={selectedGroupId === null ? 'true' : undefined}
									class="rounded-md px-2 py-1 text-left text-sm hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									class:bg-muted={selectedGroupId === null}
									class:font-semibold={selectedGroupId === null}
									onclick={() => (selectedGroupId = null)}
								>
									Root ({filteredSecrets.filter((s) => s.group_id === null).length})
								</button>
								{#each visibleGroupRows as row (row.node.group_id ?? row.node.full_prefix)}
									{@const group = groupById(row.node.group_id)}
									<div
										class="flex flex-col gap-1 py-0.5"
										style={`padding-left: ${row.depth * 16}px`}
									>
										<div class="flex flex-wrap items-center gap-1">
											{#if row.node.children.length > 0 && row.node.group_id}
												<button
													type="button"
													aria-label={`${expandedGroups.has(row.node.group_id) ? 'Collapse' : 'Expand'} ${row.node.name}`}
													aria-expanded={expandedGroups.has(row.node.group_id)}
													class="rounded p-0.5 hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
													onclick={() =>
														row.node.group_id &&
														(expandedGroups = toggleGroup(expandedGroups, row.node.group_id))}
												>
													{#if expandedGroups.has(row.node.group_id ?? '')}
														<ChevronDown class="size-4" />
													{:else}
														<ChevronRight class="size-4" />
													{/if}
												</button>
											{/if}
											<button
												type="button"
												aria-current={selectedGroupId === row.node.group_id ? 'true' : undefined}
												class="rounded-md px-2 py-1 text-left text-sm hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
												class:bg-muted={selectedGroupId === row.node.group_id}
												class:font-semibold={selectedGroupId === row.node.group_id}
												onclick={() => (selectedGroupId = row.node.group_id)}
											>
												{row.node.name} ({row.node.count})
											</button>
											{#if group && selectedGroupId === group.id}
												<Button
													type="button"
													size="xs"
													variant="ghost"
													disabled={groupBusy}
													onclick={() => startEditGroup(group)}
												>
													Edit
												</Button>
												<Button
													type="button"
													size="xs"
													variant="ghost"
													aria-label={`Move ${group.name} up`}
													disabled={groupBusy ||
														siblingsOf(group.parent_id).findIndex(
															(sibling) => sibling.id === group.id
														) <= 0}
													onclick={() => void moveGroup(group, -1)}
												>
													Up
												</Button>
												<Button
													type="button"
													size="xs"
													variant="ghost"
													aria-label={`Move ${group.name} down`}
													disabled={groupBusy ||
														siblingsOf(group.parent_id).findIndex(
															(sibling) => sibling.id === group.id
														) >=
															siblingsOf(group.parent_id).length - 1}
													onclick={() => void moveGroup(group, 1)}
												>
													Down
												</Button>
												{#if confirmDeleteGroupId === group.id}
													<Button
														type="button"
														size="xs"
														variant="destructive"
														disabled={groupBusy}
														onclick={() => void handleDeleteGroup(group)}
													>
														Confirm delete
													</Button>
													<Button
														type="button"
														size="xs"
														variant="ghost"
														disabled={groupBusy}
														onclick={() => (confirmDeleteGroupId = null)}
													>
														Cancel
													</Button>
												{:else}
													<Button
														type="button"
														size="xs"
														variant="ghost"
														class="text-destructive"
														disabled={groupBusy}
														onclick={() => (confirmDeleteGroupId = group.id)}
													>
														Delete
													</Button>
												{/if}
											{/if}
										</div>
										{#if group && editingGroupId === group.id}
											<form
												class="flex flex-col gap-2 pl-6"
												onsubmit={(event) => {
													event.preventDefault();
													void handleSaveGroup(group);
												}}
											>
												<div class="flex flex-col gap-1">
													<label for="edit-group-name-{group.id}" class="text-xs font-medium">
														Name
													</label>
													<Input
														id="edit-group-name-{group.id}"
														bind:value={editGroupName}
														disabled={groupBusy}
													/>
												</div>
												<div class="flex flex-col gap-1">
													<label for="edit-group-slug-{group.id}" class="text-xs font-medium">
														Slug
													</label>
													<Input
														id="edit-group-slug-{group.id}"
														bind:value={editGroupSlug}
														class="font-mono text-xs"
														disabled={groupBusy}
													/>
												</div>
												<div class="flex flex-col gap-1">
													<label for="edit-group-parent-{group.id}" class="text-xs font-medium">
														Parent
													</label>
													<select
														id="edit-group-parent-{group.id}"
														class={selectClass}
														bind:value={editGroupParent}
														disabled={groupBusy}
													>
														<option value="">Root</option>
														{#each groups as candidate (candidate.id)}
															{#if candidate.id !== group.id}
																<option value={candidate.id}>{candidate.full_prefix}</option>
															{/if}
														{/each}
													</select>
												</div>
												<div class="flex gap-2">
													<Button type="submit" size="xs" disabled={groupBusy}>Save group</Button>
													<Button
														type="button"
														size="xs"
														variant="ghost"
														disabled={groupBusy}
														onclick={() => (editingGroupId = null)}
													>
														Cancel
													</Button>
												</div>
											</form>
										{/if}
									</div>
								{/each}
							</div>
						{/if}

						<div class="border-t border-border pt-2">
							<h3 class="pb-1 text-sm font-semibold">
								{viewMode === 'tree' ? 'Items' : 'Items'} ({viewMode === 'tree'
									? treeSecrets.length
									: flatRows.length})
							</h3>
							{#if loadingItems}
								<p class="text-xs text-muted-foreground">Loading items…</p>
							{:else if viewMode === 'tree' && treeSecrets.length === 0}
								<p class="text-xs text-muted-foreground">No items in this group.</p>
							{:else if viewMode === 'flat' && flatRows.length === 0}
								<p class="text-xs text-muted-foreground">No matching items.</p>
							{:else if viewMode === 'tree'}
								<ul class="flex min-w-0 flex-col divide-y divide-border">
									{#each treeSecrets as secret (secret.id)}
										<li>
											<button
												type="button"
												aria-pressed={secret.id === selectedSecretId}
												aria-current={secret.id === selectedSecretId ? 'true' : undefined}
												class="flex w-full min-w-0 flex-col gap-0.5 rounded-md px-2 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
												class:bg-muted={secret.id === selectedSecretId}
												onclick={() => selectSecret(secret.id)}
											>
												<span class="flex w-full items-center justify-between gap-2">
													<span class="truncate text-sm font-medium">{secret.leaf_key}</span>
													<span class="shrink-0 text-xs text-muted-foreground">
														{templateName(secret)}
													</span>
												</span>
												{#if secret.tags.length > 0 || secret.username}
													<span class="truncate text-xs text-muted-foreground">
														{[
															secret.username ?? '',
															...secret.tags.map((t) => `${t.key}=${t.value}`)
														]
															.filter((part) => part !== '')
															.join(' ')}
													</span>
												{/if}
												{#if filterText.trim() !== ''}
													<span class="truncate font-mono text-xs text-muted-foreground">
														{flatKeyForSecret(secret, groups)}
													</span>
												{/if}
												{#if secret.deleted_at || secret.disabled}
													<span class="flex flex-wrap gap-1">
														{#if secret.deleted_at}
															<span
																class="rounded border border-destructive/40 px-1 text-[10px] text-destructive"
															>
																Trashed
															</span>
														{/if}
														{#if secret.disabled}
															<span
																class="rounded border border-border px-1 text-[10px] text-muted-foreground"
															>
																Disabled
															</span>
														{/if}
													</span>
												{/if}
											</button>
										</li>
									{/each}
								</ul>
							{:else}
								<ul class="flex min-w-0 flex-col divide-y divide-border">
									{#each flatRows as row (row.secret_id)}
										<li>
											<button
												type="button"
												aria-pressed={row.secret_id === selectedSecretId}
												aria-current={row.secret_id === selectedSecretId ? 'true' : undefined}
												class="flex w-full min-w-0 flex-col gap-0.5 rounded-md px-2 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
												class:bg-muted={row.secret_id === selectedSecretId}
												onclick={() => selectSecret(row.secret_id)}
											>
												<span class="flex w-full items-center justify-between gap-2">
													<code class="truncate font-mono text-sm">{row.key}</code>
													<span class="shrink-0 text-xs text-muted-foreground">
														{templates.find((t) => t.secret_type === row.secret_type)
															?.display_name ?? humanize(row.secret_type)}
													</span>
												</span>
												{#if row.tags.length > 0 || row.username}
													<span class="truncate text-xs text-muted-foreground">
														{[row.username ?? '', ...row.tags]
															.filter((part) => part !== '')
															.join(' ')}
													</span>
												{/if}
												{#if row.deleted_at || row.disabled}
													<span class="flex flex-wrap gap-1">
														{#if row.deleted_at}
															<span
																class="rounded border border-destructive/40 px-1 text-[10px] text-destructive"
															>
																Trashed
															</span>
														{/if}
														{#if row.disabled}
															<span
																class="rounded border border-border px-1 text-[10px] text-muted-foreground"
															>
																Disabled
															</span>
														{/if}
													</span>
												{/if}
											</button>
										</li>
									{/each}
								</ul>
							{/if}
						</div>
					</div>

					<div class="min-w-0">
						{#if selectedSecret}
							{#key `${selectedVault.id}:${selectedSecret.id}:${selectedSecret.row_version}`}
								<SecretDetailPanel
									vaultId={selectedVault.id}
									vaultSlug={selectedVault.slug}
									secretSummary={selectedSecret}
									{groups}
									{templates}
									{flavor}
									vaultEncryptionMode={selectedVault.encryption_mode}
									{mePrincipalId}
									onedit={openEdit}
									{onannounce}
									onmutated={(msg: string) => {
										onannounce(msg);
										void loadItems();
									}}
									ondeleted={(msg: string) => {
										onannounce(msg);
										selectedSecretId = null;
										void loadItems();
									}}
									{onlocked}
									{onunauthorized}
								/>
							{/key}
						{:else}
							<p class="text-sm text-muted-foreground">
								Select an item to view its fields, attachments, and version history.
							</p>
						{/if}
					</div>
				</div>
			{/if}
		{/if}
	</section>
</div>
