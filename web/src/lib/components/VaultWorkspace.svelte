<script lang="ts">
	/**
	 * Vault workspace: a file-explorer style workspace with a top vault selector,
	 * a folder tree rooted at the active vault, a clean entry table, and
	 * right-side sheets for item details and forms.
	 */
	import {
		ArrowDown,
		ArrowUp,
		ChevronDown,
		ChevronRight,
		Ellipsis,
		Folder,
		FolderOpen,
		FolderPlus,
		Pencil,
		Plus,
		RefreshCw,
		SlidersHorizontal,
		Trash2
	} from '@lucide/svelte';
	import { onDestroy, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import * as DropdownMenu from '#lib/components/ui/dropdown-menu/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Popover from '#lib/components/ui/popover/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import { Separator } from '#lib/components/ui/separator/index.js';
	import * as Sheet from '#lib/components/ui/sheet/index.js';
	import { Switch } from '#lib/components/ui/switch/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import * as Tabs from '#lib/components/ui/tabs/index.js';
	import {
		buildGroupTree,
		flatKeyForSecret,
		humanize,
		projectFlatSecrets,
		toggleGroup,
		type GroupTreeNode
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
	import VaultManagementView from './VaultManagementView.svelte';

	type Domain = 'secrets' | 'certs' | 'keys';
	type ViewMode = 'tree' | 'flat';
	const VAULT_PARENT = '__vault__';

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

	let managingVaults = $state(false);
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
	let viewOptionsOpen = $state(false);
	let treeSearchAllFolders = $state(false);
	let formBusy = $state(false);
	let loadGen = 0;
	let groupsGen = 0;
	let contextGen = 0;
	let workspaceAlive = true;
	let treeFocusId = $state<string | null>(null);

	let selectedGroupId = $state<string | null>(null);
	let expandedGroups = $state<Set<string>>(new Set());
	let rootExpanded = $state(true);
	let selectedSecretId = $state<string | null>(null);
	let formMode = $state<'closed' | 'create' | 'edit'>('closed');
	let editDetail = $state<SecretDetailDto | null>(null);

	let groupDialog = $state<'create' | 'edit' | 'delete' | null>(null);
	let groupTarget = $state<GroupDto | null>(null);
	let groupName = $state('');
	let groupSlug = $state('');
	let groupParent = $state(VAULT_PARENT);
	let groupBusy = $state(false);
	let groupError = $state<string | null>(null);

	const selectedVault = $derived(vaults.find((vault) => vault.id === selectedVaultId) ?? null);
	const vaultItems = $derived(vaults.map((vault) => ({ value: vault.id, label: vault.name })));
	const vaultSelectLabel = $derived(
		selectedVault?.name ?? (loadingVaults ? 'Loading vaults…' : 'Select vault')
	);
	const filteredSecrets = $derived.by(() => {
		const needle = filterText.trim().toLowerCase();
		return secretsAll.filter((secret) => {
			if (needle === '') return true;
			const tags = secret.tags.map((tag) => `${tag.key}=${tag.value}`).join(' ');
			const haystack =
				`${secret.key} ${secret.leaf_key} ${secret.secret_type} ${secret.username ?? ''} ${tags}`.toLowerCase();
			return haystack.includes(needle);
		});
	});
	const groupTree = $derived(buildGroupTree(groups, filteredSecrets));
	const rootCount = $derived(filteredSecrets.filter((secret) => secret.group_id === null).length);
	const templateName = (secret: SecretSummaryDto): string =>
		templates.find(
			(template) =>
				template.secret_type === secret.secret_type &&
				template.revision === secret.template_revision
		)?.display_name ?? humanize(secret.secret_type);

	const treeSecrets = $derived(
		(treeSearchAllFolders
			? filteredSecrets
			: filteredSecrets.filter((secret) => secret.group_id === selectedGroupId)
		).sort((a, b) => a.sort_order - b.sort_order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
	);
	const flatRows = $derived(
		projectFlatSecrets(filteredSecrets, groups).sort((a, b) => a.key.localeCompare(b.key))
	);
	const activeEntryCount = $derived(viewMode === 'flat' ? flatRows.length : treeSecrets.length);
	const selectedSecret = $derived(
		secretsAll.find((secret) => secret.id === selectedSecretId) ?? null
	);
	const breadcrumbGroups = $derived.by(() => {
		const chain: GroupDto[] = [];
		const seen = new SvelteSet<string>();
		let current = selectedGroupId
			? (groups.find((group) => group.id === selectedGroupId) ?? null)
			: null;
		while (current && !seen.has(current.id)) {
			seen.add(current.id);
			chain.unshift(current);
			const parentId = current.parent_id;
			current = parentId ? (groups.find((group) => group.id === parentId) ?? null) : null;
		}
		return chain;
	});

	function handleAuthError(error: unknown): boolean {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return true;
		}
		if (isLockedError(error)) {
			onlocked();
			return true;
		}
		return false;
	}

	function fail(error: unknown): boolean {
		if (handleAuthError(error)) return true;
		itemsError = describeVaultError(error);
		return false;
	}

	function failGroup(error: unknown): boolean {
		if (handleAuthError(error)) {
			groupDialog = null;
			groupTarget = null;
			return true;
		}
		groupError = describeVaultError(error);
		return false;
	}

	function loadIsStale(gen: number, vaultId: string): boolean {
		return gen !== loadGen || selectedVaultId !== vaultId || locked;
	}

	function contextStale(gen: number, vaultId: string): boolean {
		return !workspaceAlive || gen !== contextGen || selectedVaultId !== vaultId || locked;
	}

	async function loadTemplates(gen: number, vaultId: string) {
		try {
			const loaded = await listTemplates();
			if (loadIsStale(gen, vaultId)) return;
			templates = loaded;
			templatesError = null;
		} catch (error) {
			if (loadIsStale(gen, vaultId)) return;
			if (!fail(error)) {
				templatesError = 'Templates could not be loaded.';
			}
		}
	}

	async function loadItems() {
		const gen = ++loadGen;
		const groupsSeen = groupsGen;
		const vault = selectedVault;
		if (!vault || locked) {
			if (gen === loadGen) {
				groups = [];
				secretsAll = [];
				loadingItems = false;
			}
			return;
		}
		const vaultId = vault.id;
		loadingItems = true;
		itemsError = null;
		try {
			const [loadedGroups, loadedSecrets] = await Promise.all([
				listGroups(vaultId),
				listSecrets(vaultId, {
					include_deleted: includeDeleted || undefined
				})
			]);
			if (loadIsStale(gen, vaultId)) return;
			if (groupsSeen === groupsGen) groups = loadedGroups;
			secretsAll = loadedSecrets;
			if (!appliedInitial && initialSecretId) {
				selectedSecretId = initialSecretId;
				const target = loadedSecrets.find((secret) => secret.id === initialSecretId);
				if (target) {
					selectedGroupId = target.group_id;
					const ancestors = new SvelteSet(expandedGroups);
					let currentId = target.group_id;
					while (currentId) {
						const current = loadedGroups.find((group) => group.id === currentId);
						if (!current?.parent_id) break;
						ancestors.add(current.parent_id);
						currentId = current.parent_id;
					}
					expandedGroups = ancestors;
				}
				appliedInitial = true;
			}
			if (selectedGroupId !== null && !loadedGroups.some((group) => group.id === selectedGroupId)) {
				selectedGroupId = null;
			}
			if (
				selectedSecretId !== null &&
				!loadedSecrets.some((secret) => secret.id === selectedSecretId)
			) {
				selectedSecretId = null;
			}
			if (templates.length === 0) {
				await loadTemplates(gen, vaultId);
			}
		} catch (error) {
			if (loadIsStale(gen, vaultId)) return;
			fail(error);
		} finally {
			if (!loadIsStale(gen, vaultId)) loadingItems = false;
		}
	}

	$effect(() => {
		const currentVault = selectedVaultId;
		const currentLocked = locked;
		void currentVault;
		void currentLocked;
		contextGen++;
		groups = [];
		secretsAll = [];
		groupBusy = false;
		if (currentLocked) loadingItems = false;
		selectedGroupId = null;
		expandedGroups = new Set();
		rootExpanded = true;
		selectedSecretId = null;
		formMode = 'closed';
		editDetail = null;
		groupDialog = null;
		groupTarget = null;
		groupError = null;
		domain = 'secrets';
		appliedInitial = false;
		treeSearchAllFolders = false;
		formBusy = false;
		treeFocusId = null;
		untrack(() => {
			void loadItems();
		});
	});

	onDestroy(() => {
		workspaceAlive = false;
		contextGen++;
	});

	$effect(() => {
		if (!certKeyEnabled && domain !== 'secrets') domain = 'secrets';
	});

	type TreeNavItem = {
		id: string | null;
		parentId: string | null;
		hasChildren: boolean;
		expanded: boolean;
	};

	function rendersChildItems(node: GroupTreeNode): boolean {
		return node.children.some((child) => child.group_id !== null || rendersChildItems(child));
	}

	function treeItemDomId(id: string | null): string {
		return `folder-treeitem-${selectedVault?.id ?? 'vault'}-${id ?? 'root'}`;
	}

	function collectTreeNav(nodes: GroupTreeNode[], parentId: string | null, into: TreeNavItem[]) {
		for (const node of nodes) {
			if (!node.group_id || !groupById(node.group_id)) {
				collectTreeNav(node.children, parentId, into);
				continue;
			}
			const hasChildren = rendersChildItems(node);
			const expanded = expandedGroups.has(node.group_id);
			into.push({ id: node.group_id, parentId, hasChildren, expanded });
			if (expanded && hasChildren) collectTreeNav(node.children, node.group_id, into);
		}
	}

	function visibleTreeItems(): TreeNavItem[] {
		const items: TreeNavItem[] = [
			{ id: null, parentId: null, hasChildren: true, expanded: rootExpanded }
		];
		if (rootExpanded) collectTreeNav(groupTree, null, items);
		return items;
	}

	async function focusTreeItem(id: string | null) {
		treeFocusId = id;
		await tick();
		document.getElementById(treeItemDomId(id))?.focus();
	}

	function selectFolder(id: string | null) {
		selectedGroupId = id;
		treeFocusId = id;
	}

	function ensureTreeFocusVisible() {
		if (!visibleTreeItems().some((item) => item.id === treeFocusId)) treeFocusId = null;
	}

	function onTreeKeydown(event: KeyboardEvent, id: string | null) {
		const target = event.target as HTMLElement | null;
		if (target?.closest('[data-folder-actions]')) return;
		const items = visibleTreeItems();
		const index = items.findIndex((item) => item.id === id);
		if (index < 0) return;
		const current = items[index];
		if (!current) return;

		const move = (next: string | null) => {
			event.preventDefault();
			void focusTreeItem(next);
		};

		switch (event.key) {
			case 'ArrowDown': {
				const next = items[index + 1];
				if (next) move(next.id);
				else event.preventDefault();
				break;
			}
			case 'ArrowUp': {
				const prev = items[index - 1];
				if (prev) move(prev.id);
				else event.preventDefault();
				break;
			}
			case 'ArrowRight': {
				event.preventDefault();
				if (!current.hasChildren) return;
				if (!current.expanded) {
					if (current.id === null) rootExpanded = true;
					else expandedGroups = new Set([...expandedGroups, current.id]);
					return;
				}
				const child = items[index + 1];
				if (child && child.parentId === current.id) void focusTreeItem(child.id);
				break;
			}
			case 'ArrowLeft': {
				event.preventDefault();
				if (current.hasChildren && current.expanded) {
					if (current.id === null) rootExpanded = false;
					else expandedGroups = toggleGroup(expandedGroups, current.id);
					ensureTreeFocusVisible();
					return;
				}
				if (current.id !== null) void focusTreeItem(current.parentId);
				break;
			}
			case 'Home':
				move(items[0]?.id ?? null);
				break;
			case 'End':
				move(items[items.length - 1]?.id ?? null);
				break;
			case 'Enter':
			case ' ':
				event.preventDefault();
				selectFolder(current.id);
				break;
			default:
				break;
		}
	}

	function groupById(id: string | null): GroupDto | null {
		return id ? (groups.find((group) => group.id === id) ?? null) : null;
	}

	function siblingsOf(parentId: string | null): GroupDto[] {
		return groups
			.filter((group) =>
				parentId === null ? group.parent_id === null : group.parent_id === parentId
			)
			.sort((a, b) => a.sort_order - b.sort_order || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
	}

	function canMoveGroup(group: GroupDto, direction: -1 | 1): boolean {
		const siblings = siblingsOf(group.parent_id);
		const index = siblings.findIndex((sibling) => sibling.id === group.id);
		const target = index + direction;
		return index >= 0 && target >= 0 && target < siblings.length;
	}

	function parentLabel(value: string): string {
		if (value === VAULT_PARENT) return selectedVault?.name ?? 'Vault';
		return (
			groups.find((group) => group.id === value)?.full_prefix ?? selectedVault?.name ?? 'Vault'
		);
	}

	async function reloadGroups() {
		const vault = selectedVault;
		if (!vault || locked) return;
		const gen = ++groupsGen;
		const vaultId = vault.id;
		const itemsGen = loadGen;
		try {
			const loaded = await listGroups(vaultId);
			if (gen !== groupsGen || loadIsStale(itemsGen, vaultId)) return;
			groups = loaded;
			groupsGen++;
		} catch (error) {
			if (gen !== groupsGen || loadIsStale(itemsGen, vaultId)) return;
			fail(error);
		}
	}

	function openCreateGroup(parentId: string | null) {
		groupTarget = null;
		groupName = '';
		groupSlug = '';
		groupParent = parentId ?? VAULT_PARENT;
		groupError = null;
		groupDialog = 'create';
	}

	function openEditGroup(group: GroupDto) {
		groupTarget = group;
		groupName = group.name;
		groupSlug = group.slug;
		groupParent = group.parent_id ?? VAULT_PARENT;
		groupError = null;
		groupDialog = 'edit';
	}

	function openDeleteGroup(group: GroupDto) {
		groupTarget = group;
		groupError = null;
		groupDialog = 'delete';
	}

	function closeGroupDialog() {
		if (groupBusy) return;
		groupDialog = null;
		groupTarget = null;
		groupError = null;
	}

	async function handleCreateGroup(event: SubmitEvent) {
		event.preventDefault();
		if (groupBusy || !selectedVault) return;
		groupError = null;
		const cleanName = groupName.trim();
		if (cleanName === '') {
			groupError = 'Group name is required.';
			return;
		}
		const gen = contextGen;
		const vaultId = selectedVault.id;
		groupBusy = true;
		try {
			const created = await createGroup(vaultId, {
				name: cleanName,
				parent_id: groupParent === VAULT_PARENT ? undefined : groupParent
			});
			if (contextStale(gen, vaultId)) return;
			groupDialog = null;
			groupTarget = null;
			rootExpanded = true;
			if (created.parent_id) {
				expandedGroups = new Set([...expandedGroups, created.parent_id]);
			}
			onannounce(`Created group ${created.full_prefix}.`);
			await reloadGroups();
		} catch (error) {
			if (contextStale(gen, vaultId)) {
				if (isUnauthorizedError(error)) onunauthorized();
				else if (isLockedError(error)) onlocked();
				return;
			}
			failGroup(error);
		} finally {
			if (!contextStale(gen, vaultId)) groupBusy = false;
		}
	}

	async function handleSaveGroup(event: SubmitEvent) {
		event.preventDefault();
		if (groupBusy || !selectedVault || !groupTarget) return;
		groupError = null;
		const cleanName = groupName.trim();
		if (cleanName === '') {
			groupError = 'Group name is required.';
			return;
		}
		const gen = contextGen;
		const vaultId = selectedVault.id;
		const targetId = groupTarget.id;
		const expectedRowVersion = groupTarget.row_version;
		groupBusy = true;
		try {
			const nextParent = groupParent === VAULT_PARENT ? null : groupParent;
			await updateGroup(vaultId, targetId, {
				expected_row_version: expectedRowVersion,
				name: cleanName,
				slug: groupSlug.trim() === '' ? undefined : groupSlug.trim(),
				parent_id: nextParent
			});
			if (contextStale(gen, vaultId)) return;
			if (nextParent) {
				rootExpanded = true;
				expandedGroups = new Set([...expandedGroups, nextParent]);
			}
			groupDialog = null;
			groupTarget = null;
			onannounce(`Saved group ${cleanName}.`);
			await reloadGroups();
		} catch (error) {
			if (contextStale(gen, vaultId)) {
				if (isUnauthorizedError(error)) onunauthorized();
				else if (isLockedError(error)) onlocked();
				return;
			}
			failGroup(error);
		} finally {
			if (!contextStale(gen, vaultId)) groupBusy = false;
		}
	}

	async function handleDeleteGroup() {
		if (groupBusy || !selectedVault || !groupTarget) return;
		const targetId = groupTarget.id;
		const targetName = groupTarget.name;
		const gen = contextGen;
		const vaultId = selectedVault.id;
		const expectedRowVersion = groupTarget.row_version;
		groupBusy = true;
		groupError = null;
		try {
			await deleteGroup(vaultId, targetId, expectedRowVersion);
			if (contextStale(gen, vaultId)) return;
			groupDialog = null;
			groupTarget = null;
			if (selectedGroupId === targetId) selectedGroupId = null;
			onannounce(`Deleted group ${targetName}.`);
			await reloadGroups();
			await loadItems();
		} catch (error) {
			if (contextStale(gen, vaultId)) {
				if (isUnauthorizedError(error)) onunauthorized();
				else if (isLockedError(error)) onlocked();
				return;
			}
			failGroup(error);
		} finally {
			if (!contextStale(gen, vaultId)) groupBusy = false;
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
		const gen = contextGen;
		const vaultId = selectedVault.id;
		const parentId = group.parent_id ?? undefined;
		groupBusy = true;
		groupError = null;
		try {
			const reordered = await reorderGroups(vaultId, { ordered_ids: ordered }, parentId);
			if (contextStale(gen, vaultId)) return;
			groups = reordered;
		} catch (error) {
			if (contextStale(gen, vaultId)) {
				if (isUnauthorizedError(error)) onunauthorized();
				else if (isLockedError(error)) onlocked();
				return;
			}
			failGroup(error);
		} finally {
			if (!contextStale(gen, vaultId)) groupBusy = false;
		}
	}

	function switchDomain(next: Domain) {
		if (next === domain) return;
		// Unmount any open detail or form before changing domains so their
		// SecretBuffers are wiped immediately.
		formMode = 'closed';
		editDetail = null;
		selectedSecretId = null;
		domain = next;
	}

	function onDomainTab(value: string) {
		if (value === 'secrets' || value === 'certs' || value === 'keys') switchDomain(value);
	}

	function onViewTab(value: string) {
		if (value === 'tree' || value === 'flat') viewMode = value;
	}

	function openCreate() {
		editDetail = null;
		selectedSecretId = null;
		formMode = 'create';
	}

	function openEdit(detail: SecretDetailDto) {
		selectedSecretId = null;
		editDetail = detail;
		formMode = 'edit';
	}

	function closeDetail() {
		selectedSecretId = null;
	}

	function closeForm() {
		if (formBusy) return;
		formMode = 'closed';
		editDetail = null;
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

	function handleVaultSelect(vaultId: string) {
		if (!vaultId || vaultId === selectedVaultId) return;
		selectedSecretId = null;
		selectedGroupId = null;
		formMode = 'closed';
		editDetail = null;
		onselectvault(vaultId);
	}

	function selectVaultFromManagement(vaultId: string) {
		if (!workspaceAlive || locked) return;
		selectedSecretId = null;
		selectedGroupId = null;
		formMode = 'closed';
		editDetail = null;
		onselectvault(vaultId);
		managingVaults = false;
	}
</script>

{#snippet statusBadges(deletedAt: string | null, disabled: boolean)}
	{#if deletedAt || disabled}
		<div class="flex flex-wrap gap-1">
			{#if deletedAt}
				<Badge variant="destructive">Trashed</Badge>
			{/if}
			{#if disabled}
				<Badge variant="outline">Disabled</Badge>
			{/if}
		</div>
	{/if}
{/snippet}

{#snippet explorerHeader(showBreadcrumb: boolean)}
	{#if filterText.trim() !== ''}
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-sm font-medium">Matches across {selectedVault?.name ?? ''}</span>
			<span class="text-xs text-muted-foreground">
				{activeEntryCount}
				{activeEntryCount === 1 ? 'item' : 'items'}
			</span>
			<Button type="button" size="xs" variant="ghost" onclick={() => (filterText = '')}>
				Clear
			</Button>
		</div>
	{:else if showBreadcrumb}
		<nav class="flex flex-wrap items-center gap-1" aria-label="Breadcrumb">
			<button
				type="button"
				class="rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
				onclick={() => (selectedGroupId = null)}
			>
				{selectedVault?.name ?? ''}
			</button>
			{#each breadcrumbGroups as group (group.id)}
				<span class="text-sm text-muted-foreground" aria-hidden="true">/</span>
				<button
					type="button"
					class="rounded-sm text-left text-sm hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
					onclick={() => (selectedGroupId = group.id)}
				>
					{group.name}
				</button>
			{/each}
			<span class="ml-1 text-xs text-muted-foreground">
				{activeEntryCount}
				{activeEntryCount === 1 ? 'item' : 'items'}
			</span>
		</nav>
	{:else}
		<div class="flex flex-wrap items-center gap-2">
			<span class="text-sm font-medium">{selectedVault?.name ?? ''}</span>
			<span class="text-xs text-muted-foreground">
				{activeEntryCount}
				{activeEntryCount === 1 ? 'item' : 'items'}
			</span>
		</div>
	{/if}
{/snippet}

{#snippet folderActions(group: GroupDto)}
	<div data-folder-actions>
		<DropdownMenu.Root>
			<DropdownMenu.Trigger
				class="size-6 shrink-0 text-muted-foreground"
				aria-label={`Actions for ${group.name}`}
				onclick={(event: MouseEvent) => event.stopPropagation()}
				onkeydown={(event: KeyboardEvent) => event.stopPropagation()}
			>
				<Ellipsis class="size-3.5" aria-hidden="true" />
			</DropdownMenu.Trigger>
			<DropdownMenu.Content align="end">
				<DropdownMenu.Item onSelect={() => openCreateGroup(group.id)}>
					<FolderPlus aria-hidden="true" /> New subgroup
				</DropdownMenu.Item>
				<DropdownMenu.Item onSelect={() => openEditGroup(group)}>
					<Pencil aria-hidden="true" /> Edit group
				</DropdownMenu.Item>
				<DropdownMenu.Item
					disabled={groupBusy || !canMoveGroup(group, -1)}
					onSelect={() => void moveGroup(group, -1)}
				>
					<ArrowUp aria-hidden="true" /> Move up
				</DropdownMenu.Item>
				<DropdownMenu.Item
					disabled={groupBusy || !canMoveGroup(group, 1)}
					onSelect={() => void moveGroup(group, 1)}
				>
					<ArrowDown aria-hidden="true" /> Move down
				</DropdownMenu.Item>
				<DropdownMenu.Separator />
				<DropdownMenu.Item
					class="text-destructive data-[highlighted]:bg-destructive/10"
					onSelect={() => openDeleteGroup(group)}
				>
					<Trash2 aria-hidden="true" /> Delete group
				</DropdownMenu.Item>
			</DropdownMenu.Content>
		</DropdownMenu.Root>
	</div>
{/snippet}

{#snippet folderNodes(nodes: GroupTreeNode[], level: number)}
	{#each nodes as node (node.group_id ?? node.full_prefix)}
		{#if node.group_id}
			{@const group = groupById(node.group_id)}
			{#if group}
				{@const expanded = expandedGroups.has(group.id)}
				{@const hasChildren = rendersChildItems(node)}
				<div
					id={treeItemDomId(group.id)}
					role="treeitem"
					aria-level={level}
					aria-selected={selectedGroupId === group.id}
					aria-expanded={hasChildren ? expanded : undefined}
					tabindex={treeFocusId === group.id ? 0 : -1}
					class="min-w-0 outline-none focus-visible:[&>.folder-row]:ring-2 focus-visible:[&>.folder-row]:ring-ring"
					onclick={(event) => {
						const target = event.target as HTMLElement | null;
						if (target?.closest('[role="treeitem"]') !== event.currentTarget) return;
						selectFolder(group.id);
					}}
					onkeydown={(event) => {
						event.stopPropagation();
						onTreeKeydown(event, group.id);
					}}
				>
					<div
						class="folder-row flex min-w-0 items-center gap-1 rounded-md py-0.5 text-left text-sm hover:bg-muted/40"
						class:bg-muted={selectedGroupId === group.id}
						class:font-semibold={selectedGroupId === group.id}
						style={`padding-left: ${(level - 1) * 14 + 4}px`}
					>
						{#if hasChildren}
							<button
								type="button"
								tabindex={-1}
								aria-label={expanded ? `Collapse ${group.name}` : `Expand ${group.name}`}
								class="inline-flex size-5 shrink-0 items-center justify-center rounded hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
								onclick={(event) => {
									event.stopPropagation();
									expandedGroups = toggleGroup(expandedGroups, group.id);
									ensureTreeFocusVisible();
								}}
							>
								{#if expanded}
									<ChevronDown class="size-3.5" aria-hidden="true" />
								{:else}
									<ChevronRight class="size-3.5" aria-hidden="true" />
								{/if}
							</button>
						{:else}
							<span class="size-5 shrink-0" aria-hidden="true"></span>
						{/if}
						<Folder class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
						<span class="min-w-0 flex-1 truncate">{group.name}</span>
						<span class="shrink-0 text-xs font-normal text-muted-foreground">{node.count}</span>
						{@render folderActions(group)}
					</div>
					{#if expanded && hasChildren}
						<div role="group">
							{@render folderNodes(node.children, level + 1)}
						</div>
					{/if}
				</div>
			{:else}
				{@render folderNodes(node.children, level)}
			{/if}
		{:else}
			{@render folderNodes(node.children, level)}
		{/if}
	{/each}
{/snippet}

<section class="flex min-w-0 flex-col gap-3" aria-label="Vault workspace">
	{#if managingVaults}
		<VaultManagementView
			{vaults}
			{selectedVaultId}
			loading={loadingVaults}
			{locked}
			{isAdmin}
			onback={() => (managingVaults = false)}
			onselect={selectVaultFromManagement}
			oncreated={(vault: VaultDto) => {
				if (!workspaceAlive || locked) return;
				onselectvault(vault.id);
				onvaultschanged();
			}}
			onupdated={() => {
				if (!workspaceAlive || locked) return;
				onvaultschanged();
			}}
			ondeleted={(vaultId: string) => {
				if (!workspaceAlive || locked) return;
				if (selectedVaultId === vaultId) onselectvault(null);
				onvaultschanged();
			}}
			{onannounce}
			{onlocked}
			{onunauthorized}
		/>
	{:else}
		<Tabs.Root value={domain} onValueChange={onDomainTab} class="flex min-w-0 flex-col gap-3">
			<div class="flex flex-wrap items-center gap-2 border-b border-border pb-3">
				<div class="flex min-w-0 items-center gap-2">
					<Select.Root
						type="single"
						value={selectedVaultId ?? ''}
						onValueChange={handleVaultSelect}
						disabled={locked || loadingVaults || vaults.length === 0}
						items={vaultItems}
					>
						<Select.Trigger class="w-44 sm:w-56" aria-label="Active vault">
							<span class="truncate">{vaultSelectLabel}</span>
						</Select.Trigger>
						<Select.Content>
							{#each vaults as vault (vault.id)}
								<Select.Item value={vault.id} label={vault.name}>{vault.name}</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
					<Button type="button" size="sm" variant="outline" onclick={() => (managingVaults = true)}>
						Manage vaults
					</Button>
				</div>

				{#if selectedVault}
					<Tabs.List aria-label="Domain">
						<Tabs.Trigger value="secrets">Secrets</Tabs.Trigger>
						{#if certKeyEnabled}
							<Tabs.Trigger value="certs">Certs</Tabs.Trigger>
							<Tabs.Trigger value="keys">Keys</Tabs.Trigger>
						{/if}
					</Tabs.List>
				{/if}
			</div>

			{#if locked}
				<p class="text-sm text-muted-foreground">
					Unlock the server to browse vaults, reveal secrets, or create new items.
				</p>
			{:else if !selectedVault}
				<p class="text-sm text-muted-foreground">
					No vault selected. Use Manage vaults to choose or create one.
				</p>
			{:else}
				{#if itemsError}
					<p class="text-sm text-destructive" role="alert">{itemsError}</p>
				{/if}
				{#if templatesError}
					<p class="text-sm text-destructive" role="alert">{templatesError}</p>
				{/if}
				{#if groupError && groupDialog === null}
					<p class="text-sm text-destructive" role="alert">{groupError}</p>
				{/if}
				<Tabs.Content value="secrets" class="mt-0 flex min-w-0 flex-col gap-3">
					{#if selectedVault.encryption_mode === 'client_e2ee_double'}
						<p class="text-xs text-muted-foreground">
							Client E2EE vault: create items with the CLI or desktop app.
						</p>
					{/if}
					<Tabs.Root value={viewMode} onValueChange={onViewTab} class="flex min-w-0 flex-col gap-3">
						<div class="flex flex-wrap items-center gap-2">
							<Tabs.List aria-label="View mode">
								<Tabs.Trigger value="tree">Tree</Tabs.Trigger>
								<Tabs.Trigger value="flat">Flat K/V</Tabs.Trigger>
							</Tabs.List>
							<div class="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-2">
								<Input
									id="workspace-filter"
									aria-label="Filter items"
									bind:value={filterText}
									placeholder="Filter"
									class="h-8 w-40 sm:w-52"
								/>
								{#if viewMode === 'tree'}
									<div class="flex items-center gap-1.5">
										<Switch
											id="tree-all-folders"
											checked={treeSearchAllFolders}
											aria-label="All folders"
											onCheckedChange={(checked: boolean) => (treeSearchAllFolders = checked)}
										/>
										<Label
											for="tree-all-folders"
											class={treeSearchAllFolders
												? 'text-xs font-medium whitespace-nowrap text-foreground'
												: 'text-xs font-normal whitespace-nowrap'}
										>
											All folders
										</Label>
									</div>
									{#if treeSearchAllFolders}
										<Badge variant="secondary">All folders</Badge>
									{/if}
								{/if}
								<Popover.Root
									open={viewOptionsOpen}
									onOpenChange={(open: boolean) => (viewOptionsOpen = open)}
								>
									<Popover.Trigger
										aria-label="View options"
										class="inline-flex size-8 items-center justify-center rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-background text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									>
										<SlidersHorizontal class="size-4" aria-hidden="true" />
									</Popover.Trigger>
									<Popover.Content align="end" sideOffset={6} class="w-64 p-3">
										<div class="flex flex-col gap-3">
											<div class="flex items-center justify-between gap-3">
												<Label for="option-include-trashed" class="text-xs font-normal">
													Include trashed
												</Label>
												<Switch
													id="option-include-trashed"
													checked={includeDeleted}
													onCheckedChange={(checked: boolean) => {
														includeDeleted = checked;
														void loadItems();
													}}
												/>
											</div>
											<div class="flex items-center justify-between gap-3">
												<Label for="option-show-certs-keys" class="text-xs font-normal">
													Show Certs and Keys
												</Label>
												<Switch
													id="option-show-certs-keys"
													checked={certKeyEnabled}
													disabled={!oncertkeytoggle}
													onCheckedChange={(checked: boolean) => oncertkeytoggle?.(checked)}
												/>
											</div>
											<Separator />
											<Button
												type="button"
												size="sm"
												variant="outline"
												disabled={loadingItems}
												onclick={() => {
													viewOptionsOpen = false;
													void loadItems();
												}}
											>
												<RefreshCw class="size-3.5" aria-hidden="true" />
												Refresh
											</Button>
										</div>
									</Popover.Content>
								</Popover.Root>
								<Button
									type="button"
									size="sm"
									disabled={selectedVault.encryption_mode === 'client_e2ee_double'}
									onclick={openCreate}
								>
									<Plus class="size-4" aria-hidden="true" />
									New item
								</Button>
							</div>
						</div>
						<Tabs.Content value="tree" class="mt-0">
							{#if viewMode === 'tree'}
								<div class="grid min-w-0 gap-3 md:grid-cols-[260px_minmax(0,1fr)]">
									<aside
										class="flex min-w-0 flex-col gap-2 self-start rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card p-2"
									>
										<div
											class="flex items-center justify-between gap-2 border-b border-border pb-2"
										>
											<h3 class="text-sm font-semibold">Folders</h3>
											<Button
												type="button"
												size="icon-xs"
												variant="ghost"
												aria-label="New group"
												onclick={() => openCreateGroup(selectedGroupId)}
											>
												<Plus class="size-3.5" aria-hidden="true" />
											</Button>
										</div>
										<div
											class="flex max-h-[60vh] min-w-0 flex-col gap-0.5 overflow-y-auto py-1"
											role="tree"
											aria-label="Folders"
										>
											<div
												id={treeItemDomId(null)}
												role="treeitem"
												aria-level={1}
												aria-selected={selectedGroupId === null}
												aria-expanded={rootExpanded}
												tabindex={treeFocusId === null ? 0 : -1}
												class="min-w-0 outline-none focus-visible:[&>.folder-row]:ring-2 focus-visible:[&>.folder-row]:ring-ring"
												onclick={(event) => {
													const target = event.target as HTMLElement | null;
													if (target?.closest('[role="treeitem"]') !== event.currentTarget) return;
													selectFolder(null);
												}}
												onkeydown={(event) => {
													event.stopPropagation();
													onTreeKeydown(event, null);
												}}
											>
												<div
													class="folder-row flex items-center gap-1 rounded-md px-1 py-0.5 text-left text-sm hover:bg-muted/40"
													class:bg-muted={selectedGroupId === null}
													class:font-semibold={selectedGroupId === null}
												>
													<button
														type="button"
														tabindex={-1}
														aria-label={rootExpanded
															? `Collapse ${selectedVault.name}`
															: `Expand ${selectedVault.name}`}
														class="inline-flex size-5 shrink-0 items-center justify-center rounded hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
														onclick={(event) => {
															event.stopPropagation();
															rootExpanded = !rootExpanded;
															ensureTreeFocusVisible();
														}}
													>
														{#if rootExpanded}
															<ChevronDown class="size-3.5" aria-hidden="true" />
														{:else}
															<ChevronRight class="size-3.5" aria-hidden="true" />
														{/if}
													</button>
													{#if rootExpanded}
														<FolderOpen
															class="size-4 shrink-0 text-muted-foreground"
															aria-hidden="true"
														/>
													{:else}
														<Folder
															class="size-4 shrink-0 text-muted-foreground"
															aria-hidden="true"
														/>
													{/if}
													<span class="min-w-0 flex-1 truncate">{selectedVault.name}</span>
													<span class="shrink-0 text-xs font-normal text-muted-foreground">
														{rootCount}
													</span>
												</div>
												{#if rootExpanded}
													<div role="group">
														{@render folderNodes(groupTree, 2)}
													</div>
												{/if}
											</div>
										</div>
									</aside>

									<div class="flex min-w-0 flex-col gap-2">
										{@render explorerHeader(true)}
										{#if loadingItems}
											<p class="text-sm text-muted-foreground">Loading items…</p>
										{:else if treeSecrets.length === 0}
											<p class="text-sm text-muted-foreground">
												{filterText.trim() === ''
													? 'No items in this folder.'
													: treeSearchAllFolders
														? 'No matching items.'
														: 'No matching items in this folder.'}
											</p>
										{:else}
											<div
												class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
											>
												<Table.Root>
													<Table.Header>
														<Table.Row>
															<Table.Head>Name</Table.Head>
															<Table.Head>Type</Table.Head>
															<Table.Head>Metadata</Table.Head>
															<Table.Head>Status</Table.Head>
														</Table.Row>
													</Table.Header>
													<Table.Body>
														{#each treeSecrets as secret (secret.id)}
															<Table.Row>
																<Table.Cell>
																	<button
																		type="button"
																		class="rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
																		onclick={() => selectSecret(secret.id)}
																	>
																		{secret.leaf_key}
																	</button>
																	{#if filterText.trim() !== ''}
																		<span class="block font-mono text-[11px] text-muted-foreground">
																			{flatKeyForSecret(secret, groups)}
																		</span>
																	{/if}
																</Table.Cell>
																<Table.Cell class="text-xs text-muted-foreground">
																	{templateName(secret)}
																</Table.Cell>
																<Table.Cell class="max-w-72 text-xs text-muted-foreground">
																	{#if secret.username || secret.tags.length > 0}
																		<span class="break-all">
																			{[
																				secret.username ?? '',
																				...secret.tags.map((tag) => `${tag.key}=${tag.value}`)
																			]
																				.filter((part) => part !== '')
																				.join(' ')}
																		</span>
																	{:else}
																		<span aria-hidden="true">—</span>
																	{/if}
																</Table.Cell>
																<Table.Cell>
																	{@render statusBadges(secret.deleted_at, secret.disabled)}
																</Table.Cell>
															</Table.Row>
														{/each}
													</Table.Body>
												</Table.Root>
											</div>
										{/if}
									</div>
								</div>
							{/if}
						</Tabs.Content>
						<Tabs.Content value="flat" class="mt-0">
							{#if viewMode === 'flat'}
								<div class="flex min-w-0 flex-col gap-2">
									{@render explorerHeader(false)}
									{#if loadingItems}
										<p class="text-sm text-muted-foreground">Loading items…</p>
									{:else if flatRows.length === 0}
										<p class="text-sm text-muted-foreground">No matching items.</p>
									{:else}
										<div
											class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
										>
											<Table.Root>
												<Table.Header>
													<Table.Row>
														<Table.Head>Name</Table.Head>
														<Table.Head>Type</Table.Head>
														<Table.Head>Metadata</Table.Head>
														<Table.Head>Status</Table.Head>
													</Table.Row>
												</Table.Header>
												<Table.Body>
													{#each flatRows as row (row.secret_id)}
														<Table.Row>
															<Table.Cell>
																<button
																	type="button"
																	class="rounded-sm text-left hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
																	onclick={() => selectSecret(row.secret_id)}
																>
																	<code class="font-mono text-xs">{row.key}</code>
																</button>
															</Table.Cell>
															<Table.Cell class="text-xs text-muted-foreground">
																{templates.find(
																	(template) => template.secret_type === row.secret_type
																)?.display_name ?? humanize(row.secret_type)}
															</Table.Cell>
															<Table.Cell class="max-w-72 text-xs text-muted-foreground">
																{#if row.username || row.tags.length > 0}
																	<span class="break-all">
																		{[row.username ?? '', ...row.tags]
																			.filter((part) => part !== '')
																			.join(' ')}
																	</span>
																{:else}
																	<span aria-hidden="true">—</span>
																{/if}
															</Table.Cell>
															<Table.Cell>
																{@render statusBadges(row.deleted_at, row.disabled)}
															</Table.Cell>
														</Table.Row>
													{/each}
												</Table.Body>
											</Table.Root>
										</div>
									{/if}
								</div>
							{/if}
						</Tabs.Content>
					</Tabs.Root>
				</Tabs.Content>
				{#if certKeyEnabled}
					<Tabs.Content value="certs" class="mt-0">
						{#if domain === 'certs'}
							{#key `${selectedVault.id}:certs`}
								<CertsKeysPanel
									vaultId={selectedVault.id}
									domain="cert"
									{flavor}
									vaultEncryptionMode={selectedVault.encryption_mode}
									{mePrincipalId}
									{onannounce}
									{onlocked}
									{onunauthorized}
								/>
							{/key}
						{/if}
					</Tabs.Content>
					<Tabs.Content value="keys" class="mt-0">
						{#if domain === 'keys'}
							{#key `${selectedVault.id}:keys`}
								<CertsKeysPanel
									vaultId={selectedVault.id}
									domain="key"
									{flavor}
									vaultEncryptionMode={selectedVault.encryption_mode}
									{mePrincipalId}
									{onannounce}
									{onlocked}
									{onunauthorized}
								/>
							{/key}
						{/if}
					</Tabs.Content>
				{/if}
			{/if}
		</Tabs.Root>
	{/if}

	{#if groupDialog === 'create' || groupDialog === 'edit'}
		<Dialog.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeGroupDialog();
			}}
		>
			<Dialog.Content class="sm:max-w-md">
				<Dialog.Header>
					<Dialog.Title>{groupDialog === 'edit' ? 'Edit group' : 'New group'}</Dialog.Title>
					<Dialog.Description>
						{groupDialog === 'edit'
							? 'Update this folder.'
							: `Create a folder in ${selectedVault?.name ?? 'this vault'}.`}
					</Dialog.Description>
				</Dialog.Header>
				<form
					class="flex flex-col gap-4"
					onsubmit={(event) => {
						if (groupDialog === 'edit') void handleSaveGroup(event);
						else void handleCreateGroup(event);
					}}
				>
					<div class="flex flex-col gap-1.5">
						<Label for="group-name" class="text-xs">Name</Label>
						<Input
							id="group-name"
							bind:value={groupName}
							placeholder="api"
							disabled={groupBusy}
							required
						/>
					</div>
					{#if groupDialog === 'edit'}
						<div class="flex flex-col gap-1.5">
							<Label for="group-slug" class="text-xs">Slug</Label>
							<Input
								id="group-slug"
								bind:value={groupSlug}
								class="font-mono text-xs"
								disabled={groupBusy}
							/>
						</div>
					{/if}
					<div class="flex flex-col gap-1.5">
						<Label for="group-parent" class="text-xs">Parent</Label>
						<Select.Root
							type="single"
							value={groupParent}
							onValueChange={(value: string) => {
								if (value) groupParent = value;
							}}
							disabled={groupBusy}
						>
							<Select.Trigger id="group-parent" class="w-full">
								<span class="truncate">{parentLabel(groupParent)}</span>
							</Select.Trigger>
							<Select.Content>
								<Select.Item value={VAULT_PARENT} label={selectedVault?.name ?? 'Vault'}>
									{selectedVault?.name ?? 'Vault'}
								</Select.Item>
								{#each groups as candidate (candidate.id)}
									{#if groupDialog !== 'edit' || candidate.id !== groupTarget?.id}
										<Select.Item value={candidate.id} label={candidate.full_prefix}>
											{candidate.full_prefix}
										</Select.Item>
									{/if}
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					{#if groupError}
						<p class="text-sm text-destructive" role="alert">{groupError}</p>
					{/if}
					<Dialog.Footer>
						<Button type="button" variant="outline" disabled={groupBusy} onclick={closeGroupDialog}>
							Cancel
						</Button>
						<Button type="submit" disabled={groupBusy}>
							{groupBusy
								? groupDialog === 'edit'
									? 'Saving…'
									: 'Creating…'
								: groupDialog === 'edit'
									? 'Save group'
									: 'Create group'}
						</Button>
					</Dialog.Footer>
				</form>
			</Dialog.Content>
		</Dialog.Root>
	{/if}

	{#if groupDialog === 'delete' && groupTarget}
		<Dialog.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeGroupDialog();
			}}
		>
			<Dialog.Content class="sm:max-w-md">
				<Dialog.Header>
					<Dialog.Title>Delete group</Dialog.Title>
					<Dialog.Description>Delete “{groupTarget.name}”?</Dialog.Description>
				</Dialog.Header>
				{#if groupError}
					<p class="text-sm text-destructive" role="alert">{groupError}</p>
				{/if}
				<Dialog.Footer>
					<Button type="button" variant="outline" disabled={groupBusy} onclick={closeGroupDialog}>
						Cancel
					</Button>
					<Button
						type="button"
						variant="destructive"
						disabled={groupBusy}
						onclick={() => void handleDeleteGroup()}
					>
						{groupBusy ? 'Deleting…' : 'Delete group'}
					</Button>
				</Dialog.Footer>
			</Dialog.Content>
		</Dialog.Root>
	{/if}

	{#if selectedSecret && selectedVault}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeDetail();
			}}
		>
			<Sheet.Content side="right" class="sm:max-w-xl lg:max-w-2xl">
				<Sheet.Header class="sr-only">
					<Sheet.Title>{selectedSecret.leaf_key}</Sheet.Title>
				</Sheet.Header>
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
						onmutated={(message: string) => {
							onannounce(message);
							void loadItems();
						}}
						ondeleted={(message: string) => {
							onannounce(message);
							selectedSecretId = null;
							void loadItems();
						}}
						{onlocked}
						{onunauthorized}
					/>
				{/key}
			</Sheet.Content>
		</Sheet.Root>
	{/if}

	{#if formMode !== 'closed' && selectedVault}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open && !formBusy) closeForm();
			}}
		>
			<Sheet.Content
				side="right"
				class="sm:max-w-xl lg:max-w-2xl"
				onEscapeKeydown={(event: KeyboardEvent) => {
					if (formBusy) event.preventDefault();
				}}
				onInteractOutside={(event: PointerEvent) => {
					if (formBusy) event.preventDefault();
				}}
			>
				<Sheet.Header class="sr-only">
					<Sheet.Title>
						{formMode === 'edit' ? `Edit ${editDetail?.secret.leaf_key ?? 'item'}` : 'New item'}
					</Sheet.Title>
				</Sheet.Header>
				{#key formMode === 'edit' ? `edit-${editDetail?.secret.id}-${editDetail?.secret.row_version}` : `create-${selectedVault.id}-${viewMode}-${selectedGroupId ?? 'vault'}`}
					<SecretForm
						vaultId={selectedVault.id}
						vaultSlug={selectedVault.slug}
						vaultName={selectedVault.name}
						{viewMode}
						{groups}
						{groupTree}
						items={secretsAll}
						{templates}
						initialGroupId={selectedGroupId}
						editDetail={formMode === 'edit' ? editDetail : null}
						vaultEncryptionMode={selectedVault.encryption_mode}
						onclose={closeForm}
						onsaved={(saved: SecretSummaryDto, isNew: boolean) =>
							void handleSecretSaved(saved, isNew)}
						onbusy={(next: boolean) => (formBusy = next)}
						{onlocked}
						{onunauthorized}
					/>
				{/key}
			</Sheet.Content>
		</Sheet.Root>
	{/if}
</section>
