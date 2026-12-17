<script lang="ts">
	/**
	 * Vault workspace: a file-explorer style workspace with a top vault selector,
	 * a folder tree rooted at the active vault, a clean entry table, and
	 * right-side sheets for item details and forms.
	 */
	import {
		ArrowDown,
		ArrowUp,
		ChevronRight,
		CreditCard,
		Database,
		Ellipsis,
		Folder,
		FolderOpen,
		FolderPlus,
		Globe,
		KeyRound,
		Landmark,
		Pencil,
		Plus,
		RefreshCw,
		Server,
		Shield,
		SlidersHorizontal,
		Terminal,
		Trash2,
		Wifi
	} from '@lucide/svelte';
	import { onDestroy, tick, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Collapsible from '#lib/components/ui/collapsible/index.js';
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
		onvaultcreated: (vault: VaultDto) => void;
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
		onvaultcreated,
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
	let loadingTemplates = $state(false);
	let templateReq = 0;
	let createdVault = $state<VaultDto | null>(null);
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

	const selectedVault = $derived.by(() => {
		const listed = vaults.find((vault) => vault.id === selectedVaultId) ?? null;
		if (listed) return listed;
		return createdVault?.id === selectedVaultId ? createdVault : null;
	});
	const activeVaultId = $derived(selectedVault?.id ?? null);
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

	async function loadTemplates(bound?: { gen: number; vaultId: string }) {
		const req = ++templateReq;
		loadingTemplates = true;
		try {
			const loaded = await listTemplates();
			if (req !== templateReq) return;
			if (bound && loadIsStale(bound.gen, bound.vaultId)) return;
			if (locked) return;
			templates = loaded;
			templatesError = null;
		} catch (error) {
			if (req !== templateReq) return;
			if (bound && loadIsStale(bound.gen, bound.vaultId)) return;
			if (!fail(error)) {
				templatesError = 'Templates could not be loaded.';
			}
		} finally {
			if (req === templateReq) loadingTemplates = false;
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
			const templateTask =
				templates.length === 0 ? loadTemplates({ gen, vaultId }) : Promise.resolve();
			const [loadedGroups, loadedSecrets] = await Promise.all([
				listGroups(vaultId),
				listSecrets(vaultId, {
					include_deleted: includeDeleted || undefined
				}),
				templateTask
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
		} catch (error) {
			if (loadIsStale(gen, vaultId)) return;
			fail(error);
		} finally {
			if (!loadIsStale(gen, vaultId)) loadingItems = false;
		}
	}

	$effect(() => {
		const currentVault = activeVaultId;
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

	$effect(() => {
		if (locked || templates.length > 0) return;
		untrack(() => {
			void loadTemplates();
		});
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

	function setGroupExpanded(id: string, open: boolean) {
		const has = expandedGroups.has(id);
		if (open && !has) expandedGroups = new Set([...expandedGroups, id]);
		else if (!open && has) expandedGroups = toggleGroup(expandedGroups, id);
		ensureTreeFocusVisible();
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
		if (templates.length === 0 && !locked) void loadTemplates();
	}

	function acceptCreatedVault(vault: VaultDto) {
		createdVault = vault;
		onvaultcreated(vault);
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

{#snippet typeIcon(secretType: string)}
	{#if secretType === 'login'}
		<Globe class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'ssh'}
		<Terminal class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'database'}
		<Database class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'wifi'}
		<Wifi class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'credit_card'}
		<CreditCard class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'bank_account'}
		<Landmark class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'device'}
		<Server class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else if secretType === 'ssn'}
		<Shield class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{:else}
		<KeyRound class="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
	{/if}
{/snippet}

{#snippet folderNodes(nodes: GroupTreeNode[], level: number)}
	{#each nodes as node (node.group_id ?? node.full_prefix)}
		{#if node.group_id}
			{@const group = groupById(node.group_id)}
			{#if group}
				{@const expanded = expandedGroups.has(group.id)}
				{@const hasChildren = rendersChildItems(node)}
				{#if hasChildren}
					<Collapsible.Root
						open={expanded}
						onOpenChange={(open: boolean) => setGroupExpanded(group.id, open)}
					>
						<div
							id={treeItemDomId(group.id)}
							role="treeitem"
							aria-level={level}
							aria-selected={selectedGroupId === group.id}
							aria-expanded={expanded}
							tabindex={treeFocusId === group.id ? 0 : -1}
							class="min-w-0 outline-none focus-visible:[&>.folder-row]:ring-2 focus-visible:[&>.folder-row]:ring-ring"
							onclick={(event) => {
								const target = event.target as HTMLElement | null;
								if (target?.closest('[role="treeitem"]') !== event.currentTarget) return;
								if (target?.closest('button, [data-folder-actions]')) return;
								selectFolder(group.id);
							}}
							onkeydown={(event) => {
								event.stopPropagation();
								onTreeKeydown(event, group.id);
							}}
						>
							<div
								class="folder-row flex min-w-0 items-center gap-1 rounded-md py-0.5 pr-1 text-left text-sm hover:bg-muted/40"
								class:bg-muted={selectedGroupId === group.id}
								class:font-semibold={selectedGroupId === group.id}
							>
								<Collapsible.Trigger
									tabindex={-1}
									aria-label={expanded ? `Collapse ${group.name}` : `Expand ${group.name}`}
									class="inline-flex size-5 shrink-0 items-center justify-center rounded hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									onclick={(event: MouseEvent) => event.stopPropagation()}
									onkeydown={(event: KeyboardEvent) => event.stopPropagation()}
								>
									<ChevronRight
										class="size-3.5 transition-transform {expanded ? 'rotate-90' : ''}"
										aria-hidden="true"
									/>
								</Collapsible.Trigger>
								{#if expanded}
									<FolderOpen class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
								{:else}
									<Folder class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
								{/if}
								<button
									type="button"
									tabindex={-1}
									class="min-w-0 flex-1 truncate rounded-sm text-left focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									onclick={(event) => {
										event.stopPropagation();
										selectFolder(group.id);
									}}
								>
									{group.name}
								</button>
								<span class="shrink-0 text-xs font-normal text-muted-foreground">{node.count}</span>
								{@render folderActions(group)}
							</div>
						</div>
						<Collapsible.Content>
							<div class="ml-3 border-l border-border pl-2" role="group">
								{@render folderNodes(node.children, level + 1)}
							</div>
						</Collapsible.Content>
					</Collapsible.Root>
				{:else}
					<div
						id={treeItemDomId(group.id)}
						role="treeitem"
						aria-level={level}
						aria-selected={selectedGroupId === group.id}
						tabindex={treeFocusId === group.id ? 0 : -1}
						class="min-w-0 outline-none focus-visible:[&>.folder-row]:ring-2 focus-visible:[&>.folder-row]:ring-ring"
						onclick={(event) => {
							const target = event.target as HTMLElement | null;
							if (target?.closest('[role="treeitem"]') !== event.currentTarget) return;
							if (target?.closest('button, [data-folder-actions]')) return;
							selectFolder(group.id);
						}}
						onkeydown={(event) => {
							event.stopPropagation();
							onTreeKeydown(event, group.id);
						}}
					>
						<div
							class="folder-row flex min-w-0 items-center gap-1 rounded-md py-0.5 pr-1 text-left text-sm hover:bg-muted/40"
							class:bg-muted={selectedGroupId === group.id}
							class:font-semibold={selectedGroupId === group.id}
						>
							<span class="size-5 shrink-0" aria-hidden="true"></span>
							<Folder class="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
							<button
								type="button"
								tabindex={-1}
								class="min-w-0 flex-1 truncate rounded-sm text-left focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
								onclick={(event) => {
									event.stopPropagation();
									selectFolder(group.id);
								}}
							>
								{group.name}
							</button>
							<span class="shrink-0 text-xs font-normal text-muted-foreground">{node.count}</span>
							{@render folderActions(group)}
						</div>
					</div>
				{/if}
			{:else}
				{@render folderNodes(node.children, level)}
			{/if}
		{:else}
			{@render folderNodes(node.children, level)}
		{/if}
	{/each}
{/snippet}

{#snippet entryGrid(
	rows: {
		id: string;
		name: string;
		path: string | null;
		secretType: string;
		typeLabel: string;
		username: string | null;
		detail: string | null;
		tags: string;
		deletedAt: string | null;
		disabled: boolean;
		mono: boolean;
	}[]
)}
	<Table.Root containerClass="h-full overflow-auto">
		<Table.Header class="sticky top-0 z-10 bg-muted/40 [&_th]:bg-muted/40">
			<Table.Row>
				<Table.Head>Name</Table.Head>
				<Table.Head>Type</Table.Head>
				<Table.Head>Username / Details</Table.Head>
				<Table.Head>Tags</Table.Head>
				<Table.Head>Status</Table.Head>
			</Table.Row>
		</Table.Header>
		<Table.Body>
			{#each rows as row (row.id)}
				<Table.Row
					class={selectedSecretId === row.id ? 'cursor-pointer bg-accent/50' : 'cursor-pointer'}
					data-state={selectedSecretId === row.id ? 'selected' : undefined}
					onclick={(event: MouseEvent) => {
						const target = event.target as HTMLElement | null;
						if (target?.closest('button, a, input, textarea, select')) return;
						selectSecret(row.id);
					}}
					onkeydown={(event: KeyboardEvent) => {
						if (event.key !== 'Enter' && event.key !== ' ') return;
						const target = event.target as HTMLElement | null;
						if (target?.closest('button, a, input, textarea, select')) return;
						event.preventDefault();
						selectSecret(row.id);
					}}
				>
					<Table.Cell>
						<div class="flex min-w-0 items-center gap-2">
							{@render typeIcon(row.secretType)}
							<button
								type="button"
								class="min-w-0 truncate rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
								class:font-mono={row.mono}
								class:text-xs={row.mono}
								onclick={() => selectSecret(row.id)}
							>
								{row.name}
							</button>
						</div>
						{#if row.path}
							<span class="block pl-5 font-mono text-[11px] text-muted-foreground">{row.path}</span>
						{/if}
					</Table.Cell>
					<Table.Cell class="text-xs text-muted-foreground">
						{row.typeLabel}
					</Table.Cell>
					<Table.Cell class="max-w-72 text-xs text-muted-foreground">
						{#if row.username || row.detail}
							<span class="break-all">{row.username || row.detail}</span>
						{:else}
							<span aria-hidden="true">—</span>
						{/if}
					</Table.Cell>
					<Table.Cell class="max-w-56 text-xs text-muted-foreground">
						{#if row.tags !== ''}
							<span class="break-all">{row.tags}</span>
						{:else}
							<span aria-hidden="true">—</span>
						{/if}
					</Table.Cell>
					<Table.Cell>
						{@render statusBadges(row.deletedAt, row.disabled)}
					</Table.Cell>
				</Table.Row>
			{/each}
		</Table.Body>
	</Table.Root>
{/snippet}

{#snippet paneMessage(message: string, offerCreate: boolean)}
	<div class="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center">
		<p class="text-sm text-muted-foreground">{message}</p>
		{#if offerCreate && selectedVault && selectedVault.encryption_mode !== 'client_e2ee_double'}
			<Button type="button" size="sm" onclick={openCreate}>
				<Plus class="size-4" aria-hidden="true" />
				New item
			</Button>
		{/if}
	</div>
{/snippet}

<section class="flex min-h-0 min-w-0 flex-1 flex-col gap-3" aria-label="Vault workspace">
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
				acceptCreatedVault(vault);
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
		<Tabs.Root
			value={domain}
			onValueChange={onDomainTab}
			class="flex min-h-0 min-w-0 flex-1 flex-col gap-3"
		>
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
				<Tabs.Content value="secrets" class="mt-0 flex min-h-0 min-w-0 flex-1 flex-col gap-3">
					{#if selectedVault.encryption_mode === 'client_e2ee_double'}
						<p class="text-xs text-muted-foreground">
							Client E2EE vault: create items with the CLI or desktop app.
						</p>
					{/if}
					<Tabs.Root
						value={viewMode}
						onValueChange={onViewTab}
						class="flex min-h-0 min-w-0 flex-1 flex-col gap-3"
					>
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
						<Tabs.Content value="tree" class="mt-0 flex min-h-0 flex-1 flex-col">
							{#if viewMode === 'tree'}
								<div
									class="grid h-[calc(100dvh-15rem)] max-h-[80dvh] min-h-[420px] flex-1 grid-cols-1 overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card md:grid-cols-[260px_minmax(0,1fr)] lg:h-auto lg:max-h-none lg:min-h-[320px]"
								>
									<aside
										class="flex max-h-56 min-h-0 flex-col border-b border-border bg-muted/20 md:max-h-none md:border-r md:border-b-0"
									>
										<div
											class="flex shrink-0 items-center justify-between border-b border-border px-3 py-2"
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
										<div class="min-h-0 flex-1 overflow-auto p-2" role="tree" aria-label="Folders">
											<Collapsible.Root
												open={rootExpanded}
												onOpenChange={(open: boolean) => {
													rootExpanded = open;
													ensureTreeFocusVisible();
												}}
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
														if (target?.closest('[role="treeitem"]') !== event.currentTarget)
															return;
														if (target?.closest('button')) return;
														selectFolder(null);
													}}
													onkeydown={(event) => {
														event.stopPropagation();
														onTreeKeydown(event, null);
													}}
												>
													<div
														class="folder-row flex items-center gap-1 rounded-md py-0.5 pr-1 text-left text-sm hover:bg-muted/40"
														class:bg-muted={selectedGroupId === null}
														class:font-semibold={selectedGroupId === null}
													>
														<Collapsible.Trigger
															tabindex={-1}
															aria-label={rootExpanded
																? `Collapse ${selectedVault.name}`
																: `Expand ${selectedVault.name}`}
															class="inline-flex size-5 shrink-0 items-center justify-center rounded hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
															onclick={(event: MouseEvent) => event.stopPropagation()}
															onkeydown={(event: KeyboardEvent) => event.stopPropagation()}
														>
															<ChevronRight
																class="size-3.5 transition-transform {rootExpanded
																	? 'rotate-90'
																	: ''}"
																aria-hidden="true"
															/>
														</Collapsible.Trigger>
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
														<button
															type="button"
															tabindex={-1}
															class="min-w-0 flex-1 truncate rounded-sm text-left focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
															onclick={(event) => {
																event.stopPropagation();
																selectFolder(null);
															}}
														>
															{selectedVault.name}
														</button>
														<span class="shrink-0 text-xs font-normal text-muted-foreground">
															{rootCount}
														</span>
													</div>
												</div>
												<Collapsible.Content>
													<div class="ml-3 border-l border-border pl-2" role="group">
														{@render folderNodes(groupTree, 2)}
													</div>
												</Collapsible.Content>
											</Collapsible.Root>
										</div>
									</aside>

									<div class="flex min-h-0 flex-col bg-card">
										<div
											class="flex shrink-0 items-center justify-between gap-2 border-b border-border px-4 py-2"
										>
											<div class="min-w-0 flex-1">{@render explorerHeader(true)}</div>
										</div>
										<div class="flex min-h-0 flex-1 flex-col">
											{#if loadingItems}
												{@render paneMessage('Loading items…', false)}
											{:else if treeSecrets.length === 0}
												{@render paneMessage(
													filterText.trim() === ''
														? 'No items in this folder.'
														: treeSearchAllFolders
															? 'No matching items.'
															: 'No matching items in this folder.',
													filterText.trim() === ''
												)}
											{:else}
												{@render entryGrid(
													treeSecrets.map((secret) => ({
														id: secret.id,
														name: secret.leaf_key,
														path:
															filterText.trim() === '' ? null : flatKeyForSecret(secret, groups),
														secretType: secret.secret_type,
														typeLabel: templateName(secret),
														username: secret.username,
														detail: secret.url,
														tags: secret.tags.map((tag) => `${tag.key}=${tag.value}`).join(' '),
														deletedAt: secret.deleted_at,
														disabled: secret.disabled,
														mono: false
													}))
												)}
											{/if}
										</div>
									</div>
								</div>
							{/if}
						</Tabs.Content>
						<Tabs.Content value="flat" class="mt-0 flex min-h-0 flex-1 flex-col">
							{#if viewMode === 'flat'}
								<div
									class="flex h-[calc(100dvh-15rem)] max-h-[80dvh] min-h-[420px] flex-1 flex-col overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card lg:h-auto lg:max-h-none lg:min-h-[320px]"
								>
									<div
										class="flex shrink-0 items-center justify-between gap-2 border-b border-border px-4 py-2"
									>
										<div class="min-w-0 flex-1">{@render explorerHeader(false)}</div>
									</div>
									<div class="flex min-h-0 flex-1 flex-col">
										{#if loadingItems}
											{@render paneMessage('Loading items…', false)}
										{:else if flatRows.length === 0}
											{@render paneMessage('No matching items.', filterText.trim() === '')}
										{:else}
											{@render entryGrid(
												flatRows.map((row) => ({
													id: row.secret_id,
													name: row.key,
													path: null,
													secretType: row.secret_type,
													typeLabel:
														templates.find((template) => template.secret_type === row.secret_type)
															?.display_name ?? humanize(row.secret_type),
													username: row.username,
													detail: row.url_origin,
													tags: row.tags.join(' '),
													deletedAt: row.deleted_at,
													disabled: row.disabled,
													mono: true
												}))
											)}
										{/if}
									</div>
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
						{loadingTemplates}
						{templatesError}
						onretrytemplates={() => void loadTemplates()}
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
