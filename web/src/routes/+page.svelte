<script lang="ts">
	/**
	 * Vaelguard Web UI MVP:
	 * - Top header bar (brand, lock status, identity/role badges, theme toggle, sign out)
	 * - Prominent Locked Banner / Unlock Card when server KEK is locked
	 * - Workspace tabs: Vaults & Entries, API Keys, Access & Roles, Audit Log
	 */
	import { describe, session, signOut, type Session } from '#lib/api';
	import AccessRolesPanel from '#lib/components/AccessRolesPanel.svelte';
	import ApiKeysPanel from '#lib/components/ApiKeysPanel.svelte';
	import AuditLogPanel from '#lib/components/AuditLogPanel.svelte';
	import GlobalSearchPanel from '#lib/components/GlobalSearchPanel.svelte';
	import PoliciesPanel from '#lib/components/PoliciesPanel.svelte';
	import RemoteStoresPanel from '#lib/components/RemoteStoresPanel.svelte';
	import PkiPanel from '#lib/components/PkiPanel.svelte';
	import JitPanel from '#lib/components/JitPanel.svelte';
	import SecuritySettingsPanel from '#lib/components/SecuritySettingsPanel.svelte';
	import HeaderBar from '#lib/components/HeaderBar.svelte';
	import SealBanner from '#lib/components/SealBanner.svelte';
	import SignedOut from '#lib/components/signed-out.svelte';
	import {
		Vault,
		Search,
		Database,
		FileKey,
		Award,
		Timer,
		KeyRound,
		Users,
		Shield,
		ScrollText
	} from '@lucide/svelte';
	import { applyTheme, getStoredTheme, VAEL_THEMES, type ThemeId } from '#lib/theme';
	import VaultWorkspace from '#lib/components/VaultWorkspace.svelte';
	import { parseHealth, type Health } from '#lib/health';
	import {
		describeVaultError,
		getMe,
		getSystemStatus,
		isLockedError,
		isUnauthorizedError,
		listMembers,
		listVaults,
		lockSystem,
		type MeResponseDto,
		type SearchHitDto,
		type SystemStatusDto,
		type VaultDto
	} from '#lib/vault-api';
	import { onMount } from 'svelte';
	import { wipeWorkflowSecrets } from '#lib/workflow-secrets';

	type WorkspaceTab =
		| 'vaults'
		| 'search'
		| 'remote'
		| 'policies'
		| 'pki'
		| 'jit'
		| 'api-keys'
		| 'access'
		| 'security'
		| 'audit';

	const GROUPS = [
		{
			label: 'Vault',
			tabs: [
				{ id: 'vaults', label: 'Vaults & Entries', icon: Vault },
				{ id: 'search', label: 'Search', icon: Search },
				{ id: 'remote', label: 'Remote Stores', icon: Database }
			]
		},
		{
			label: 'Access & Issuing',
			tabs: [
				{ id: 'policies', label: 'Policies', icon: FileKey },
				{ id: 'pki', label: 'PKI', icon: Award },
				{ id: 'jit', label: 'JIT Access', icon: Timer }
			]
		},
		{
			label: 'Administration',
			tabs: [
				{ id: 'api-keys', label: 'API Keys', icon: KeyRound },
				{ id: 'access', label: 'Access/Roles', icon: Users },
				{ id: 'security', label: 'Security', icon: Shield },
				{ id: 'audit', label: 'Audit', icon: ScrollText }
			]
		}
	];

	let health = $state<Health>({ kind: 'down' });
	let phase = $state<'checking' | Session>('checking');
	let authFailure = $state<string | null>(null);

	let me = $state<MeResponseDto | null>(null);
	let userEmail = $state<string | null>(null);
	let systemStatus = $state<SystemStatusDto | null>(null);
	let vaults = $state<VaultDto[]>([]);
	let selectedVaultId = $state<string | null>(null);
	let searchEntry = $state<SearchHitDto | null>(null);
	let remoteHit = $state<SearchHitDto | null>(null);
	let loadingVaults = $state(false);

	let activeTab = $state<WorkspaceTab>('vaults');
	let theme = $state<ThemeId>('fantasy-vault');
	let locking = $state(false);
	let signingOut = $state(false);
	let announcement = $state('');
	let workspaceError = $state<string | null>(null);

	const isLocked = $derived(systemStatus?.locked ?? false);

	function setTheme(next: ThemeId) {
		theme = next;
		applyTheme(next);
	}

	function openSearch() {
		activeTab = 'search';
		queueMicrotask(() =>
			document
				.querySelector<HTMLInputElement>('[aria-label="Search all vaults and remote stores"]')
				?.focus()
		);
	}

	function announce(message: string) {
		announcement = '';
		queueMicrotask(() => {
			announcement = message;
		});
	}

	function resetSignedInState() {
		me = null;
		userEmail = null;
		systemStatus = null;
		vaults = [];
		selectedVaultId = null;
		workspaceError = null;
		activeTab = 'vaults';
	}

	function handleUnauthorized() {
		resetSignedInState();
		phase = 'out';
		authFailure = 'Your session expired. Sign in again to continue.';
	}

	async function checkHealth() {
		try {
			const response = await fetch('/health', {
				headers: { accept: 'application/json' },
				redirect: 'error',
				signal: AbortSignal.timeout(1500)
			});
			health = response.ok ? parseHealth(await response.json()) : { kind: 'mismatch' };
		} catch {
			health = { kind: 'down' };
		}
	}

	async function loadVaultList() {
		if (!systemStatus || systemStatus.locked) {
			vaults = [];
			selectedVaultId = null;
			return;
		}
		loadingVaults = true;
		workspaceError = null;
		try {
			const list = await listVaults();
			vaults = list;
			if (selectedVaultId === null || !list.some((v) => v.id === selectedVaultId)) {
				selectedVaultId = list[0]?.id ?? null;
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			if (isLockedError(error)) {
				await refreshSystemStatus();
				return;
			}
			workspaceError = describeVaultError(error);
		} finally {
			loadingVaults = false;
		}
	}

	async function refreshSystemStatus() {
		try {
			systemStatus = await getSystemStatus();
			if (systemStatus.locked) {
				wipeWorkflowSecrets();
				vaults = [];
				selectedVaultId = null;
			} else {
				await loadVaultList();
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			workspaceError = describeVaultError(error);
		}
	}

	async function bootstrapSignedInSession(signedInEmail?: string) {
		workspaceError = null;
		if (signedInEmail) {
			userEmail = signedInEmail;
		}
		try {
			const [profile, status] = await Promise.all([getMe(), getSystemStatus()]);
			me = profile;
			if (profile.email) userEmail = profile.email;
			systemStatus = status;

			if (profile.is_admin && profile.auth_source !== 'vaelspire') {
				try {
					const members = await listMembers();
					const found = members.find((m) => m.user_id === profile.user_id);
					if (found) userEmail = found.email;
				} catch {
					// Non-fatal: header gracefully falls back to short user_id.
				}
			}

			if (!status.locked) {
				await loadVaultList();
			} else {
				vaults = [];
				selectedVaultId = null;
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			workspaceError = describeVaultError(error);
		}
	}

	async function checkSession() {
		try {
			const s = await session();
			phase = s;
			authFailure = null;
			if (s === 'in') {
				await bootstrapSignedInSession();
			}
		} catch (error) {
			phase = 'out';
			authFailure = describe(error);
		}
	}

	async function handleLock() {
		if (locking) return;
		wipeWorkflowSecrets();
		locking = true;
		workspaceError = null;
		try {
			systemStatus = await lockSystem();
			wipeWorkflowSecrets();
			vaults = [];
			selectedVaultId = null;
			announce('Vault locked. Server KEK wiped from memory.');
			void checkHealth();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			workspaceError = describeVaultError(error);
		} finally {
			locking = false;
		}
	}

	async function handleSignOut() {
		if (signingOut) return;
		wipeWorkflowSecrets();
		signingOut = true;
		try {
			await signOut();
		} catch {
			// Clear client session view even if server already expired it.
		} finally {
			resetSignedInState();
			phase = 'out';
			signingOut = false;
			announce('Signed out.');
		}
	}

	onMount(() => {
		const shortcut = (event: KeyboardEvent) => {
			if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
				event.preventDefault();
				if (phase === 'in') openSearch();
			}
		};
		window.addEventListener('keydown', shortcut);
		setTheme(getStoredTheme());
		const observer = new MutationObserver(() => {
			const current = VAEL_THEMES.find(
				(entry) => entry.id === document.documentElement.dataset.vaelTheme
			);
			if (current) theme = current.id;
		});
		observer.observe(document.documentElement, {
			attributes: true,
			attributeFilter: ['data-vael-theme']
		});
		void checkHealth();
		void checkSession();
		return () => {
			window.removeEventListener('keydown', shortcut);
			observer.disconnect();
		};
	});
</script>

<svelte:head>
	<title>vaelguard</title>
</svelte:head>

<div class="min-h-screen bg-background text-foreground">
	<HeaderBar
		{health}
		{me}
		{userEmail}
		{systemStatus}
		{theme}
		{locking}
		{signingOut}
		ontheme={setTheme}
		onsearch={openSearch}
		onlock={() => void handleLock()}
		onsignout={() => void handleSignOut()}
	/>

	<main inert={locking || signingOut} class="flex w-full min-w-0 flex-col">
		<div class="sr-only" aria-live="polite" role="status">{announcement}</div>

		{#if phase === 'checking'}
			<p class="p-6 text-sm text-muted-foreground">Checking session…</p>
		{:else if phase === 'out'}
			{#if authFailure !== null}
				<p class="mx-auto text-sm text-destructive" role="alert">{authFailure}</p>
			{/if}
			<SignedOut
				onauthenticated={(signedInEmail: string) => {
					phase = 'in';
					authFailure = null;
					void bootstrapSignedInSession(signedInEmail);
					void checkHealth();
				}}
			/>
		{:else}
			{#if workspaceError}
				<p
					class="rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive"
					role="alert"
				>
					{workspaceError}
				</p>
			{/if}

			{#if systemStatus?.locked && me}
				<SealBanner
					isAdmin={me.is_admin}
					onunlocked={(status: SystemStatusDto) => {
						systemStatus = status;
						announce('Vault unlocked.');
						void checkHealth();
						void loadVaultList();
					}}
					onunauthorized={handleUnauthorized}
				/>
			{/if}

			<div class="flex min-w-0 flex-col lg:min-h-[calc(100vh-4rem)] lg:flex-row">
				<label class="flex items-center gap-2 border-b border-border bg-card p-2 text-sm lg:hidden">
					<span>Section</span>
					<select
						aria-label="Workspace section"
						bind:value={activeTab}
						class="min-w-0 flex-1 rounded border border-border bg-background px-2 py-1"
					>
						{#each GROUPS as group (group.label)}
							{#each group.tabs as tab (tab.id)}<option value={tab.id}>{tab.label}</option>{/each}
						{/each}
					</select>
				</label>
				<nav
					class="workspace-nav flex min-w-0 flex-nowrap overflow-x-auto border-b border-border bg-card lg:w-56 lg:shrink-0 lg:flex-col lg:overflow-x-visible lg:border-r lg:border-b-0 lg:py-4"
					aria-label="Workspace sections"
				>
					{#each GROUPS as group (group.label)}
						<div class="flex shrink-0 lg:flex-col lg:pb-4">
							<p class="hidden px-4 py-2 text-xs font-semibold text-muted-foreground lg:block">
								{group.label}
							</p>
							{#each group.tabs as tab (tab.id)}
								<button
									type="button"
									class="flex shrink-0 items-center gap-2 border-b-2 border-transparent px-4 py-3 text-sm whitespace-nowrap text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-ring lg:border-b-0 lg:border-l-2 lg:py-2.5"
									class:bg-accent={activeTab === tab.id}
									class:text-foreground={activeTab === tab.id}
									class:font-medium={activeTab === tab.id}
									class:border-primary={activeTab === tab.id}
									aria-current={activeTab === tab.id ? 'page' : undefined}
									onclick={() => (activeTab = tab.id as WorkspaceTab)}
								>
									<tab.icon class="size-4" aria-hidden="true" />{tab.label}
								</button>
							{/each}
						</div>
					{/each}
				</nav>
				<div class="min-w-0 flex-1 p-4 sm:p-6">
					{#if activeTab === 'vaults'}
						<VaultWorkspace
							initialSecretId={searchEntry?.source_id === selectedVaultId ? searchEntry.id : null}
							initialTrashed={searchEntry?.status === 'trashed'}
							{vaults}
							{selectedVaultId}
							{loadingVaults}
							locked={isLocked}
							isAdmin={me?.is_admin ?? false}
							onselectvault={(id: string | null) => {
								searchEntry = null;
								selectedVaultId = id;
							}}
							onvaultschanged={() => void loadVaultList()}
							onannounce={announce}
							onlocked={() => void refreshSystemStatus()}
							onunauthorized={handleUnauthorized}
						/>
					{:else if activeTab === 'api-keys'}
						<ApiKeysPanel onannounce={announce} onunauthorized={handleUnauthorized} />
					{:else if activeTab === 'search'}
						<GlobalSearchPanel
							onvault={(hit: SearchHitDto) => {
								const vault = vaults.find(
									(item) => item.id === hit.source_id || item.slug === hit.source_name
								);
								if (vault) {
									selectedVaultId = vault.id;
									searchEntry = hit;
									activeTab = 'vaults';
								}
							}}
							onremote={(hit: SearchHitDto) => {
								remoteHit = hit;
								activeTab = 'remote';
							}}
						/>
					{:else if activeTab === 'remote'}
						<RemoteStoresPanel
							initialBackend={remoteHit?.source_name ?? ''}
							initialPath={remoteHit?.path ?? ''}
							initialKind={remoteHit?.kind ?? 'secret'}
						/>
					{:else if activeTab === 'policies'}
						<PoliciesPanel />
					{:else if activeTab === 'pki'}
						<PkiPanel />
					{:else if activeTab === 'jit'}
						<JitPanel />
					{:else if activeTab === 'security'}
						<SecuritySettingsPanel {systemStatus} />
					{:else if activeTab === 'access' && me}
						<AccessRolesPanel
							{me}
							{vaults}
							{selectedVaultId}
							locked={isLocked}
							onannounce={announce}
							onlocked={() => void refreshSystemStatus()}
							onunauthorized={handleUnauthorized}
						/>
					{:else if activeTab === 'audit'}
						<AuditLogPanel
							isAdmin={me?.is_admin ?? false}
							{vaults}
							locked={isLocked}
							onlocked={() => void refreshSystemStatus()}
							onunauthorized={handleUnauthorized}
						/>
					{/if}
				</div>
			</div>
		{/if}
	</main>
</div>
