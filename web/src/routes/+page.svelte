<script lang="ts">
	/**
	 * Vaelguard web app shell (Mark 2): session bootstrap, single-instance
	 * capabilities and flavor, Certs/Keys visibility preference, workspace
	 * navigation, lock/sign-out handling, and one-time member-link redemption
	 * from the URL fragment.
	 */
	import { describe, session, signOut, type Session } from '#lib/api';
	import AccessRolesPanel from '#lib/components/AccessRolesPanel.svelte';
	import ApiKeysPanel from '#lib/components/ApiKeysPanel.svelte';
	import AuditLogPanel from '#lib/components/AuditLogPanel.svelte';
	import CustomTemplatesPanel from '#lib/components/CustomTemplatesPanel.svelte';
	import GlobalSearchPanel from '#lib/components/GlobalSearchPanel.svelte';
	import JitPanel from '#lib/components/JitPanel.svelte';
	import PkiPanel from '#lib/components/PkiPanel.svelte';
	import PoliciesPanel from '#lib/components/PoliciesPanel.svelte';
	import RemoteStoresPanel from '#lib/components/RemoteStoresPanel.svelte';
	import SecuritySettingsPanel from '#lib/components/SecuritySettingsPanel.svelte';
	import HeaderBar from '#lib/components/HeaderBar.svelte';
	import SealBanner from '#lib/components/SealBanner.svelte';
	import SignedOut from '#lib/components/signed-out.svelte';
	import {
		Award,
		Database,
		FileKey,
		KeyRound,
		LayoutTemplate,
		ScrollText,
		Search,
		Shield,
		Timer,
		Users,
		Vault
	} from '@lucide/svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import { applyTheme, getStoredTheme, VAEL_THEMES, type ThemeId } from '#lib/theme';
	import VaultWorkspace from '#lib/components/VaultWorkspace.svelte';
	import { parseHealth, type Health } from '#lib/health';
	import { parseShareFragment } from '#lib/hierarchy';
	import { copySecretToClipboard, SecretBuffer } from '#lib/secret-buffer';
	import {
		certKeyUiEnabled,
		describeVaultError,
		getCapabilities,
		getMe,
		getSystemStatus,
		isLockedError,
		isUnauthorizedError,
		listVaults,
		lockSystem,
		redeemMemberShare,
		wipeRevealedMemberShare,
		type CapabilitiesDto,
		type MeResponseDto,
		type RevealedMemberShare,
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
		| 'templates'
		| 'policies'
		| 'pki'
		| 'jit'
		| 'api-keys'
		| 'access'
		| 'security'
		| 'audit';

	const CERT_KEY_UI_PREF = 'vaelguard.ui.cert_key_ui_enabled';

	let health = $state<Health>({ kind: 'down' });
	let phase = $state<'checking' | Session>('checking');
	let authFailure = $state<string | null>(null);

	let me = $state<MeResponseDto | null>(null);
	let userEmail = $state<string | null>(null);
	let capabilities = $state<CapabilitiesDto | null>(null);
	let certKeyEnabled = $state(false);
	let certKeyPrefLoaded = false;
	let systemStatus = $state<SystemStatusDto | null>(null);
	let vaults = $state<VaultDto[]>([]);
	let selectedVaultId = $state<string | null>(null);
	let searchEntry = $state<SearchHitDto | null>(null);
	let remoteEntry = $state<SearchHitDto | null>(null);
	let loadingVaults = $state(false);

	let activeTab = $state<WorkspaceTab>('vaults');
	let theme = $state<ThemeId>('fantasy-vault');
	let locking = $state(false);
	let signingOut = $state(false);
	let announcement = $state('');
	let workspaceError = $state<string | null>(null);

	// Member-link redemption state. The token lives only in a SecretBuffer
	// after the fragment is cleared from the URL; nothing redeems on its own.
	let shareToken = $state<SecretBuffer | null>(null);
	let shareRedeemSeq = 0;
	let vaultListGen = 0;
	let vaultListReqSeq = 0;
	let revealedShare = $state<RevealedMemberShare | null>(null);
	let shareBusy = $state(false);
	let shareError = $state<string | null>(null);

	const isLocked = $derived(systemStatus?.locked ?? false);
	const flavor = $derived(capabilities?.flavor ?? me?.flavor ?? null);
	const mePrincipalId = $derived(me?.principal_id ?? me?.user_id ?? null);

	const groups = $derived([
		{
			label: 'Vault',
			tabs: [
				{ id: 'vaults' as WorkspaceTab, label: 'Vaults & entries', icon: Vault },
				{ id: 'search' as WorkspaceTab, label: 'Search', icon: Search },
				{ id: 'remote' as WorkspaceTab, label: 'Remote stores', icon: Database },
				{ id: 'templates' as WorkspaceTab, label: 'Templates', icon: LayoutTemplate }
			]
		},
		{
			label: 'Access & issuing',
			tabs: [
				{ id: 'policies' as WorkspaceTab, label: 'Policies', icon: FileKey },
				{ id: 'pki' as WorkspaceTab, label: 'PKI', icon: Award },
				{ id: 'jit' as WorkspaceTab, label: 'JIT access', icon: Timer }
			]
		},
		{
			label: 'Administration',
			tabs: [
				{ id: 'api-keys' as WorkspaceTab, label: 'API keys', icon: KeyRound },
				...(flavor === 'user'
					? []
					: [{ id: 'access' as WorkspaceTab, label: 'Access & roles', icon: Users }]),
				{ id: 'security' as WorkspaceTab, label: 'Security', icon: Shield },
				{ id: 'audit' as WorkspaceTab, label: 'Audit log', icon: ScrollText }
			]
		}
	]);

	const activeTabLabel = $derived(
		groups.flatMap((group) => group.tabs).find((tab) => tab.id === activeTab)?.label ??
			'Vaults & entries'
	);

	$effect(() => {
		if (flavor === 'user' && activeTab === 'access') activeTab = 'vaults';
	});

	/** Server default for Certs/Keys visibility (`cert_key_ui_enabled`). */
	function serverCertKeyDefault(cap: CapabilitiesDto): boolean {
		const raw = cap as unknown as Record<string, unknown>;
		if (typeof raw.cert_key_ui_enabled === 'boolean') return raw.cert_key_ui_enabled;
		return certKeyUiEnabled(cap);
	}

	function applyCapabilities(cap: CapabilitiesDto | null) {
		capabilities = cap;
		if (certKeyPrefLoaded) return;
		certKeyPrefLoaded = true;
		let stored: string | null;
		try {
			stored = localStorage.getItem(CERT_KEY_UI_PREF);
		} catch {
			stored = null;
		}
		if (stored === 'true' || stored === 'false') {
			certKeyEnabled = stored === 'true';
		} else if (cap) {
			certKeyEnabled = serverCertKeyDefault(cap);
		} else {
			certKeyEnabled = flavor === 'business';
		}
	}

	function setCertKeyEnabled(enabled: boolean) {
		certKeyEnabled = enabled;
		try {
			localStorage.setItem(CERT_KEY_UI_PREF, enabled ? 'true' : 'false');
		} catch {
			// The preference applies for this session only.
		}
	}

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

	function wipeShare() {
		shareRedeemSeq++;
		shareToken?.wipe();
		shareToken = null;
		if (revealedShare) wipeRevealedMemberShare(revealedShare);
		revealedShare = null;
		shareError = null;
		shareBusy = false;
	}

	/** Drop vault material immediately. Does not wait for a status round-trip. */
	function markLockedLocal() {
		if (systemStatus) {
			systemStatus = { ...systemStatus, locked: true };
		} else {
			systemStatus = { locked: true, kek_id: null, db_mode: 'shared' };
		}
		wipeShare();
		wipeWorkflowSecrets();
		vaults = [];
		selectedVaultId = null;
		searchEntry = null;
		remoteEntry = null;
		loadingVaults = false;
		vaultListGen++;
	}

	/** Immediate authoritative lock wipe, then confirm status with the server. */
	function handleLocked() {
		markLockedLocal();
		void refreshSystemStatus();
	}

	function claimShareFragment() {
		const token = parseShareFragment(window.location.hash);
		if (token === null) return;
		wipeShare();
		shareToken = SecretBuffer.fromUtf8(token);
		window.history.replaceState(null, '', window.location.pathname + window.location.search);
		announce('A member link is ready. Open it when you are signed in as the recipient.');
	}

	async function redeemShare() {
		if (!shareToken || shareBusy) return;
		const pendingShareToken = shareToken;
		const submittedToken = pendingShareToken;
		const seq = ++shareRedeemSeq;
		shareBusy = true;
		shareError = null;
		try {
			const result = await redeemMemberShare(submittedToken);
			if (seq !== shareRedeemSeq || shareToken !== submittedToken || phase !== 'in') {
				wipeRevealedMemberShare(result);
				return;
			}
			revealedShare = result;
			submittedToken.wipe();
			shareToken = null;
			announce('Shared item opened.');
		} catch (error) {
			if (seq !== shareRedeemSeq || phase !== 'in') return;
			if (isUnauthorizedError(error)) {
				wipeShare();
				handleUnauthorized();
				return;
			}
			if (isLockedError(error)) {
				handleLocked();
				return;
			}
			shareError = describeVaultError(error);
		} finally {
			if (seq === shareRedeemSeq && phase === 'in') shareBusy = false;
		}
	}

	async function copyShareValue(label: string, value: SecretBuffer | string) {
		const ok = await copySecretToClipboard(value);
		announce(ok ? `Copied ${label}.` : 'Clipboard write was blocked or unavailable.');
	}

	function resetSignedInState() {
		wipeShare();
		me = null;
		userEmail = null;
		systemStatus = null;
		vaults = [];
		selectedVaultId = null;
		searchEntry = null;
		remoteEntry = null;
		workspaceError = null;
		activeTab = 'vaults';
	}

	function handleUnauthorized() {
		vaultListGen++;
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

	function acceptCreatedVault(vault: VaultDto) {
		if (phase !== 'in' || systemStatus?.locked) return;
		vaults = vaults.some((entry) => entry.id === vault.id)
			? vaults.map((entry) => (entry.id === vault.id ? vault : entry))
			: [...vaults, vault];
		if (selectedVaultId !== vault.id) wipeShare();
		searchEntry = null;
		selectedVaultId = vault.id;
		void loadVaultList();
	}

	async function loadVaultList() {
		const gen = vaultListGen;
		const req = ++vaultListReqSeq;
		const listIsCurrent = () => gen === vaultListGen && req === vaultListReqSeq && phase === 'in';
		if (phase !== 'in' || !systemStatus || systemStatus.locked) {
			if (listIsCurrent()) {
				vaults = [];
				if (selectedVaultId !== null) wipeShare();
				selectedVaultId = null;
			}
			return;
		}
		loadingVaults = true;
		workspaceError = null;
		try {
			const list = await listVaults();
			if (!listIsCurrent() || systemStatus?.locked) return;
			vaults = list;
			if (selectedVaultId === null || !list.some((v) => v.id === selectedVaultId)) {
				const nextId = list[0]?.id ?? null;
				if (selectedVaultId !== null && selectedVaultId !== nextId) wipeShare();
				selectedVaultId = nextId;
			}
		} catch (error) {
			if (!listIsCurrent()) return;
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			if (isLockedError(error)) {
				handleLocked();
				return;
			}
			workspaceError = describeVaultError(error);
		} finally {
			if (listIsCurrent()) loadingVaults = false;
		}
	}

	async function refreshSystemStatus() {
		const gen = vaultListGen;
		try {
			const status = await getSystemStatus();
			if (gen !== vaultListGen || phase !== 'in') return;
			systemStatus = status;
			if (status.locked) {
				markLockedLocal();
			} else {
				await loadVaultList();
			}
		} catch (error) {
			if (gen !== vaultListGen || phase !== 'in') return;
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			workspaceError = describeVaultError(error);
		}
	}

	async function bootstrapSignedInSession(signedInEmail?: string) {
		const gen = vaultListGen;
		workspaceError = null;
		if (signedInEmail) {
			userEmail = signedInEmail;
		}
		try {
			const [profile, status, caps] = await Promise.all([
				getMe(),
				getSystemStatus(),
				getCapabilities().catch(() => null)
			]);
			if (gen !== vaultListGen || phase !== 'in') return;
			me = profile;
			if (profile.email) userEmail = profile.email;
			systemStatus = status;
			applyCapabilities(caps);

			if (!status.locked) {
				await loadVaultList();
			} else {
				wipeShare();
				wipeWorkflowSecrets();
				vaults = [];
				selectedVaultId = null;
				vaultListGen++;
			}
		} catch (error) {
			if (gen !== vaultListGen || phase !== 'in') return;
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
		locking = true;
		workspaceError = null;
		markLockedLocal();
		try {
			const status = await lockSystem();
			if (phase !== 'in') return;
			systemStatus = status;
			markLockedLocal();
			announce('Vault locked.');
			void checkHealth();
		} catch (error) {
			if (phase !== 'in') return;
			if (isUnauthorizedError(error)) {
				handleUnauthorized();
				return;
			}
			workspaceError = describeVaultError(error);
			void refreshSystemStatus();
		} finally {
			locking = false;
		}
	}

	async function handleSignOut() {
		if (signingOut) return;
		vaultListGen++;
		wipeShare();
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
		window.addEventListener('hashchange', claimShareFragment);
		claimShareFragment();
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
			window.removeEventListener('hashchange', claimShareFragment);
			observer.disconnect();
			wipeShare();
			wipeWorkflowSecrets();
		};
	});
</script>

<svelte:head>
	<title>vaelguard</title>
</svelte:head>

<div class="min-h-screen bg-background text-foreground lg:flex lg:h-dvh lg:flex-col">
	<HeaderBar
		{health}
		{me}
		{userEmail}
		{systemStatus}
		{theme}
		{locking}
		{signingOut}
		{flavor}
		ontheme={setTheme}
		onsearch={openSearch}
		onlock={() => void handleLock()}
		onsignout={() => void handleSignOut()}
	/>

	<main inert={locking || signingOut} class="flex w-full min-w-0 flex-col lg:min-h-0 lg:flex-1">
		<div class="sr-only" aria-live="polite" role="status">{announcement}</div>

		{#if shareToken || revealedShare}
			<Dialog.Root
				open={true}
				onOpenChange={(open: boolean) => {
					if (!open) {
						wipeShare();
						announce('Shared item closed.');
					}
				}}
			>
				<Dialog.Content class="sm:max-w-lg">
					<Dialog.Header>
						<Dialog.Title>
							{revealedShare ? 'Shared item' : 'Someone shared an item with you'}
						</Dialog.Title>
						{#if revealedShare}
							<Dialog.Description>
								Closing this dialog wipes the shared data from the browser.
							</Dialog.Description>
						{:else if phase !== 'in'}
							<Dialog.Description>
								Sign in with the recipient account, then open the link.
							</Dialog.Description>
						{:else}
							<Dialog.Description>Open the member link to view the shared item.</Dialog.Description>
						{/if}
					</Dialog.Header>
					{#if revealedShare}
						<div class="flex flex-col gap-3">
							{#if revealedShare.value}
								<div class="flex flex-col gap-1.5">
									<span class="text-xs font-medium">Value</span>
									<pre
										class="max-h-48 overflow-auto rounded-md border border-border bg-background p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{revealedShare.value.toUtf8()}</pre>
									<div>
										<Button
											type="button"
											size="xs"
											variant="outline"
											onclick={() => void copyShareValue('value', revealedShare!.value!)}
										>
											Copy value
										</Button>
									</div>
								</div>
							{/if}
							{#each revealedShare.fields as field (field.name)}
								<div class="flex flex-col gap-1.5">
									<span class="text-xs font-medium">{field.label ?? field.name}</span>
									{#if field.value}
										<pre
											class="max-h-40 overflow-auto rounded-md border border-border bg-background p-2.5 font-mono text-xs break-words whitespace-pre-wrap">{field.value.toUtf8()}</pre>
										<div>
											<Button
												type="button"
												size="xs"
												variant="outline"
												onclick={() => void copyShareValue(field.name, field.value!)}
											>
												Copy {field.name}
											</Button>
										</div>
									{/if}
								</div>
							{/each}
							{#if revealedShare.leaf}
								<div class="flex flex-col gap-1.5">
									<span class="text-xs font-medium">Certificate</span>
									<pre
										class="max-h-48 overflow-auto rounded-md border border-border bg-background p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{revealedShare.leaf}</pre>
									<div>
										<Button
											type="button"
											size="xs"
											variant="outline"
											onclick={() => void copyShareValue('certificate', revealedShare!.leaf!)}
										>
											Copy certificate
										</Button>
									</div>
								</div>
							{/if}
							{#if revealedShare.public_blob}
								<div class="flex flex-col gap-1.5">
									<span class="text-xs font-medium">Public key</span>
									<pre
										class="max-h-40 overflow-auto rounded-md border border-border bg-background p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{revealedShare.public_blob}</pre>
									<div>
										<Button
											type="button"
											size="xs"
											variant="outline"
											onclick={() => void copyShareValue('public key', revealedShare!.public_blob!)}
										>
											Copy public key
										</Button>
									</div>
								</div>
							{/if}
							<Dialog.Footer>
								<Button
									type="button"
									size="sm"
									variant="outline"
									onclick={() => {
										wipeShare();
										announce('Shared item closed.');
									}}
								>
									Close and wipe
								</Button>
							</Dialog.Footer>
						</div>
					{:else}
						<div class="flex flex-col gap-3">
							{#if shareError}
								<p class="text-sm text-destructive" role="alert">{shareError}</p>
							{/if}
							<Dialog.Footer>
								<Button
									type="button"
									size="sm"
									variant="outline"
									onclick={() => {
										wipeShare();
										announce('Shared link discarded.');
									}}
								>
									Discard link
								</Button>
								<Button
									type="button"
									size="sm"
									disabled={shareBusy || phase !== 'in'}
									onclick={() => void redeemShare()}
								>
									{shareBusy ? 'Opening…' : 'Open link'}
								</Button>
							</Dialog.Footer>
						</div>
					{/if}
				</Dialog.Content>
			</Dialog.Root>
		{/if}

		{#if phase === 'checking'}
			<p class="p-6 text-sm text-muted-foreground">Checking session…</p>
		{:else if phase === 'out'}
			{#if authFailure !== null}
				<p class="mx-auto px-4 text-sm text-destructive" role="alert">{authFailure}</p>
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
					class="border-b border-destructive/40 px-4 py-2 text-sm text-destructive sm:px-6"
					role="alert"
				>
					{workspaceError}
				</p>
			{/if}

			{#if systemStatus?.locked && me}
				<SealBanner
					isAdmin={me.is_admin}
					{flavor}
					onunlocked={(status: SystemStatusDto) => {
						systemStatus = status;
						announce('Vault unlocked.');
						void checkHealth();
						void loadVaultList();
					}}
					onunauthorized={handleUnauthorized}
				/>
			{/if}

			<div class="flex min-w-0 flex-col lg:min-h-0 lg:flex-1 lg:flex-row">
				<div class="flex items-center gap-2 border-b border-border bg-card p-2 text-sm lg:hidden">
					<span>Section</span>
					<Select.Root
						type="single"
						value={activeTab}
						onValueChange={(value: string) => {
							if (value) activeTab = value as WorkspaceTab;
						}}
					>
						<Select.Trigger aria-label="Workspace section" class="min-w-0 flex-1">
							<span class="truncate">{activeTabLabel}</span>
						</Select.Trigger>
						<Select.Content>
							{#each groups as group (group.label)}
								<Select.Group>
									<Select.GroupHeading>{group.label}</Select.GroupHeading>
									{#each group.tabs as tab (tab.id)}
										<Select.Item value={tab.id} label={tab.label}>{tab.label}</Select.Item>
									{/each}
								</Select.Group>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
				<nav
					class="workspace-nav flex min-w-0 flex-nowrap overflow-x-auto border-b border-border bg-card lg:w-56 lg:shrink-0 lg:flex-col lg:overflow-x-visible lg:border-r lg:border-b-0 lg:py-4"
					aria-label="Workspace sections"
				>
					{#each groups as group (group.label)}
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
									onclick={() => (activeTab = tab.id)}
								>
									<tab.icon class="size-4" aria-hidden="true" />{tab.label}
								</button>
							{/each}
						</div>
					{/each}
				</nav>
				<div class="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto p-4 sm:p-6">
					{#if activeTab === 'vaults'}
						<VaultWorkspace
							initialSecretId={searchEntry?.secret_id ?? null}
							initialTrashed={false}
							{vaults}
							{selectedVaultId}
							{loadingVaults}
							locked={isLocked}
							isAdmin={me?.is_admin ?? false}
							{flavor}
							{certKeyEnabled}
							{mePrincipalId}
							oncertkeytoggle={setCertKeyEnabled}
							onselectvault={(id: string | null) => {
								wipeShare();
								searchEntry = null;
								selectedVaultId = id;
							}}
							onvaultcreated={acceptCreatedVault}
							onvaultschanged={() => void loadVaultList()}
							onannounce={announce}
							onlocked={handleLocked}
							onunauthorized={handleUnauthorized}
						/>
					{:else if activeTab === 'api-keys'}
						<ApiKeysPanel onannounce={announce} onunauthorized={handleUnauthorized} />
					{:else if activeTab === 'search'}
						<GlobalSearchPanel
							onvault={(hit: SearchHitDto) => {
								if (hit.vault_id) {
									if (hit.vault_id !== selectedVaultId) wipeShare();
									selectedVaultId = hit.vault_id;
									searchEntry = hit;
									activeTab = 'vaults';
								}
							}}
							onremote={(hit: SearchHitDto) => {
								remoteEntry = hit;
								activeTab = 'remote';
							}}
						/>
					{:else if activeTab === 'remote'}
						{#key remoteEntry?.key ?? 'remote-none'}
							<RemoteStoresPanel
								initialBackend=""
								initialPath={remoteEntry?.key ?? ''}
								initialKind={remoteEntry?.secret_type ?? 'secret'}
							/>
						{/key}
					{:else if activeTab === 'templates'}
						<CustomTemplatesPanel
							onannounce={announce}
							onlocked={handleLocked}
							onunauthorized={handleUnauthorized}
						/>
					{:else if activeTab === 'policies'}
						<PoliciesPanel />
					{:else if activeTab === 'pki'}
						<PkiPanel />
					{:else if activeTab === 'jit'}
						<JitPanel />
					{:else if activeTab === 'security'}
						<SecuritySettingsPanel
							{systemStatus}
							{capabilities}
							{flavor}
							{certKeyEnabled}
							oncertkeytoggle={setCertKeyEnabled}
						/>
					{:else if activeTab === 'access' && me && flavor !== 'user'}
						<AccessRolesPanel
							{me}
							{vaults}
							{selectedVaultId}
							locked={isLocked}
							{flavor}
							onannounce={announce}
							onlocked={handleLocked}
							onunauthorized={handleUnauthorized}
						/>
					{:else if activeTab === 'audit'}
						<AuditLogPanel
							isAdmin={me?.is_admin ?? false}
							{vaults}
							locked={isLocked}
							onlocked={handleLocked}
							onunauthorized={handleUnauthorized}
						/>
					{/if}
				</div>
			</div>
		{/if}
	</main>
</div>
