<script lang="ts">
	/**
	 * Vault list sidebar: select a vault, create or delete vaults, and the
	 * Certs/Keys navigation visibility toggle (a non-secret UI preference).
	 */
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import {
		createVault,
		deleteVault,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		type EncryptionMode,
		type InstanceFlavor,
		type VaultDto,
		type VaultKind
	} from '#lib/vault-api';

	type Props = {
		vaults: VaultDto[];
		selectedVaultId: string | null;
		loading: boolean;
		locked: boolean;
		isAdmin: boolean;
		flavor?: InstanceFlavor | null;
		certKeyEnabled?: boolean;
		oncertkeytoggle?: (enabled: boolean) => void;
		onselect: (vault: VaultDto) => void;
		oncreated: (vault: VaultDto) => void;
		ondeleted: (vaultId: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaults,
		selectedVaultId,
		loading,
		locked,
		isAdmin,
		flavor = null,
		certKeyEnabled = false,
		oncertkeytoggle,
		onselect,
		oncreated,
		ondeleted,
		onlocked,
		onunauthorized
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-background px-2 text-sm focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	let showCreate = $state(false);
	let slug = $state('');
	let name = $state('');
	let description = $state('');
	let vaultKind = $state<VaultKind>('personal');
	let encryptionMode = $state<EncryptionMode>('server_sealed');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);

	function fail(error: unknown) {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return;
		}
		if (isLockedError(error)) {
			onlocked();
			return;
		}
		errorMsg = describeVaultError(error);
	}

	function autoSlug(rawName: string): string {
		return rawName
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, '-')
			.replace(/^-+|-+$/g, '')
			.slice(0, 64);
	}

	function handleNameInput() {
		if (slug === '' || slug === autoSlug(name.slice(0, -1))) {
			slug = autoSlug(name);
		}
	}

	async function handleCreate(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;

		const cleanSlug = slug.trim().toLowerCase();
		const cleanName = name.trim();
		if (!/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(cleanSlug)) {
			errorMsg =
				'Slug must be 1–64 lowercase letters, digits, or hyphens (no leading or trailing hyphen).';
			return;
		}
		if (cleanName === '' || cleanName.length > 128) {
			errorMsg = 'Name is required (1–128 characters).';
			return;
		}
		if (encryptionMode === 'client_e2ee_double') {
			errorMsg =
				'Client E2EE vaults require client-generated key slots; use the CLI or desktop app, or create a server-sealed vault here.';
			return;
		}

		busy = true;
		try {
			const created = await createVault({
				slug: cleanSlug,
				name: cleanName,
				description: description.trim() === '' ? undefined : description.trim(),
				vault_kind: isAdmin ? vaultKind : 'personal',
				encryption_mode: encryptionMode,
				initial_slots: []
			});
			slug = '';
			name = '';
			description = '';
			showCreate = false;
			oncreated(created);
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleDelete(vault: VaultDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteVault(vault.id, vault.row_version);
			confirmDeleteId = null;
			ondeleted(vault.id);
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}
</script>

<aside class="flex min-w-0 flex-col gap-3" aria-label="Vaults">
	<div class="flex items-center justify-between gap-2">
		<h2 class="text-sm font-semibold">Vaults</h2>
		<Button
			type="button"
			size="xs"
			variant={showCreate ? 'secondary' : 'outline'}
			disabled={locked}
			onclick={() => {
				showCreate = !showCreate;
				errorMsg = null;
			}}
		>
			{showCreate ? 'Close' : 'New vault'}
		</Button>
	</div>

	{#if oncertkeytoggle}
		<label class="flex items-center gap-2 text-sm">
			<input
				type="checkbox"
				checked={certKeyEnabled}
				onchange={(event) => oncertkeytoggle?.(event.currentTarget.checked)}
			/>
			Show Certs and Keys
		</label>
		{#if flavor === 'business'}
			<p class="text-xs text-muted-foreground">
				Shown by default for business instances. You can hide them here.
			</p>
		{/if}
	{/if}

	{#if showCreate}
		<form class="flex flex-col gap-2.5 border-t border-border pt-3" onsubmit={handleCreate}>
			<div class="flex flex-col gap-1">
				<label for="new-vault-name" class="text-xs font-medium">Vault name</label>
				<Input
					id="new-vault-name"
					bind:value={name}
					oninput={handleNameInput}
					placeholder="Production Ops"
					disabled={busy}
				/>
			</div>
			<div class="flex flex-col gap-1">
				<label for="new-vault-slug" class="text-xs font-medium">Slug</label>
				<Input
					id="new-vault-slug"
					bind:value={slug}
					class="font-mono text-xs"
					placeholder="production-ops"
					disabled={busy}
				/>
			</div>
			<div class="flex flex-col gap-1">
				<label for="new-vault-desc" class="text-xs font-medium">Description (optional)</label>
				<Input
					id="new-vault-desc"
					bind:value={description}
					placeholder="Shared server secrets"
					disabled={busy}
				/>
			</div>
			<div class="grid grid-cols-2 gap-2">
				<div class="flex min-w-0 flex-col gap-1">
					<label for="new-vault-kind" class="text-xs font-medium">Kind</label>
					<select id="new-vault-kind" class={selectClass} bind:value={vaultKind} disabled={busy}>
						<option value="personal">Personal</option>
						{#if isAdmin}
							<option value="shared">Shared</option>
							<option value="service">Service</option>
						{/if}
					</select>
				</div>
				<div class="flex min-w-0 flex-col gap-1">
					<label for="new-vault-mode" class="text-xs font-medium">Encryption</label>
					<select
						id="new-vault-mode"
						class={selectClass}
						bind:value={encryptionMode}
						disabled={busy}
					>
						<option value="server_sealed">Server-sealed</option>
						<option value="client_e2ee_double">Client E2EE</option>
					</select>
				</div>
			</div>
			<Button type="submit" size="sm" disabled={busy}>
				{busy ? 'Creating…' : 'Create vault'}
			</Button>
		</form>
	{/if}

	{#if errorMsg}
		<p class="text-xs text-destructive" role="alert">{errorMsg}</p>
	{/if}

	{#if locked}
		<p class="text-xs text-muted-foreground">Unlock the server to list vaults.</p>
	{:else if loading}
		<p class="text-xs text-muted-foreground">Loading vaults…</p>
	{:else if vaults.length === 0}
		<p class="text-xs text-muted-foreground">No vaults yet. Create one above.</p>
	{:else}
		<ul class="flex flex-col divide-y divide-border">
			{#each vaults as vault (vault.id)}
				{@const selected = vault.id === selectedVaultId}
				<li class="py-1">
					<button
						type="button"
						aria-pressed={selected}
						aria-current={selected ? 'true' : undefined}
						class="flex w-full min-w-0 flex-col gap-0.5 rounded-md px-2 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
						class:bg-muted={selected}
						onclick={() => {
							confirmDeleteId = null;
							onselect(vault);
						}}
					>
						<span class="truncate text-sm font-medium">{vault.name}</span>
						<span class="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
							<code class="font-mono">{vault.slug}</code>
							<span>·</span>
							<span>
								{vault.vault_kind === 'shared'
									? 'Shared'
									: vault.vault_kind === 'service'
										? 'Service'
										: 'Personal'}
							</span>
							<span>·</span>
							<span>
								{vault.encryption_mode === 'server_sealed' ? 'Server-sealed' : 'Client E2EE'}
							</span>
						</span>
					</button>
					{#if selected}
						<div class="flex items-center justify-between px-2 py-1">
							<span class="text-[11px] text-muted-foreground">seq {vault.sync_seq}</span>
							{#if confirmDeleteId === vault.id}
								<div class="flex items-center gap-1">
									<Button
										type="button"
										size="xs"
										variant="destructive"
										disabled={busy}
										onclick={() => void handleDelete(vault)}
									>
										Confirm delete
									</Button>
									<Button
										type="button"
										size="xs"
										variant="ghost"
										disabled={busy}
										onclick={() => (confirmDeleteId = null)}
									>
										Cancel
									</Button>
								</div>
							{:else}
								<Button
									type="button"
									size="xs"
									variant="ghost"
									class="text-destructive"
									disabled={busy}
									onclick={() => (confirmDeleteId = vault.id)}
								>
									Delete
								</Button>
							{/if}
						</div>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
</aside>
