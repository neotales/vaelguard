<script lang="ts">
	/**
	 * Sidebar listing accessible vaults with Create Vault form and Delete Vault action.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import {
		createVault,
		deleteVault,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		type EncryptionMode,
		type VaultDto,
		type VaultKind
	} from '#lib/vault-api';

	type Props = {
		vaults: VaultDto[];
		selectedVaultId: string | null;
		loading: boolean;
		locked: boolean;
		isAdmin: boolean;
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
		onselect,
		oncreated,
		ondeleted,
		onlocked,
		onunauthorized
	}: Props = $props();

	let showCreate = $state(false);
	let slug = $state('');
	let name = $state('');
	let description = $state('');
	let vaultKind = $state<VaultKind>('shared');
	let encryptionMode = $state<EncryptionMode>('server_sealed');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let confirmDeleteId = $state<string | null>(null);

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
			errorMsg = 'Slug must be 1–64 lowercase letters, digits, or hyphens (no leading/trailing -).';
			return;
		}
		if (cleanName === '' || cleanName.length > 128) {
			errorMsg = 'Name is required (1–128 characters).';
			return;
		}
		if (encryptionMode === 'client_e2ee_double') {
			errorMsg =
				'Client E2EE vaults require client-generated key slots; use the CLI or create a server-sealed vault here.';
			return;
		}

		busy = true;
		try {
			const created = await createVault({
				slug: cleanSlug,
				name: cleanName,
				description: description.trim() === '' ? undefined : description.trim(),
				vault_kind: isAdmin ? vaultKind : 'personal',
				owner_kind: isAdmin && vaultKind === 'shared' ? 'tenant' : 'user',
				encryption_mode: encryptionMode
			});
			slug = '';
			name = '';
			description = '';
			showCreate = false;
			oncreated(created);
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
			busy = false;
		}
	}
</script>

<aside class="flex min-w-0 flex-col gap-3" aria-label="Vaults">
	<Card.Root>
		<Card.Header class="pb-3">
			<div class="flex items-center justify-between gap-2">
				<Card.Title class="text-sm font-semibold">Vaults</Card.Title>
				<Button
					size="xs"
					variant={showCreate ? 'secondary' : 'outline'}
					disabled={locked}
					onclick={() => {
						showCreate = !showCreate;
						errorMsg = null;
					}}
				>
					{showCreate ? 'Close' : '+ New'}
				</Button>
			</div>
		</Card.Header>

		<Card.Content class="flex flex-col gap-3">
			{#if showCreate}
				<form
					class="flex flex-col gap-2.5 rounded-lg border border-border bg-muted/30 p-3"
					onsubmit={handleCreate}
				>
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
							<select
								id="new-vault-kind"
								bind:value={vaultKind}
								class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
								disabled={busy}
							>
								{#if isAdmin}
									<option value="shared">shared</option>
								{/if}
								<option value="personal">personal</option>
							</select>
						</div>

						<div class="flex min-w-0 flex-col gap-1">
							<label for="new-vault-mode" class="text-xs font-medium">Encryption</label>
							<select
								id="new-vault-mode"
								bind:value={encryptionMode}
								class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
								disabled={busy}
							>
								<option value="server_sealed">Server-sealed</option>
								<option value="client_e2ee_double">Client E2EE</option>
							</select>
						</div>
					</div>

					<Button type="submit" size="sm" disabled={busy}>
						{busy ? 'Creating…' : 'Create Vault'}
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
				<ul class="flex flex-col gap-1.5">
					{#each vaults as vault (vault.id)}
						{@const selected = vault.id === selectedVaultId}
						<li
							class="rounded-lg border transition-colors {selected
								? 'border-primary/60 bg-primary/5'
								: 'border-border hover:bg-muted/40'}"
						>
							<button
								type="button"
								aria-pressed={selected}
								aria-current={selected ? 'true' : undefined}
								class="flex w-full min-w-0 flex-col gap-1 px-3 py-2 text-left focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
								onclick={() => {
									confirmDeleteId = null;
									onselect(vault);
								}}
							>
								<div class="flex items-center justify-between gap-2">
									<span class="truncate text-sm font-medium">{vault.name}</span>
									{#if vault.vault_kind}
										<Badge variant={selected ? 'default' : 'outline'} class="text-[10px]">
											{vault.vault_kind === 'shared' ? 'Shared' : 'Personal'}
										</Badge>
									{/if}
								</div>
								<div class="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
									<code class="truncate">{vault.slug}</code>
									<span>·</span>
									<span>
										{vault.encryption_mode === 'server_sealed' ? 'Server-sealed' : 'Client E2EE'}
									</span>
								</div>
							</button>

							{#if selected}
								<div
									class="flex items-center justify-between border-t border-border/60 px-3 py-1.5"
								>
									<span class="font-mono text-[10px] text-muted-foreground">
										{#if vault.sync_seq != null}seq {vault.sync_seq} ·
										{/if}v{vault.row_version}
									</span>
									{#if confirmDeleteId === vault.id}
										<div class="flex items-center gap-1">
											<Button
												size="xs"
												variant="destructive"
												disabled={busy}
												onclick={() => void handleDelete(vault)}
											>
												Confirm
											</Button>
											<Button
												size="xs"
												variant="ghost"
												disabled={busy}
												onclick={() => {
													confirmDeleteId = null;
												}}
											>
												Cancel
											</Button>
										</div>
									{:else}
										<Button
											size="xs"
											variant="ghost"
											class="text-destructive hover:text-destructive"
											disabled={busy}
											onclick={() => {
												confirmDeleteId = vault.id;
											}}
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
		</Card.Content>
	</Card.Root>
</aside>
