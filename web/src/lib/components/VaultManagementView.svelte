<script lang="ts">
	/**
	 * Vault management: a dedicated view for creating, editing, deleting, and
	 * opening vaults. The explorer itself has no persistent vault column.
	 */
	import { onDestroy } from 'svelte';
	import { ArrowLeft, Pencil, Plus, Trash2, Vault as VaultIcon } from '@lucide/svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import {
		createVault,
		deleteVault,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		updateVault,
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
		onback: () => void;
		onselect: (vaultId: string) => void;
		oncreated: (vault: VaultDto) => void;
		onupdated: (vault: VaultDto) => void;
		ondeleted: (vaultId: string) => void;
		onannounce: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaults,
		selectedVaultId,
		loading,
		locked,
		isAdmin,
		onback,
		onselect,
		oncreated,
		onupdated,
		ondeleted,
		onannounce,
		onlocked,
		onunauthorized
	}: Props = $props();

	let dialog = $state<'create' | 'edit' | 'delete' | null>(null);
	let target = $state<VaultDto | null>(null);
	let name = $state('');
	let slug = $state('');
	let description = $state('');
	let vaultKind = $state<VaultKind>('personal');
	let encryptionMode = $state<EncryptionMode>('server_sealed');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let sessionGen = 0;
	let sessionActive = true;

	$effect(() => {
		if (!locked) return;
		sessionGen++;
		busy = false;
		dialog = null;
		target = null;
		errorMsg = null;
	});

	onDestroy(() => {
		sessionActive = false;
		sessionGen++;
	});

	function sessionStale(gen: number): boolean {
		return !sessionActive || gen !== sessionGen || locked;
	}

	const kindOptions = $derived([
		{ value: 'personal', label: 'Personal' },
		...(isAdmin
			? [
					{ value: 'shared', label: 'Shared' },
					{ value: 'service', label: 'Service' }
				]
			: [])
	]);
	const encryptionOptions = [
		{ value: 'server_sealed', label: 'Server-sealed' },
		{ value: 'client_e2ee_double', label: 'Client E2EE' }
	];

	function kindLabel(kind: VaultKind): string {
		if (kind === 'shared') return 'Shared';
		if (kind === 'service') return 'Service';
		return 'Personal';
	}

	function encryptionLabel(mode: EncryptionMode): string {
		return mode === 'server_sealed' ? 'Server-sealed' : 'Client E2EE';
	}

	function fail(error: unknown) {
		if (isUnauthorizedError(error)) {
			dialog = null;
			target = null;
			onunauthorized();
			return;
		}
		if (isLockedError(error)) {
			dialog = null;
			target = null;
			onlocked();
			return;
		}
		errorMsg = describeVaultError(error);
	}

	function closeDialog() {
		if (busy) return;
		dialog = null;
		target = null;
		errorMsg = null;
	}

	function handleDialogOpenChange(open: boolean) {
		if (!open) closeDialog();
	}

	function openCreate() {
		target = null;
		name = '';
		slug = '';
		description = '';
		vaultKind = 'personal';
		encryptionMode = 'server_sealed';
		errorMsg = null;
		dialog = 'create';
	}

	function openEdit(vault: VaultDto) {
		target = vault;
		name = vault.name;
		slug = vault.slug;
		description = vault.description ?? '';
		vaultKind = vault.vault_kind;
		errorMsg = null;
		dialog = 'edit';
	}

	function openDelete(vault: VaultDto) {
		target = vault;
		errorMsg = null;
		dialog = 'delete';
	}

	function autoSlug(rawName: string): string {
		return rawName
			.toLowerCase()
			.replace(/[^a-z0-9]+/g, '-')
			.replace(/^-+|-+$/g, '')
			.slice(0, 64);
	}

	function handleNameInput() {
		if (dialog !== 'create') return;
		if (slug === '' || slug === autoSlug(name.slice(0, -1))) {
			slug = autoSlug(name);
		}
	}

	function validate(cleanSlug: string, cleanName: string): boolean {
		if (!/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/.test(cleanSlug)) {
			errorMsg =
				'Slug must be 1–64 lowercase letters, digits, or hyphens (no leading or trailing hyphen).';
			return false;
		}
		if (cleanName === '' || cleanName.length > 128) {
			errorMsg = 'Name is required (1–128 characters).';
			return false;
		}
		return true;
	}

	async function handleCreate() {
		if (busy) return;
		errorMsg = null;
		const cleanSlug = slug.trim().toLowerCase();
		const cleanName = name.trim();
		if (!validate(cleanSlug, cleanName)) return;
		if (encryptionMode === 'client_e2ee_double') {
			errorMsg =
				'Client E2EE vaults require client-generated key slots; use the CLI or desktop app, or create a server-sealed vault here.';
			return;
		}
		const gen = sessionGen;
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
			if (sessionStale(gen)) return;
			dialog = null;
			target = null;
			onannounce(`Created vault ${created.name} (${created.slug}).`);
			oncreated(created);
		} catch (error) {
			if (sessionStale(gen)) return;
			fail(error);
		} finally {
			if (!sessionStale(gen)) busy = false;
		}
	}

	async function handleSave() {
		if (busy || !target) return;
		errorMsg = null;
		const cleanSlug = slug.trim().toLowerCase();
		const cleanName = name.trim();
		if (!validate(cleanSlug, cleanName)) return;
		const gen = sessionGen;
		const targetId = target.id;
		const expectedRowVersion = target.row_version;
		busy = true;
		try {
			const updated = await updateVault(targetId, {
				expected_row_version: expectedRowVersion,
				name: cleanName,
				slug: cleanSlug,
				description: description.trim(),
				vault_kind: vaultKind
			});
			if (sessionStale(gen)) return;
			dialog = null;
			target = null;
			onannounce(`Saved vault ${updated.name}.`);
			onupdated(updated);
		} catch (error) {
			if (sessionStale(gen)) return;
			fail(error);
		} finally {
			if (!sessionStale(gen)) busy = false;
		}
	}

	async function handleDelete() {
		if (busy || !target) return;
		const vaultId = target.id;
		const vaultName = target.name;
		const gen = sessionGen;
		const expectedRowVersion = target.row_version;
		busy = true;
		errorMsg = null;
		try {
			await deleteVault(vaultId, expectedRowVersion);
			if (sessionStale(gen)) return;
			dialog = null;
			target = null;
			onannounce(`Deleted vault ${vaultName}.`);
			ondeleted(vaultId);
		} catch (error) {
			if (sessionStale(gen)) return;
			fail(error);
		} finally {
			if (!sessionStale(gen)) busy = false;
		}
	}

	function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (dialog === 'create') void handleCreate();
		else if (dialog === 'edit') void handleSave();
	}
</script>

<section class="flex min-w-0 flex-col gap-4" aria-label="Manage vaults">
	<div class="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
		<h2 class="flex items-center gap-2 text-base font-semibold">
			<VaultIcon class="size-4" aria-hidden="true" />
			Manage vaults
		</h2>
		<div class="flex flex-wrap gap-2">
			<Button type="button" size="sm" variant="outline" onclick={onback}>
				<ArrowLeft class="size-4" aria-hidden="true" />
				Back to explorer
			</Button>
			<Button type="button" size="sm" disabled={locked || busy} onclick={openCreate}>
				<Plus class="size-4" aria-hidden="true" />
				New vault
			</Button>
		</div>
	</div>

	{#if locked}
		<p class="text-sm text-muted-foreground">Unlock the server to list or change vaults.</p>
	{:else if loading && vaults.length === 0}
		<p class="text-sm text-muted-foreground">Loading vaults…</p>
	{:else if vaults.length === 0}
		<p class="text-sm text-muted-foreground">No vaults yet.</p>
	{:else}
		<div
			class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
		>
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Slug</Table.Head>
						<Table.Head>Kind</Table.Head>
						<Table.Head>Encryption</Table.Head>
						<Table.Head>Description</Table.Head>
						<Table.Head class="text-right">Actions</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each vaults as vault (vault.id)}
						<Table.Row>
							<Table.Cell>
								<div class="flex flex-wrap items-center gap-1.5">
									<button
										type="button"
										class="rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
										onclick={() => onselect(vault.id)}
									>
										{vault.name}
									</button>
									{#if vault.id === selectedVaultId}
										<span class="text-xs text-muted-foreground">Current</span>
									{/if}
								</div>
							</Table.Cell>
							<Table.Cell>
								<code class="font-mono text-xs">{vault.slug}</code>
							</Table.Cell>
							<Table.Cell class="text-sm">{kindLabel(vault.vault_kind)}</Table.Cell>
							<Table.Cell class="text-sm">{encryptionLabel(vault.encryption_mode)}</Table.Cell>
							<Table.Cell class="max-w-64 text-xs text-muted-foreground">
								{vault.description || '—'}
							</Table.Cell>
							<Table.Cell>
								<div class="flex flex-wrap items-center justify-end gap-1">
									<Button
										type="button"
										size="xs"
										variant="outline"
										onclick={() => onselect(vault.id)}
									>
										Open
									</Button>
									<Button
										type="button"
										size="xs"
										variant="outline"
										disabled={locked || busy}
										onclick={() => openEdit(vault)}
									>
										<Pencil class="size-3" aria-hidden="true" />
										Edit
									</Button>
									<Button
										type="button"
										size="xs"
										variant="destructive"
										disabled={locked || busy}
										onclick={() => openDelete(vault)}
									>
										<Trash2 class="size-3" aria-hidden="true" />
										Delete
									</Button>
								</div>
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
	{/if}

	<Dialog.Root
		open={dialog === 'create' || dialog === 'edit'}
		onOpenChange={handleDialogOpenChange}
	>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>{dialog === 'edit' ? 'Edit vault' : 'New vault'}</Dialog.Title>
				<Dialog.Description>
					{dialog === 'edit'
						? 'Update this vault’s details.'
						: 'Create a new vault in this instance.'}
				</Dialog.Description>
			</Dialog.Header>
			<form class="flex flex-col gap-4" onsubmit={handleSubmit}>
				<div class="flex flex-col gap-1.5">
					<Label for="vault-name" class="text-xs">Name</Label>
					<Input
						id="vault-name"
						bind:value={name}
						oninput={handleNameInput}
						placeholder="Production Ops"
						disabled={busy}
					/>
				</div>
				<div class="flex flex-col gap-1.5">
					<Label for="vault-slug" class="text-xs">Slug</Label>
					<Input
						id="vault-slug"
						bind:value={slug}
						class="font-mono text-xs"
						placeholder="production-ops"
						disabled={busy}
					/>
				</div>
				<div class="flex flex-col gap-1.5">
					<Label for="vault-description" class="text-xs">Description</Label>
					<Input
						id="vault-description"
						bind:value={description}
						placeholder="Shared server secrets"
						disabled={busy}
					/>
				</div>
				<div class="grid gap-3 sm:grid-cols-2">
					<div class="flex flex-col gap-1.5">
						<Label for="vault-kind" class="text-xs">Kind</Label>
						<Select.Root
							type="single"
							value={vaultKind}
							onValueChange={(value: string) => {
								if (value) vaultKind = value as VaultKind;
							}}
							disabled={busy}
							items={kindOptions}
						>
							<Select.Trigger id="vault-kind" class="w-full">
								<span class="truncate">{kindLabel(vaultKind)}</span>
							</Select.Trigger>
							<Select.Content>
								{#each kindOptions as option (option.value)}
									<Select.Item value={option.value} label={option.label}>
										{option.label}
									</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					{#if dialog === 'create'}
						<div class="flex flex-col gap-1.5">
							<Label for="vault-encryption" class="text-xs">Encryption</Label>
							<Select.Root
								type="single"
								value={encryptionMode}
								onValueChange={(value: string) => {
									if (value) encryptionMode = value as EncryptionMode;
								}}
								disabled={busy}
								items={encryptionOptions}
							>
								<Select.Trigger id="vault-encryption" class="w-full">
									<span class="truncate">{encryptionLabel(encryptionMode)}</span>
								</Select.Trigger>
								<Select.Content>
									{#each encryptionOptions as option (option.value)}
										<Select.Item value={option.value} label={option.label}>
											{option.label}
										</Select.Item>
									{/each}
								</Select.Content>
							</Select.Root>
						</div>
					{/if}
				</div>
				{#if errorMsg}
					<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
				{/if}
				<Dialog.Footer>
					<Button type="button" variant="outline" disabled={busy} onclick={closeDialog}>
						Cancel
					</Button>
					<Button type="submit" disabled={busy}>
						{busy
							? dialog === 'edit'
								? 'Saving…'
								: 'Creating…'
							: dialog === 'edit'
								? 'Save changes'
								: 'Create vault'}
					</Button>
				</Dialog.Footer>
			</form>
		</Dialog.Content>
	</Dialog.Root>

	<Dialog.Root open={dialog === 'delete'} onOpenChange={handleDialogOpenChange}>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>Delete vault</Dialog.Title>
				<Dialog.Description>
					Delete “{target?.name}”? Its items and settings will be removed.
				</Dialog.Description>
			</Dialog.Header>
			{#if errorMsg}
				<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
			{/if}
			<Dialog.Footer>
				<Button type="button" variant="outline" disabled={busy} onclick={closeDialog}>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					disabled={busy}
					onclick={() => void handleDelete()}
				>
					{busy ? 'Deleting…' : 'Delete vault'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>
</section>
