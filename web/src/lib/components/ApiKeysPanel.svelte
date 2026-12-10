<script lang="ts">
	/**
	 * API Keys management panel:
	 * - Issue new API keys with explicit scope selection
	 * - Show-once raw key banner backed by `SecretBuffer` (wiped on dismiss/unmount)
	 * - Table of existing keys with revoke action
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { copySecretToClipboard, SecretBuffer } from '#lib/secret-buffer';
	import {
		API_KEY_SCOPES,
		createApiKey,
		describeVaultError,
		isUnauthorizedError,
		listApiKeys,
		revokeApiKey,
		type ApiKeyMetaDto
	} from '#lib/vault-api';

	type Props = {
		onannounce: (message: string) => void;
		onunauthorized: () => void;
	};

	let { onannounce, onunauthorized }: Props = $props();

	let apiKeys = $state<ApiKeyMetaDto[]>([]);
	let loading = $state(true);
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	// Create form state
	let keyName = $state('');
	let selectedScopes = $state<string[]>(['vault:read']);

	// Show-once key buffer (never persisted)
	let issuedKeyMeta = $state<ApiKeyMetaDto | null>(null);
	let issuedKeyBuffer = $state<SecretBuffer | null>(null);
	let copyNotice = $state<string | null>(null);
	let confirmRevokeId = $state<string | null>(null);

	function wipeIssuedKey() {
		issuedKeyBuffer?.wipe();
		issuedKeyBuffer = null;
		issuedKeyMeta = null;
		copyNotice = null;
	}

	async function loadKeys() {
		loading = true;
		errorMsg = null;
		try {
			apiKeys = await listApiKeys();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		void loadKeys();
		return () => {
			wipeIssuedKey();
		};
	});

	function toggleScope(scope: string) {
		if (selectedScopes.includes(scope)) {
			selectedScopes = selectedScopes.filter((s) => s !== scope);
		} else {
			selectedScopes = [...selectedScopes, scope];
		}
	}

	async function handleCreate(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;
		const cleanName = keyName.trim();
		if (cleanName === '') {
			errorMsg = 'API key name is required.';
			return;
		}
		if (selectedScopes.length === 0) {
			errorMsg = 'Select at least one scope.';
			return;
		}

		busy = true;
		wipeIssuedKey();
		try {
			const res = await createApiKey({
				name: cleanName,
				scopes: selectedScopes
			});
			issuedKeyBuffer = SecretBuffer.fromUtf8(res.key);
			issuedKeyMeta = res.api_key;
			keyName = '';
			onannounce(`Issued API key "${res.api_key.name}".`);
			await loadKeys();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleCopyIssued() {
		if (!issuedKeyBuffer) return;
		const ok = await copySecretToClipboard(issuedKeyBuffer);
		copyNotice = ok ? 'Copied API key to clipboard.' : 'Clipboard write unavailable.';
	}

	async function handleRevoke(key: ApiKeyMetaDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await revokeApiKey(key.id);
			confirmRevokeId = null;
			onannounce(`Revoked API key "${key.name}".`);
			await loadKeys();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}
</script>

<div class="flex flex-col gap-6">
	{#if issuedKeyBuffer && issuedKeyMeta}
		<Card.Root class="border-primary/50 bg-primary/5">
			<Card.Header>
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="flex items-center gap-2">
						<Badge variant="default">Show Once</Badge>
						<Card.Title class="text-base">API Key Issued: {issuedKeyMeta.name}</Card.Title>
					</div>
					<Button size="sm" variant="outline" onclick={wipeIssuedKey}>Dismiss &amp; Wipe</Button>
				</div>
				<Card.Description>
					Copy this raw API key now. It cannot be retrieved again once dismissed and is held only in
					volatile memory.
				</Card.Description>
			</Card.Header>
			<Card.Content class="flex flex-col gap-3">
				<div
					class="flex flex-wrap items-center gap-2 rounded-lg border border-border bg-background p-3"
				>
					<code class="flex-1 font-mono text-xs break-all">{issuedKeyBuffer.toUtf8()}</code>
					<Button size="sm" onclick={() => void handleCopyIssued()}>Copy Key</Button>
				</div>
				{#if copyNotice}
					<p class="text-xs text-muted-foreground" role="status">{copyNotice}</p>
				{/if}
			</Card.Content>
		</Card.Root>
	{/if}

	<Card.Root>
		<Card.Header>
			<Card.Title class="text-base">Issue API Key</Card.Title>
			<Card.Description>
				Create a scoped key for CLI or service automation (<code>vg</code> prefix).
			</Card.Description>
		</Card.Header>
		<Card.Content>
			<form class="flex flex-col gap-4" onsubmit={handleCreate}>
				<div class="flex flex-col gap-1.5 sm:max-w-md">
					<label for="api-key-name" class="text-xs font-medium">Key Name</label>
					<Input
						id="api-key-name"
						bind:value={keyName}
						placeholder="ci-deploy-readonly"
						disabled={busy}
					/>
				</div>

				<fieldset class="flex flex-col gap-2">
					<legend class="text-xs font-medium">Scopes</legend>
					<div class="flex flex-wrap gap-2">
						{#each API_KEY_SCOPES as scope (scope)}
							<label
								class="flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-xs hover:bg-muted/40"
							>
								<input
									type="checkbox"
									checked={selectedScopes.includes(scope)}
									disabled={busy}
									onchange={() => toggleScope(scope)}
								/>
								<code class="font-mono">{scope}</code>
							</label>
						{/each}
					</div>
				</fieldset>

				<div class="flex flex-wrap items-center gap-3">
					<Button type="submit" disabled={busy}>
						{busy ? 'Issuing…' : 'Issue API Key'}
					</Button>
					{#if errorMsg}
						<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
					{/if}
				</div>
			</form>
		</Card.Content>
	</Card.Root>

	<Card.Root>
		<Card.Header>
			<div class="flex items-center justify-between gap-2">
				<div>
					<Card.Title class="text-base">API Keys ({apiKeys.length})</Card.Title>
					<Card.Description>Active and revoked keys visible to your account.</Card.Description>
				</div>
				<Button
					size="sm"
					variant="outline"
					disabled={loading || busy}
					onclick={() => void loadKeys()}
				>
					Refresh
				</Button>
			</div>
		</Card.Header>

		<Card.Content>
			{#if loading}
				<p class="text-sm text-muted-foreground">Loading API keys…</p>
			{:else if apiKeys.length === 0}
				<p class="text-sm text-muted-foreground">No API keys issued yet.</p>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b border-border text-muted-foreground">
								<th class="py-2 pr-3 font-medium">Name</th>
								<th class="py-2 pr-3 font-medium">Scopes</th>
								<th class="py-2 pr-3 font-medium">Last Used</th>
								<th class="py-2 pr-3 font-medium">Expires</th>
								<th class="py-2 pr-3 font-medium">Status</th>
								<th class="py-2 text-right font-medium">Action</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each apiKeys as key (key.id)}
								<tr>
									<td class="py-2.5 pr-3">
										<div class="font-medium">{key.name}</div>
										<code class="text-[11px] text-muted-foreground">
											{key.prefix}_… · {key.id.slice(0, 8)}
										</code>
									</td>
									<td class="py-2.5 pr-3">
										<div class="flex flex-wrap gap-1">
											{#each key.scopes as scope (scope)}
												<Badge variant="outline" class="font-mono text-[10px]">{scope}</Badge>
											{/each}
										</div>
									</td>
									<td class="py-2.5 pr-3 font-mono text-[11px] text-muted-foreground">
										{key.last_used_at ?? 'Never'}
									</td>
									<td class="py-2.5 pr-3 font-mono text-[11px] text-muted-foreground">
										{key.expires_at}
									</td>
									<td class="py-2.5 pr-3">
										{#if key.revoked_at}
											<Badge variant="destructive">Revoked</Badge>
										{:else}
											<Badge variant="default">Active</Badge>
										{/if}
									</td>
									<td class="py-2.5 text-right">
										{#if !key.revoked_at}
											{#if confirmRevokeId === key.id}
												<div class="flex flex-wrap justify-end gap-1">
													<Button
														size="xs"
														variant="destructive"
														disabled={busy}
														onclick={() => void handleRevoke(key)}
													>
														Confirm
													</Button>
													<Button
														size="xs"
														variant="ghost"
														disabled={busy}
														onclick={() => {
															confirmRevokeId = null;
														}}
													>
														Cancel
													</Button>
												</div>
											{:else}
												<Button
													size="xs"
													variant="destructive"
													disabled={busy}
													onclick={() => {
														confirmRevokeId = key.id;
													}}
												>
													Revoke
												</Button>
											{/if}
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</Card.Content>
	</Card.Root>
</div>
