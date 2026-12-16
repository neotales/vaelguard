<script lang="ts">
	/**
	 * Locked-server banner and unlock form. The passphrase or KEK is held in a
	 * SecretBuffer and wiped after the attempt settles or on destroy.
	 */
	import { onDestroy } from 'svelte';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { SecretBuffer, wipeBuffers } from '#lib/secret-buffer';
	import {
		describeVaultError,
		isUnauthorizedError,
		unlockSystem,
		type InstanceFlavor,
		type SystemStatusDto
	} from '#lib/vault-api';

	type Props = {
		isAdmin: boolean;
		flavor?: InstanceFlavor | null;
		onunlocked: (status: SystemStatusDto) => void;
		onunauthorized: () => void;
	};

	let { isAdmin, flavor = null, onunlocked, onunauthorized }: Props = $props();

	let mode = $state<'passphrase' | 'kek_hex'>('passphrase');
	let secretBuffer = $state<SecretBuffer | null>(null);
	let kekId = $state('kek-v1');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	function setSecret(value: string) {
		secretBuffer?.wipe();
		secretBuffer = SecretBuffer.fromUtf8(value);
	}

	function wipeSecret() {
		wipeBuffers([secretBuffer]);
		secretBuffer = null;
	}

	onDestroy(() => {
		wipeSecret();
	});

	async function handleUnlock(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;

		const trimmedId = kekId.trim();
		const optionalId = trimmedId === '' ? undefined : trimmedId;

		if (!secretBuffer || secretBuffer.length === 0) {
			errorMsg =
				mode === 'passphrase' ? 'Enter the unlock passphrase.' : 'Enter the 64-character hex KEK.';
			return;
		}
		if (mode === 'kek_hex' && !/^[0-9a-fA-F]{64}$/.test(secretBuffer.toUtf8().trim())) {
			errorMsg = 'KEK must be exactly 64 hexadecimal characters (32 bytes).';
			return;
		}

		busy = true;
		const secret = secretBuffer;
		try {
			const status = await unlockSystem(
				mode === 'passphrase'
					? { passphrase: secret, kek_id: optionalId }
					: { kek_hex: secret, kek_id: optionalId }
			);
			onunlocked(status);
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			secret.wipe();
			if (secretBuffer === secret) secretBuffer = null;
			busy = false;
		}
	}
</script>

<Card.Root class="border-destructive/40 bg-destructive/5">
	<Card.Header>
		<div class="flex flex-wrap items-center gap-2">
			<Badge variant="destructive">Locked</Badge>
		</div>
		<Card.Title class="text-base">Server encryption key is locked</Card.Title>
		<Card.Description>
			{#if isAdmin}
				Unlock the vault to browse and manage entries.
				{#if flavor}
					An administrator or owner can unlock this {flavor} instance.
				{/if}
			{:else}
				The vault server is currently locked. An administrator or owner must unlock it before vault
				items can be accessed.
			{/if}
		</Card.Description>
	</Card.Header>

	{#if isAdmin}
		<Card.Content>
			<form class="flex flex-col gap-4" onsubmit={handleUnlock}>
				<div class="flex flex-wrap items-center gap-2" role="group" aria-label="Unlock method">
					<Button
						type="button"
						size="sm"
						variant={mode === 'passphrase' ? 'default' : 'outline'}
						aria-pressed={mode === 'passphrase'}
						disabled={busy}
						onclick={() => {
							wipeSecret();
							mode = 'passphrase';
							errorMsg = null;
						}}
					>
						Passphrase
					</Button>
					<Button
						type="button"
						size="sm"
						variant={mode === 'kek_hex' ? 'default' : 'outline'}
						aria-pressed={mode === 'kek_hex'}
						disabled={busy}
						onclick={() => {
							wipeSecret();
							mode = 'kek_hex';
							errorMsg = null;
						}}
					>
						64-hex KEK
					</Button>
				</div>

				<div class="grid gap-3 sm:grid-cols-3">
					<div class="flex flex-col gap-1.5 sm:col-span-2">
						<label for="unlock-secret" class="text-xs font-medium">
							{mode === 'passphrase' ? 'Server unlock passphrase' : '64-character hex server KEK'}
						</label>
						<Input
							id="unlock-secret"
							type="password"
							autocomplete="off"
							placeholder={mode === 'passphrase'
								? 'Enter unlock passphrase'
								: '64 hex characters (32 bytes)'}
							class={mode === 'kek_hex' ? 'font-mono' : undefined}
							disabled={busy}
							oninput={(event: Event & { currentTarget: HTMLInputElement }) =>
								setSecret(event.currentTarget.value)}
						/>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="unlock-kek-id" class="text-xs font-medium">KEK ID</label>
						<Input
							id="unlock-kek-id"
							bind:value={kekId}
							type="text"
							autocomplete="off"
							placeholder="kek-v1"
							disabled={busy}
						/>
					</div>
				</div>

				<div class="flex flex-wrap items-center gap-3">
					<Button type="submit" disabled={busy}>
						{busy ? 'Unlocking…' : 'Unlock'}
					</Button>
					{#if errorMsg}
						<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
					{/if}
				</div>
			</form>
		</Card.Content>
	{/if}
</Card.Root>
