<script lang="ts">
	/**
	 * Prominent locked-vault banner and Unlock card.
	 *
	 * Admins/owners may unlock via passphrase (Argon2id-derived) or raw 64-hex KEK.
	 * Input values live in component state only and are cleared in `finally`.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { describeVaultError, unlockSystem, type SystemStatusDto } from '#lib/vault-api';

	type Props = {
		isAdmin: boolean;
		systemStatus: SystemStatusDto;
		onunlocked: (status: SystemStatusDto) => void;
		onunauthorized: () => void;
	};

	let { isAdmin, systemStatus, onunlocked, onunauthorized }: Props = $props();

	let mode = $state<'passphrase' | 'kek_hex'>('passphrase');
	let passphrase = $state('');
	let kekHex = $state('');
	let kekId = $state('kek-v1');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	async function handleUnlock(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;

		const trimmedId = kekId.trim();
		const optionalId = trimmedId === '' ? undefined : trimmedId;

		if (mode === 'passphrase') {
			if (passphrase === '') {
				errorMsg = 'Enter the unlock passphrase.';
				return;
			}
		} else {
			const cleanHex = kekHex.trim();
			if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
				errorMsg = 'KEK must be exactly 64 hexadecimal characters (32 bytes).';
				return;
			}
		}

		busy = true;
		try {
			const status = await unlockSystem(
				mode === 'passphrase'
					? { passphrase, kek_id: optionalId }
					: { kek_hex: kekHex.trim(), kek_id: optionalId }
			);
			onunlocked(status);
		} catch (error) {
			if (
				typeof error === 'object' &&
				error !== null &&
				'status' in error &&
				error.status === 401
			) {
				onunauthorized();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			passphrase = '';
			kekHex = '';
			busy = false;
		}
	}
</script>

<Card.Root class="border-destructive/40 bg-destructive/5">
	<Card.Header>
		<div class="flex flex-wrap items-center gap-2">
			<Badge variant="destructive">Locked</Badge>
			<Badge variant="outline" class="font-mono text-[11px]">db:{systemStatus.db_mode}</Badge>
		</div>
		<Card.Title class="text-base">Server encryption key is locked</Card.Title>
		<Card.Description>
			{#if isAdmin}
				Unlock the server KEK in memory to enable vault listing, secret reads, and writes. Nothing
				is written to browser storage.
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
							mode = 'kek_hex';
							errorMsg = null;
						}}
					>
						64-Hex KEK
					</Button>
				</div>

				<div class="grid gap-3 sm:grid-cols-3">
					<div class="flex flex-col gap-1.5 sm:col-span-2">
						<label for="unlock-secret" class="text-xs font-medium">
							{mode === 'passphrase' ? 'Server unlock passphrase' : '64-character hex server KEK'}
						</label>
						{#if mode === 'passphrase'}
							<Input
								id="unlock-secret"
								bind:value={passphrase}
								type="password"
								autocomplete="off"
								placeholder="Enter unlock passphrase"
								disabled={busy}
							/>
						{:else}
							<Input
								id="unlock-secret"
								bind:value={kekHex}
								type="password"
								autocomplete="off"
								class="font-mono"
								placeholder="64 hex characters (32 bytes)"
								disabled={busy}
							/>
						{/if}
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
