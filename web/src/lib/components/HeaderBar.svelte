<script lang="ts">
	/**
	 * Top application header bar: brand, vault seal status & DB mode,
	 * signed-in identity + role badges, Seal Vault button, theme toggle, and Sign Out.
	 */
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import type { Health } from '$lib/health';
	import type { MeResponseDto, VaultStatusDto } from '$lib/vault-api';

	type Props = {
		health: Health;
		me: MeResponseDto | null;
		userEmail: string | null;
		vaultStatus: VaultStatusDto | null;
		theme: 'dark' | 'light';
		sealing: boolean;
		signingOut: boolean;
		ontoggletheme: () => void;
		onseal: () => void;
		onsignout: () => void;
	};

	let {
		health,
		me,
		userEmail,
		vaultStatus,
		theme,
		sealing,
		signingOut,
		ontoggletheme,
		onseal,
		onsignout
	}: Props = $props();

	const isSealed = $derived(
		vaultStatus?.sealed ?? (health.kind === 'vault' ? health.sealed : null)
	);

	const shortUserId = $derived(
		me ? `${me.user_id.slice(0, 8)}…${me.user_id.slice(-4)}` : 'unknown'
	);

	function roleBadgeVariant(role: string): 'default' | 'secondary' | 'outline' {
		if (role === 'owner') return 'default';
		if (role === 'admin') return 'secondary';
		return 'outline';
	}
</script>

<header
	class="border-b border-border bg-card/70 backdrop-blur supports-[backdrop-filter]:bg-card/60"
>
	<div
		class="mx-auto flex w-full max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6"
	>
		<div class="flex flex-wrap items-center gap-2.5">
			<div class="flex items-center gap-2">
				<span
					class="inline-flex size-7 items-center justify-center rounded-md border border-border bg-primary text-xs font-bold tracking-tight text-primary-foreground"
					aria-hidden="true"
				>
					VG
				</span>
				<h1 class="text-lg font-semibold tracking-tight">vaelsguard</h1>
			</div>

			{#if health.kind === 'down'}
				<Badge variant="destructive">API unreachable</Badge>
			{:else if isSealed === true}
				<Badge variant="destructive">Sealed</Badge>
			{:else if isSealed === false}
				<Badge variant="default">Unsealed</Badge>
			{:else}
				<Badge variant="outline">Checking</Badge>
			{/if}

			{#if vaultStatus}
				<Badge variant="outline" class="font-mono text-[11px]">
					db:{vaultStatus.db_mode}
				</Badge>
				{#if !vaultStatus.sealed && vaultStatus.kek_id}
					<Badge variant="outline" class="font-mono text-[11px]">
						kek:{vaultStatus.kek_id}
					</Badge>
				{/if}
			{/if}
		</div>

		<div class="flex flex-wrap items-center gap-2">
			{#if me}
				<div
					class="flex flex-wrap items-center gap-1.5 rounded-lg border border-border px-2.5 py-1"
				>
					<span class="text-xs font-medium" title={me.user_id}>
						{userEmail ?? shortUserId}
					</span>
					{#each me.roles as role (role)}
						<Badge variant={roleBadgeVariant(role)}>{role}</Badge>
					{/each}
				</div>
			{/if}

			{#if me?.is_admin && vaultStatus && !vaultStatus.sealed}
				<Button variant="outline" size="sm" disabled={sealing} onclick={onseal}>
					{sealing ? 'Sealing…' : 'Seal Vault'}
				</Button>
			{/if}

			<Button
				variant="outline"
				size="sm"
				aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
				onclick={ontoggletheme}
			>
				{theme === 'dark' ? 'Light' : 'Dark'}
			</Button>

			{#if me}
				<Button variant="ghost" size="sm" disabled={signingOut} onclick={onsignout}>
					{signingOut ? 'Signing out…' : 'Sign out'}
				</Button>
			{/if}
		</div>
	</div>
</header>
