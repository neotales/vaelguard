<script lang="ts">
	/**
	 * Top application header bar: brand, vault lock status & DB mode,
	 * signed-in identity + role badges, Lock button, theme toggle, and Sign Out.
	 */
	import { Badge } from '$lib/components/ui/badge/index.js';
	import { Button } from '$lib/components/ui/button/index.js';
	import type { Health } from '$lib/health';
	import type { MeResponseDto, SystemStatusDto } from '$lib/vault-api';

	type Props = {
		health: Health;
		me: MeResponseDto | null;
		userEmail: string | null;
		systemStatus: SystemStatusDto | null;
		theme: 'dark' | 'light';
		locking: boolean;
		signingOut: boolean;
		ontoggletheme: () => void;
		onlock: () => void;
		onsignout: () => void;
	};

	let {
		health,
		me,
		userEmail,
		systemStatus,
		theme,
		locking,
		signingOut,
		ontoggletheme,
		onlock,
		onsignout
	}: Props = $props();

	const isLocked = $derived(
		systemStatus?.locked ?? (health.kind === 'vault' ? health.locked : null)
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
			{:else if isLocked === true}
				<Badge variant="destructive">Locked</Badge>
			{:else if isLocked === false}
				<Badge variant="default">Unlocked</Badge>
			{:else}
				<Badge variant="outline">Checking</Badge>
			{/if}

			{#if systemStatus}
				<Badge variant="outline" class="font-mono text-[11px]">
					db:{systemStatus.db_mode}
				</Badge>
				{#if !systemStatus.locked && systemStatus.kek_id}
					<Badge variant="outline" class="font-mono text-[11px]">
						kek:{systemStatus.kek_id}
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

			{#if me?.is_admin && systemStatus && !systemStatus.locked}
				<Button variant="outline" size="sm" disabled={locking} onclick={onlock}>
					{locking ? 'Locking…' : 'Lock'}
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
