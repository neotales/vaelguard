<script lang="ts">
	import { Lock, LogOut, Search } from '@lucide/svelte';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import DragonsGateMark from './DragonsGateMark.svelte';
	import { VAEL_THEMES, type ThemeId } from '#lib/theme';
	import type { Health } from '#lib/health';
	import type { MeResponseDto, SystemStatusDto } from '#lib/vault-api';

	let {
		health,
		me,
		userEmail,
		systemStatus,
		theme,
		locking,
		signingOut,
		ontheme,
		onsearch,
		onlock,
		onsignout
	}: {
		health: Health;
		me: MeResponseDto | null;
		userEmail: string | null;
		systemStatus: SystemStatusDto | null;
		theme: ThemeId;
		locking: boolean;
		signingOut: boolean;
		ontheme: (id: ThemeId) => void;
		onsearch: () => void;
		onlock: () => void;
		onsignout: () => void;
	} = $props();
	const isLocked = $derived(
		systemStatus?.locked ?? (health.kind === 'vault' ? health.locked : null)
	);
</script>

<header class="border-b border-border bg-card">
	<div class="flex w-full flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
		<div class="flex items-center gap-2">
			<DragonsGateMark class="size-6 text-primary" />
			<h1 class="text-lg font-semibold">Vaelguard</h1>
		</div>
		{#if health.kind === 'down'}<Badge variant="destructive">API unreachable</Badge>
		{:else if isLocked}<Badge variant="destructive">Locked</Badge>{/if}
		{#if me}
			<Button variant="outline" size="sm" onclick={onsearch}>
				<Search class="size-4" aria-hidden="true" /> Search
				<kbd class="ml-2 text-muted-foreground">⌘K</kbd>
			</Button>
		{/if}
		<div class="flex flex-wrap items-center gap-2 sm:ml-auto">
			{#if me}
				<span class="text-xs text-muted-foreground" title={me.user_id}>
					{userEmail ?? `${me.user_id.slice(0, 8)}…${me.user_id.slice(-4)}`} · {me.is_admin
						? 'Admin'
						: (me.roles[0] ?? 'Member')}
				</span>
			{/if}
			{#if me?.is_admin && systemStatus && !systemStatus.locked}
				<Button variant="outline" size="sm" disabled={locking} onclick={onlock}>
					<Lock class="size-4" aria-hidden="true" />{locking ? 'Locking…' : 'Lock'}
				</Button>
			{/if}
			<select
				aria-label="Color theme"
				value={theme}
				onchange={(event) => ontheme(event.currentTarget.value as ThemeId)}
				class="max-w-40 rounded-md border [border-width:var(--vael-border-width,1px)] border-border bg-background px-2 py-1 text-xs"
			>
				{#each VAEL_THEMES as option (option.id)}<option value={option.id}>
						{option.name}
					</option>{/each}
			</select>
			{#if me}<Button variant="ghost" size="sm" disabled={signingOut} onclick={onsignout}>
					<LogOut class="size-4" aria-hidden="true" />{signingOut ? 'Signing out…' : 'Sign out'}
				</Button>{/if}
		</div>
	</div>
</header>
