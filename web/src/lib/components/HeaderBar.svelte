<script lang="ts">
	import { Lock, LogOut, Search } from '@lucide/svelte';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import DragonsGateMark from './DragonsGateMark.svelte';
	import { humanize } from '#lib/hierarchy';
	import { VAEL_THEMES, type ThemeId } from '#lib/theme';
	import type { Health } from '#lib/health';
	import type { InstanceFlavor, MeResponseDto, SystemStatusDto } from '#lib/vault-api';

	let {
		health,
		me,
		userEmail,
		systemStatus,
		theme,
		locking,
		signingOut,
		flavor = null,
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
		flavor?: InstanceFlavor | null;
		ontheme: (id: ThemeId) => void;
		onsearch: () => void;
		onlock: () => void;
		onsignout: () => void;
	} = $props();

	const isLocked = $derived(
		systemStatus?.locked ?? (health.kind === 'vault' ? health.locked : null)
	);
	const principalLabel = $derived.by(() => {
		if (!me) return null;
		const id = me.principal_id ?? me.user_id ?? '';
		return userEmail ?? (id ? `${id.slice(0, 8)}…${id.slice(-4)}` : null);
	});
	const roleLabel = $derived.by(() => {
		if (!me) return null;
		if (me.role) return humanize(me.role);
		if (me.is_admin) return 'Admin';
		return me.roles?.[0] ? humanize(me.roles[0]) : 'Member';
	});
	const canLock = $derived(
		Boolean(me) &&
			Boolean(systemStatus && !systemStatus.locked) &&
			(me?.is_admin === true || me?.role === 'owner' || me?.role === 'admin')
	);
	const themeLabel = $derived(VAEL_THEMES.find((option) => option.id === theme)?.name ?? theme);
	const themeItems = VAEL_THEMES.map((option) => ({ value: option.id, label: option.name }));
</script>

<header class="shrink-0 border-b border-border bg-card">
	<div class="flex w-full flex-wrap items-center gap-3 px-4 py-3 sm:px-6">
		<div class="flex items-center gap-2">
			<DragonsGateMark class="size-6 text-primary" />
			<h1 class="text-lg font-semibold">Vaelguard</h1>
		</div>
		{#if health.kind === 'down'}
			<Badge variant="destructive">API unreachable</Badge>
		{:else if isLocked}
			<Badge variant="destructive">Locked</Badge>
		{/if}
		{#if me}
			<Button variant="outline" size="sm" onclick={onsearch}>
				<Search class="size-4" aria-hidden="true" /> Search
				<kbd class="ml-2 text-muted-foreground">⌘K</kbd>
			</Button>
		{/if}
		<div class="flex flex-wrap items-center gap-2 sm:ml-auto">
			{#if me}
				<span class="text-xs text-muted-foreground" title={me.principal_id ?? me.user_id ?? ''}>
					{principalLabel}{#if roleLabel}
						· {roleLabel}{/if}{#if flavor}
						· {humanize(flavor)} instance{/if}
				</span>
			{/if}
			{#if canLock}
				<Button variant="outline" size="sm" disabled={locking} onclick={onlock}>
					<Lock class="size-4" aria-hidden="true" />{locking ? 'Locking…' : 'Lock'}
				</Button>
			{/if}
			<Select.Root
				type="single"
				value={theme}
				onValueChange={(value: string) => {
					if (value) ontheme(value as ThemeId);
				}}
				items={themeItems}
			>
				<Select.Trigger id="theme-select" aria-label="Color theme" class="h-8 w-40 text-xs">
					<span class="truncate">{themeLabel}</span>
				</Select.Trigger>
				<Select.Content>
					{#each VAEL_THEMES as option (option.id)}
						<Select.Item value={option.id} label={option.name}>{option.name}</Select.Item>
					{/each}
				</Select.Content>
			</Select.Root>
			{#if me}
				<Button variant="ghost" size="sm" disabled={signingOut} onclick={onsignout}>
					<LogOut class="size-4" aria-hidden="true" />{signingOut ? 'Signing out…' : 'Sign out'}
				</Button>
			{/if}
		</div>
	</div>
</header>
