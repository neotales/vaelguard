<script lang="ts">
	import { Select as SelectPrimitive } from 'bits-ui';
	import { ChevronDown } from '@lucide/svelte';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<SelectPrimitive.TriggerProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<SelectPrimitive.Trigger
	bind:ref
	data-slot="select-trigger"
	class={cn(
		'flex h-8 w-full min-w-0 items-center justify-between gap-2 rounded-lg border [border-width:var(--vael-border-width,1px)] border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] px-2.5 py-1 text-sm text-foreground shadow-none transition-colors outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive data-[placeholder]:text-muted-foreground',
		className
	)}
	{...restProps}
>
	{@render children?.()}
	<ChevronDown class="size-4 shrink-0 opacity-60" aria-hidden="true" />
</SelectPrimitive.Trigger>
