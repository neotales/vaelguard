<script lang="ts">
	import { cn, type WithElementRef } from '#lib/utils.js';
	import type { HTMLInputAttributes } from 'svelte/elements';

	/** `value` is narrowed to strings so the field can be bound to page state. */
	type Props = WithElementRef<Omit<HTMLInputAttributes, 'value'>> & { value?: string };

	let {
		ref = $bindable(null),
		value = $bindable(''),
		class: className,
		type = 'text',
		...restProps
	}: Props = $props();
</script>

<input
	bind:this={ref}
	bind:value
	{type}
	data-slot="input"
	class={cn(
		'h-8 w-full min-w-0 rounded-lg border [border-width:var(--vael-border-width,1px)] border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] px-2.5 py-1 text-sm text-[var(--vael-text-primary)] shadow-none transition-colors outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40',
		className
	)}
	{...restProps}
/>
