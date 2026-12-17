<script lang="ts">
	import { cn, type WithElementRef } from '#lib/utils.js';
	import type { HTMLTextareaAttributes } from 'svelte/elements';

	/** `value` is narrowed to strings so the field can be bound to page state. */
	type Props = WithElementRef<Omit<HTMLTextareaAttributes, 'value'>> & { value?: string };

	let {
		ref = $bindable(null),
		value = $bindable(''),
		class: className,
		...restProps
	}: Props = $props();
</script>

<textarea
	bind:this={ref}
	bind:value
	data-slot="textarea"
	class={cn(
		'flex min-h-16 w-full min-w-0 rounded-lg border [border-width:var(--vael-border-width,1px)] border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] px-2.5 py-2 text-sm text-[var(--vael-text-primary)] shadow-none transition-colors outline-none selection:bg-primary selection:text-primary-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20',
		className
	)}
	{...restProps}></textarea>
