<script lang="ts">
	import { cn, type WithElementRef } from '#lib/utils.js';
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	type Props = WithElementRef<HTMLAttributes<HTMLSpanElement>> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<span
	bind:this={ref}
	data-slot="dropdown-menu-label"
	class={cn('block px-2 py-1.5 text-xs font-medium text-muted-foreground', className)}
	{...restProps}
>
	{@render children?.()}
</span>
