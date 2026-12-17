<script lang="ts">
	import { cn, type WithElementRef } from '#lib/utils.js';
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	type Props = WithElementRef<HTMLAttributes<HTMLTableCellElement>> & {
		children?: Snippet;
	};

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<th
	bind:this={ref}
	data-slot="table-head"
	class={cn(
		'h-8 px-2.5 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-foreground',
		className
	)}
	{...restProps}
>
	{@render children?.()}
</th>
