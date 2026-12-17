<script lang="ts">
	import { cn, type WithElementRef } from '#lib/utils.js';
	import type { HTMLAttributes } from 'svelte/elements';
	import type { Snippet } from 'svelte';

	type Props = WithElementRef<HTMLAttributes<HTMLTableCellElement>> & {
		children?: Snippet;
	};

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<td
	bind:this={ref}
	data-slot="table-cell"
	class={cn('px-2.5 py-1.5 align-middle', className)}
	{...restProps}
>
	{@render children?.()}
</td>
