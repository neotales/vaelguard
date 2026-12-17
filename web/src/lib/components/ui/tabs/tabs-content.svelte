<script lang="ts">
	import { Tabs as TabsPrimitive } from 'bits-ui';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<TabsPrimitive.ContentProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<TabsPrimitive.Content
	bind:ref
	data-slot="tabs-content"
	class={cn('mt-2 outline-none focus-visible:ring-2 focus-visible:ring-ring', className)}
	{...restProps}
>
	{@render children?.()}
</TabsPrimitive.Content>
