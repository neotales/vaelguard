<script lang="ts">
	import { Select as SelectPrimitive } from 'bits-ui';
	import { Check } from '@lucide/svelte';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<SelectPrimitive.ItemProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<SelectPrimitive.Item
	bind:ref
	data-slot="select-item"
	class={cn(
		'relative flex w-full cursor-default items-center gap-2 rounded-md py-1.5 pr-8 pl-2 text-sm outline-none select-none data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-muted data-[highlighted]:text-foreground data-[selected]:font-medium',
		className
	)}
	{...restProps}
>
	{@render children?.()}
	<span
		class="pointer-events-none absolute right-2 flex size-3.5 items-center justify-center opacity-0 [[data-selected]_&]:opacity-100"
	>
		<Check class="size-3.5" aria-hidden="true" />
	</span>
</SelectPrimitive.Item>
