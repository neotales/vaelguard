<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { Check, Minus } from '@lucide/svelte';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<DropdownMenuPrimitive.CheckboxItemProps, 'children'> & {
		children?: Snippet;
	};

	let {
		ref = $bindable(null),
		class: className,
		children: childContent,
		...restProps
	}: Props = $props();
</script>

<DropdownMenuPrimitive.CheckboxItem
	bind:ref
	data-slot="dropdown-menu-checkbox-item"
	class={cn(
		'relative flex cursor-default items-center gap-2 rounded-md py-1.5 pr-2 pl-8 text-sm outline-none select-none data-[disabled]:pointer-events-none data-[disabled]:opacity-50 data-[highlighted]:bg-muted data-[highlighted]:text-foreground [&_svg]:pointer-events-none [&_svg]:size-4 [&_svg]:shrink-0',
		className
	)}
	{...restProps}
>
	{#snippet children({ checked, indeterminate })}
		<span class="pointer-events-none absolute left-2 flex size-3.5 items-center justify-center">
			{#if indeterminate}
				<Minus class="size-3.5" aria-hidden="true" />
			{:else if checked}
				<Check class="size-3.5" aria-hidden="true" />
			{/if}
		</span>
		{@render childContent?.()}
	{/snippet}
</DropdownMenuPrimitive.CheckboxItem>
