<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<DropdownMenuPrimitive.TriggerProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<DropdownMenuPrimitive.Trigger
	bind:ref
	data-slot="dropdown-menu-trigger"
	class={cn(
		'inline-flex items-center justify-center rounded-md border border-transparent text-sm font-medium transition-colors outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none disabled:pointer-events-none disabled:opacity-50 data-[state=open]:bg-muted data-[state=open]:text-foreground',
		className
	)}
	{...restProps}
>
	{@render children?.()}
</DropdownMenuPrimitive.Trigger>
