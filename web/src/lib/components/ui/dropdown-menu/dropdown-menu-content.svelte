<script lang="ts">
	import { DropdownMenu as DropdownMenuPrimitive } from 'bits-ui';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<DropdownMenuPrimitive.ContentProps, 'children'> & {
		children?: Snippet;
		portalProps?: DropdownMenuPrimitive.PortalProps;
	};

	let {
		ref = $bindable(null),
		class: className,
		align = 'start',
		sideOffset = 4,
		portalProps,
		children,
		...restProps
	}: Props = $props();
</script>

<DropdownMenuPrimitive.Portal {...portalProps}>
	<DropdownMenuPrimitive.Content
		bind:ref
		data-slot="dropdown-menu-content"
		{align}
		{sideOffset}
		class={cn(
			'z-[60] max-h-(--bits-menu-content-available-height) min-w-36 origin-(--bits-menu-content-transform-origin) overflow-x-hidden overflow-y-auto rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-popover p-1 text-popover-foreground shadow-lg outline-none data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2 data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-95 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-95',
			className
		)}
		{...restProps}
	>
		{@render children?.()}
	</DropdownMenuPrimitive.Content>
</DropdownMenuPrimitive.Portal>
