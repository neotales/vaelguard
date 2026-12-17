<script lang="ts">
	import { Dialog as SheetPrimitive } from 'bits-ui';
	import { X } from '@lucide/svelte';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';
	import SheetOverlay from './sheet-overlay.svelte';

	type Props = Omit<SheetPrimitive.ContentProps, 'children'> & {
		side?: 'right' | 'left';
		portalProps?: SheetPrimitive.PortalProps;
		showCloseButton?: boolean;
		children?: Snippet;
	};

	let {
		ref = $bindable(null),
		class: className,
		side = 'right',
		portalProps,
		showCloseButton = true,
		children,
		...restProps
	}: Props = $props();
</script>

<SheetPrimitive.Portal {...portalProps}>
	<SheetOverlay />
	<SheetPrimitive.Content
		bind:ref
		data-slot="sheet-content"
		data-side={side}
		class={cn(
			'fixed inset-y-0 z-50 flex h-dvh w-full flex-col gap-4 overflow-y-auto border-border bg-card p-5 text-sm text-card-foreground shadow-lg transition ease-in-out outline-none data-[state=closed]:animate-out data-[state=closed]:duration-300 data-[state=open]:animate-in data-[state=open]:duration-500 sm:w-[90vw] sm:max-w-xl',
			side === 'right'
				? 'right-0 border-l [border-left-width:var(--vael-border-width,1px)] data-[state=closed]:slide-out-to-right data-[state=open]:slide-in-from-right'
				: 'left-0 border-r [border-right-width:var(--vael-border-width,1px)] data-[state=closed]:slide-out-to-left data-[state=open]:slide-in-from-left',
			className
		)}
		{...restProps}
	>
		{@render children?.()}
		{#if showCloseButton}
			<SheetPrimitive.Close
				data-slot="sheet-close"
				class="absolute top-3 right-3 inline-flex size-7 items-center justify-center rounded-md border border-transparent text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none disabled:pointer-events-none"
				aria-label="Close"
			>
				<X class="size-4" aria-hidden="true" />
			</SheetPrimitive.Close>
		{/if}
	</SheetPrimitive.Content>
</SheetPrimitive.Portal>
