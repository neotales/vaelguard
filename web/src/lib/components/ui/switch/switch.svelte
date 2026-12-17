<script lang="ts">
	import { Switch as SwitchPrimitive } from 'bits-ui';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<SwitchPrimitive.RootProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<SwitchPrimitive.Root
	bind:ref
	data-slot="switch"
	class={cn(
		'peer inline-flex h-4 w-7 shrink-0 items-center rounded-full border [border-width:var(--vael-border-width,1px)] border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-0.5 transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 data-[state=checked]:border-primary data-[state=checked]:bg-primary',
		className
	)}
	{...restProps}
>
	<SwitchPrimitive.Thumb
		data-slot="switch-thumb"
		class="pointer-events-none block size-3 rounded-full bg-foreground transition-transform data-[state=checked]:translate-x-3 data-[state=checked]:bg-primary-foreground data-[state=unchecked]:translate-x-0"
	/>
	{@render children?.()}
</SwitchPrimitive.Root>
