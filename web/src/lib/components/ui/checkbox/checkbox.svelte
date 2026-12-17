<script lang="ts">
	import { Checkbox as CheckboxPrimitive } from 'bits-ui';
	import { Check, Minus } from '@lucide/svelte';
	import { cn } from '#lib/utils.js';
	import type { Snippet } from 'svelte';

	type Props = Omit<CheckboxPrimitive.RootProps, 'children'> & { children?: Snippet };

	let { ref = $bindable(null), class: className, children, ...restProps }: Props = $props();
</script>

<CheckboxPrimitive.Root
	bind:ref
	data-slot="checkbox"
	class={cn(
		'group peer inline-flex size-4 shrink-0 items-center justify-center rounded-[4px] border [border-width:var(--vael-border-width,1px)] border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] text-primary-foreground shadow-none transition-colors outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/60 disabled:pointer-events-none disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive data-[state=checked]:border-primary data-[state=checked]:bg-primary data-[state=indeterminate]:border-primary data-[state=indeterminate]:bg-primary',
		className
	)}
	{...restProps}
>
	<Check class="hidden size-3.5 group-data-[state=checked]:block" aria-hidden="true" />
	<Minus class="hidden size-3.5 group-data-[state=indeterminate]:block" aria-hidden="true" />
	{@render children?.()}
</CheckboxPrimitive.Root>
