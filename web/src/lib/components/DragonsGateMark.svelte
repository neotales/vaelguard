<script lang="ts">
	let { class: className = 'size-6' }: { class?: string } = $props();
</script>

<svg
	class={className}
	viewBox="0 0 64 64"
	fill="none"
	stroke="currentColor"
	stroke-width="3"
	stroke-linecap="round"
	stroke-linejoin="round"
	aria-hidden="true"
>
	<path
		d="M12 54V30C12 18 20 10 32 7c12 3 20 11 20 23v24M8 54h48M19 54V32c0-8 5-14 13-17 8 3 13 9 13 17v22"
	/>
	<path
		d="M24 53V37c0-5 3-9 8-11 5 2 8 6 8 11v16M26 24l-5-6 1 10M38 24l5-6-1 10M27 36l5 3 5-3M32 39v7"
	/>
</svg>
