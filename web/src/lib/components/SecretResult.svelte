<script lang="ts">
	import { SecretBuffer, copySecretToClipboard } from '#lib/secret-buffer';
	let { value }: { value: SecretBuffer } = $props();
	let visible = $state(true);
	let message = $state('');
	function hide() {
		value.wipe();
		visible = false;
	}
	$effect(() => {
		const current = value;
		visible = true;
		const timer = setTimeout(hide, 30_000);
		return () => {
			clearTimeout(timer);
			current.wipe();
		};
	});
</script>

{#if visible && !value.isWiped}
	<div class="secret-result">
		<p>One-time value. Hidden after 30 seconds.</p>
		<p>Copy leaves plaintext on your system clipboard; hiding does not clear it.</p>
		<pre>{value.toUtf8()}</pre>
		<button
			type="button"
			onclick={async () => {
				message = (await copySecretToClipboard(value)) ? 'Copied.' : 'Clipboard unavailable.';
			}}
		>
			Copy
		</button>
		<button type="button" onclick={hide}>Hide and wipe</button>
		<span role="status">{message}</span>
	</div>
{/if}
