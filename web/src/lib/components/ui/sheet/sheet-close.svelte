<script lang="ts">
	import { Dialog as SheetPrimitive } from 'bits-ui';

	let { ...restProps }: SheetPrimitive.CloseProps = $props();
</script>

<SheetPrimitive.Close data-slot="sheet-close" {...restProps} />
