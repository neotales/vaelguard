<script lang="ts">
	import { onDestroy, onMount } from 'svelte';
	import { SecretBuffer, encodeBytesToBase64 } from '#lib/secret-buffer';
	import { readFields, clearValues, downloadBlob, text, type Field } from '#lib/workflow';
	import { describeVaultError } from '#lib/vault-api';
	import SecretResult from './SecretResult.svelte';
	import { registerWorkflowWipe, wipeWorkflowSecrets } from '#lib/workflow-secrets';
	let {
		title,
		fields = [],
		submit,
		sensitive = false,
		secretField = '',
		publicFields = [],
		confirm = '',
		downloadName = '',
		disabled = false,
		oncomplete = () => {}
	}: {
		title: string;
		fields?: Field[];
		submit: (body: Record<string, unknown>) => Promise<unknown>;
		sensitive?: boolean;
		secretField?: string;
		publicFields?: string[];
		confirm?: string;
		downloadName?: string;
		disabled?: boolean;
		oncomplete?: () => void;
	} = $props();
	let values: Record<string, unknown> = {};
	let form: HTMLFormElement;
	let busy = $state(false);
	let reading = $state(0);
	let error = $state('');
	let result = $state('');
	let dirty = $state(false);
	let secret = $state<SecretBuffer | null>(null);
	let alive = true;
	let generation = 0;
	const fileTickets: Record<string, number> = {};
	function initialize() {
		clearValues(values);
		for (const field of fields)
			values[field.name] =
				field.type === 'secret'
					? SecretBuffer.fromUtf8('')
					: field.type === 'json' && typeof field.value !== 'string'
						? JSON.stringify(field.value)
						: (field.value ?? (field.type === 'checkbox' ? false : (field.options?.[0] ?? '')));
	}
	$effect(initialize);
	function clearSensitive() {
		generation++;
		secret?.wipe();
		secret = null;
		for (const field of fields) {
			const previous = values[field.name];
			if (previous instanceof SecretBuffer || field.type === 'secret' || field.type === 'file') {
				if (previous instanceof SecretBuffer) previous.wipe();
				values[field.name] = field.type === 'secret' ? SecretBuffer.fromUtf8('') : '';
				const control = form?.elements.namedItem(field.name);
				if (control instanceof HTMLInputElement || control instanceof HTMLTextAreaElement)
					control.value = '';
			}
		}
	}
	function dismiss() {
		wipeWorkflowSecrets();
		form?.reset();
		initialize();
		for (const field of fields) {
			const control = form?.elements.namedItem(field.name);
			if (control instanceof HTMLInputElement && control.type === 'checkbox')
				control.checked = Boolean(values[field.name]);
			else if (
				control instanceof HTMLInputElement ||
				control instanceof HTMLTextAreaElement ||
				control instanceof HTMLSelectElement
			)
				control.value =
					values[field.name] instanceof SecretBuffer ? '' : text(values[field.name] ?? '');
		}
		result = '';
		error = '';
		dirty = false;
	}
	async function fileChange(field: Field, input: HTMLInputElement) {
		const previous = values[field.name];
		if (previous instanceof SecretBuffer) previous.wipe();
		delete values[field.name];
		const fileTicket = (fileTickets[field.name] ?? 0) + 1;
		fileTickets[field.name] = fileTicket;
		const file = input.files?.[0];
		if (!file) return;
		if (file.size > (field.type === 'textfile' ? 128 * 1024 : 5 * 1024 * 1024)) {
			input.value = '';
			error = 'File is too large (5 MiB database/key file; 128 KiB CSR maximum).';
			return;
		}
		const ticket = generation;
		reading++;
		let bytes: Uint8Array | undefined;
		try {
			bytes = new Uint8Array(await file.arrayBuffer());
			if (alive && ticket === generation && fileTicket === fileTickets[field.name]) {
				values[field.name] =
					field.type === 'textfile'
						? new TextDecoder().decode(bytes)
						: SecretBuffer.fromUtf8(encodeBytesToBase64(bytes));
			}
		} catch {
			if (alive && ticket === generation && fileTicket === fileTickets[field.name]) {
				input.value = '';
				error = 'The file could not be read.';
			}
		} finally {
			bytes?.fill(0);
			if (alive) reading--;
		}
	}
	async function run() {
		if (disabled || busy || reading) return;
		if (confirm && !window.confirm(confirm)) return;
		let body: Record<string, unknown>;
		try {
			body = readFields(fields, values);
		} catch {
			wipeWorkflowSecrets();
			error = 'Check the numbers and JSON fields.';
			return;
		}
		wipeWorkflowSecrets();
		result = '';
		error = '';
		const ticket = ++generation;
		busy = true;
		try {
			const response = await submit(body);
			if (!alive || ticket !== generation) return;
			if (response instanceof Blob && downloadName) {
				downloadBlob(response, downloadName);
				result = 'Downloaded.';
			} else if (sensitive && response !== undefined) {
				if (secretField && typeof response === 'object' && response !== null) {
					const record = response as Record<string, unknown>;
					const value = record[secretField];
					if (typeof value !== 'string') throw new Error('Missing one-time value');
					secret = SecretBuffer.fromUtf8(value);
					delete record[secretField];
					const publicResult = Object.fromEntries(publicFields.map((key) => [key, record[key]]));
					result = publicFields.length ? JSON.stringify(publicResult, null, 2) : '';
				} else {
					secret = SecretBuffer.fromUtf8(
						typeof response === 'string' ? response : JSON.stringify(response, null, 2)
					);
				}
			} else result = response === undefined ? 'Completed.' : JSON.stringify(response, null, 2);
			oncomplete();
		} catch (cause) {
			if (alive && ticket === generation) error = describeVaultError(cause);
		} finally {
			for (const key of Object.keys(body)) delete body[key];
			if (alive) busy = false;
		}
	}
	onMount(() => registerWorkflowWipe(clearSensitive));
	onDestroy(() => {
		alive = false;
		generation++;
		clearValues(values);
		secret?.wipe();
		form?.reset();
	});
</script>

<form
	oninput={() => (dirty = true)}
	onchange={() => (dirty = true)}
	bind:this={form}
	class="workflow-form"
	class:workflow-danger={/^(Delete|Revoke|Reset)/.test(title)}
	onsubmit={(event) => {
		event.preventDefault();
		void run();
	}}
>
	<h3>{title}</h3>
	<fieldset class="workflow-fields" disabled={busy || disabled}>
		{#each fields as field (field.name)}
			<label>
				<span>{field.label}{field.optional ? ' (optional)' : ''}</span>
				{#if field.type === 'checkbox'}
					<input
						name={field.name}
						type="checkbox"
						checked={Boolean(field.value)}
						onchange={(e) => {
							wipeWorkflowSecrets();
							values[field.name] = e.currentTarget.checked;
						}}
					/>
				{:else if field.options}
					<select
						name={field.name}
						required={!field.optional}
						value={text(field.value ?? field.options[0])}
						onchange={(e) => {
							wipeWorkflowSecrets();
							values[field.name] = e.currentTarget.value;
						}}
					>
						{#each field.options as option (option)}<option value={option}>
								{field.optionLabels?.[option] ?? option}
							</option>{/each}
					</select>
				{:else if field.type === 'file' || field.type === 'textfile'}
					<input
						name={field.name}
						type="file"
						accept={field.accept}
						required={!field.optional}
						onchange={(e) => void fileChange(field, e.currentTarget)}
					/>
				{:else if field.type === 'json' || field.type === 'textarea'}
					<textarea
						name={field.name}
						rows={field.type === 'json' ? 9 : 4}
						required={!field.optional}
						value={field.type === 'json' && typeof field.value !== 'string'
							? JSON.stringify(field.value, null, 2)
							: text(field.value ?? '')}
						oninput={(e) => (values[field.name] = e.currentTarget.value)}></textarea>
				{:else}
					<input
						name={field.name}
						type={field.type === 'secret'
							? 'password'
							: field.type === 'number'
								? 'number'
								: 'text'}
						autocomplete={field.type === 'secret' ? 'off' : undefined}
						required={!field.optional}
						min={field.min}
						max={field.max}
						value={field.type === 'secret' ? '' : text(field.value ?? '')}
						oninput={(e) => {
							const previous = values[field.name];
							if (previous instanceof SecretBuffer) previous.wipe();
							values[field.name] =
								field.type === 'secret'
									? SecretBuffer.fromUtf8(e.currentTarget.value)
									: e.currentTarget.value;
						}}
					/>
				{/if}
			</label>
		{/each}
	</fieldset>
	<div class="workflow-actions">
		<button disabled={disabled || busy || reading > 0}>
			{busy ? 'Working…' : reading > 0 ? 'Reading file…' : title}
		</button>
		{#if dirty || error || result || secret}
			<button type="button" onclick={dismiss}>Dismiss and clear</button>
		{/if}
	</div>
	{#if error}<p role="alert">{error}</p>{/if}
	{#if result}<pre role="status">{result}</pre>{/if}
	{#if secret}<SecretResult value={secret} />{/if}
</form>
