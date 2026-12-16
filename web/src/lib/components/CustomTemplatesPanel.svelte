<script lang="ts">
	/**
	 * Custom secret templates: list built-ins and scope templates, publish a
	 * new custom template from the same field descriptor shape the built-ins
	 * use, and retire a published custom revision.
	 */
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { humanize, isMandatorySealedTypeHint, type FieldTypeHint } from '#lib/hierarchy';
	import {
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listTemplates,
		publishTemplate,
		retireTemplate,
		type FieldStorage,
		type TemplateDto,
		type TemplateFieldTarget
	} from '#lib/vault-api';

	type Props = {
		onannounce?: (message: string) => void;
		onlocked?: () => void;
		onunauthorized?: () => void;
	};

	let { onannounce = () => {}, onlocked = () => {}, onunauthorized = () => {} }: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	const TYPE_HINTS: FieldTypeHint[] = [
		'text',
		'secret',
		'password',
		'date',
		'number',
		'totp',
		'hotp',
		'url',
		'email',
		'multiline',
		'passkey',
		'recovery_codes',
		'ssh_public_key'
	];
	const TARGETS: TemplateFieldTarget[] = ['value', 'username', 'url', 'notes', 'custom'];

	type FieldRow = {
		id: number;
		field_key: string;
		target: TemplateFieldTarget;
		label: string;
		type_hint: FieldTypeHint;
		storage: FieldStorage;
		required: boolean;
		featured: boolean;
	};
	type AliasRow = { id: number; alias: string; field_key: string };

	let templates = $state<TemplateDto[]>([]);
	let loading = $state(true);
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let noticeMsg = $state<string | null>(null);
	let confirmRetireKey = $state<string | null>(null);
	let showCreate = $state(false);

	let displayName = $state('');
	let leafLabel = $state('Title');
	let valueLabel = $state('Value');
	let fieldRows = $state<FieldRow[]>([
		{
			id: 1,
			field_key: 'value',
			target: 'value',
			label: 'Value',
			type_hint: 'password',
			storage: 'sealed',
			required: true,
			featured: true
		}
	]);
	let aliasRows = $state<AliasRow[]>([]);
	let nextRowId = 2;

	const builtins = $derived(templates.filter((t) => t.owner_scope_id === null));
	const customs = $derived(templates.filter((t) => t.owner_scope_id !== null));

	function fail(error: unknown) {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return;
		}
		if (isLockedError(error)) {
			onlocked();
			return;
		}
		errorMsg = describeVaultError(error);
	}

	async function load() {
		loading = true;
		errorMsg = null;
		try {
			templates = await listTemplates({ include_retired: true });
		} catch (error) {
			fail(error);
		} finally {
			loading = false;
		}
	}

	$effect(() => {
		void load();
	});

	function addFieldRow() {
		if (fieldRows.length >= 64) return;
		fieldRows = [
			...fieldRows,
			{
				id: nextRowId++,
				field_key: '',
				target: 'custom',
				label: '',
				type_hint: 'text',
				storage: 'plain',
				required: false,
				featured: false
			}
		];
	}

	function removeFieldRow(id: number) {
		fieldRows = fieldRows.filter((row) => row.id !== id);
		aliasRows = aliasRows.filter((row) =>
			fieldRows.some((field) => field.field_key === row.field_key)
		);
	}

	function addAliasRow() {
		aliasRows = [
			...aliasRows,
			{ id: nextRowId++, alias: '', field_key: fieldRows[0]?.field_key ?? '' }
		];
	}

	function removeAliasRow(id: number) {
		aliasRows = aliasRows.filter((row) => row.id !== id);
	}

	function storageFor(row: FieldRow): FieldStorage {
		return isMandatorySealedTypeHint(row.type_hint) ? 'sealed' : row.storage;
	}

	function generateCustomType(): string {
		const uuid =
			typeof crypto !== 'undefined' && 'randomUUID' in crypto
				? crypto.randomUUID().replaceAll('-', '')
				: Array.from({ length: 32 }, () => Math.floor(Math.random() * 16).toString(16)).join('');
		return `custom_${uuid.slice(0, 32)}`;
	}

	async function handlePublish(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;
		noticeMsg = null;
		if (displayName.trim() === '' || leafLabel.trim() === '' || valueLabel.trim() === '') {
			errorMsg = 'Display name, name label, and value label are required.';
			return;
		}
		const seen = new SvelteSet<string>();
		for (const row of fieldRows) {
			const key = row.field_key.trim();
			if (!/^[a-z][a-z0-9_]{0,63}$/.test(key)) {
				errorMsg = `Field key “${key || '(empty)'}” must start with a letter and contain only lowercase letters, digits, and underscores.`;
				return;
			}
			if (seen.has(key)) {
				errorMsg = `Duplicate field key: ${key}.`;
				return;
			}
			seen.add(key);
		}
		busy = true;
		try {
			const created = await publishTemplate({
				secret_type: generateCustomType(),
				revision: 1,
				owner_scope_id: null,
				display_name: displayName.trim(),
				leaf_label: leafLabel.trim(),
				value_label: valueLabel.trim(),
				state: 'published',
				fields: fieldRows.map((row, index) => ({
					field_key: row.field_key.trim(),
					target: row.target,
					label: row.label.trim() === '' ? row.field_key.trim() : row.label.trim(),
					type_hint: row.type_hint,
					storage: storageFor(row),
					required: row.required,
					featured: row.featured,
					sort_order: index
				})),
				aliases: aliasRows
					.filter((row) => row.alias.trim() !== '' && row.field_key.trim() !== '')
					.map((row) => ({ alias: row.alias.trim(), field_key: row.field_key.trim() }))
			});
			onannounce(`Published template ${created.display_name}.`);
			displayName = '';
			showCreate = false;
			await load();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleRetire(template: TemplateDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await retireTemplate(template.secret_type, template.revision);
			confirmRetireKey = null;
			noticeMsg = `Retired ${template.display_name} revision ${template.revision}. Existing items remain readable.`;
			onannounce(noticeMsg);
			await load();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}
</script>

<section class="flex min-w-0 flex-col gap-5" aria-label="Secret templates">
	<div class="flex flex-wrap items-center justify-between gap-2">
		<div>
			<h2 class="text-base font-semibold">Secret templates</h2>
			<p class="mt-1 text-sm text-muted-foreground">
				Templates define the fields shown when an item is created. Built-in templates cannot be
				changed.
			</p>
		</div>
		<div class="flex gap-2">
			<Button
				type="button"
				size="sm"
				variant="outline"
				disabled={loading || busy}
				onclick={() => void load()}
			>
				Refresh
			</Button>
			<Button type="button" size="sm" disabled={busy} onclick={() => (showCreate = !showCreate)}>
				{showCreate ? 'Close' : 'New template'}
			</Button>
		</div>
	</div>

	{#if errorMsg}
		<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
	{/if}
	{#if noticeMsg}
		<p class="text-sm text-muted-foreground" role="status">{noticeMsg}</p>
	{/if}

	{#if showCreate}
		<form class="flex flex-col gap-4 border-t border-border pt-4" onsubmit={handlePublish}>
			<h3 class="text-sm font-semibold">Publish a custom template</h3>
			<div class="grid gap-3 sm:grid-cols-3">
				<div class="flex flex-col gap-1.5">
					<label for="tpl-display-name" class="text-xs font-medium">Display name</label>
					<Input id="tpl-display-name" bind:value={displayName} disabled={busy} required />
				</div>
				<div class="flex flex-col gap-1.5">
					<label for="tpl-leaf-label" class="text-xs font-medium">Name label</label>
					<Input id="tpl-leaf-label" bind:value={leafLabel} disabled={busy} required />
				</div>
				<div class="flex flex-col gap-1.5">
					<label for="tpl-value-label" class="text-xs font-medium">Value label</label>
					<Input id="tpl-value-label" bind:value={valueLabel} disabled={busy} required />
				</div>
			</div>

			<fieldset class="flex flex-col gap-2">
				<legend class="text-xs font-medium">Fields</legend>
				{#each fieldRows as row, index (row.id)}
					<div
						class="grid grid-cols-1 gap-2 rounded-md border border-border p-2.5 sm:grid-cols-2 lg:grid-cols-4"
					>
						<div class="flex flex-col gap-1">
							<label for={`tpl-field-key-${row.id}`} class="text-xs text-muted-foreground">
								Field key
							</label>
							<Input
								id={`tpl-field-key-${row.id}`}
								bind:value={row.field_key}
								class="font-mono text-xs"
								disabled={busy}
								required
							/>
						</div>
						<div class="flex flex-col gap-1">
							<label for={`tpl-field-label-${row.id}`} class="text-xs text-muted-foreground">
								Label
							</label>
							<Input id={`tpl-field-label-${row.id}`} bind:value={row.label} disabled={busy} />
						</div>
						<div class="flex flex-col gap-1">
							<label for={`tpl-field-target-${row.id}`} class="text-xs text-muted-foreground">
								Target
							</label>
							<select
								id={`tpl-field-target-${row.id}`}
								class={selectClass}
								bind:value={row.target}
								disabled={busy}
							>
								{#each TARGETS as target (target)}
									<option value={target}>{humanize(target)}</option>
								{/each}
							</select>
						</div>
						<div class="flex flex-col gap-1">
							<label for={`tpl-field-hint-${row.id}`} class="text-xs text-muted-foreground">
								Type
							</label>
							<select
								id={`tpl-field-hint-${row.id}`}
								class={selectClass}
								bind:value={row.type_hint}
								disabled={busy}
								onchange={() => {
									if (isMandatorySealedTypeHint(row.type_hint)) row.storage = 'sealed';
								}}
							>
								{#each TYPE_HINTS as hint (hint)}
									<option value={hint}>{humanize(hint)}</option>
								{/each}
							</select>
						</div>
						<div class="flex flex-col gap-1">
							<label for={`tpl-field-storage-${row.id}`} class="text-xs text-muted-foreground">
								Storage
							</label>
							<select
								id={`tpl-field-storage-${row.id}`}
								class={selectClass}
								value={storageFor(row)}
								disabled={busy || isMandatorySealedTypeHint(row.type_hint)}
								onchange={(event) => (row.storage = event.currentTarget.value as FieldStorage)}
							>
								<option value="plain">Plain</option>
								<option value="sealed">Sealed</option>
							</select>
							{#if isMandatorySealedTypeHint(row.type_hint)}
								<span class="text-xs text-muted-foreground">Always sealed for this type.</span>
							{/if}
						</div>
						<label class="flex items-center gap-2 text-sm">
							<input type="checkbox" bind:checked={row.required} disabled={busy} />
							Required
						</label>
						<label class="flex items-center gap-2 text-sm">
							<input type="checkbox" bind:checked={row.featured} disabled={busy} />
							Show on the main form
						</label>
						<div>
							<Button
								type="button"
								size="sm"
								variant="ghost"
								class="text-destructive"
								disabled={busy || fieldRows.length <= 1}
								onclick={() => removeFieldRow(row.id)}
							>
								Remove field {index + 1}
							</Button>
						</div>
					</div>
				{/each}
				<div>
					<Button type="button" size="sm" variant="outline" disabled={busy} onclick={addFieldRow}>
						Add field
					</Button>
				</div>
			</fieldset>

			<fieldset class="flex flex-col gap-2">
				<legend class="text-xs font-medium">Aliases (optional)</legend>
				{#each aliasRows as row (row.id)}
					<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_auto]">
						<div class="flex flex-col gap-1">
							<label for={`tpl-alias-${row.id}`} class="text-xs text-muted-foreground">Alias</label>
							<Input
								id={`tpl-alias-${row.id}`}
								bind:value={row.alias}
								class="font-mono text-xs"
								disabled={busy}
								placeholder="password"
							/>
						</div>
						<div class="flex flex-col gap-1">
							<label for={`tpl-alias-field-${row.id}`} class="text-xs text-muted-foreground">
								For field
							</label>
							<select
								id={`tpl-alias-field-${row.id}`}
								class={selectClass}
								bind:value={row.field_key}
								disabled={busy}
							>
								{#each fieldRows as field (field.id)}
									<option value={field.field_key}>{field.field_key || '(unnamed)'}</option>
								{/each}
							</select>
						</div>
						<Button
							type="button"
							size="sm"
							variant="ghost"
							disabled={busy}
							onclick={() => removeAliasRow(row.id)}
						>
							Remove alias
						</Button>
					</div>
				{/each}
				<div>
					<Button type="button" size="sm" variant="outline" disabled={busy} onclick={addAliasRow}>
						Add alias
					</Button>
				</div>
			</fieldset>

			<div>
				<Button type="submit" disabled={busy}>{busy ? 'Publishing…' : 'Publish template'}</Button>
			</div>
		</form>
	{/if}

	<div class="flex flex-col gap-2">
		<h3 class="text-sm font-semibold">Custom templates ({customs.length})</h3>
		{#if loading}
			<p class="text-sm text-muted-foreground">Loading templates…</p>
		{:else if customs.length === 0}
			<p class="text-sm text-muted-foreground">No custom templates yet.</p>
		{:else}
			<ul class="divide-y divide-border">
				{#each customs as template (`${template.secret_type}:${template.revision}`)}
					<li class="flex flex-wrap items-center justify-between gap-2 py-2.5">
						<div class="min-w-0">
							<span class="text-sm font-medium">{template.display_name}</span>
							{#if template.state === 'retired'}
								<Badge variant="outline" class="ml-2">Retired</Badge>
							{/if}
							<p class="font-mono text-xs break-all text-muted-foreground">
								{template.secret_type} · revision {template.revision} · {template.fields.length} fields
							</p>
						</div>
						{#if template.state === 'published'}
							{#if confirmRetireKey === `${template.secret_type}:${template.revision}`}
								<div class="flex gap-2">
									<Button
										type="button"
										size="sm"
										variant="destructive"
										disabled={busy}
										onclick={() => void handleRetire(template)}
									>
										Confirm retire
									</Button>
									<Button
										type="button"
										size="sm"
										variant="ghost"
										disabled={busy}
										onclick={() => (confirmRetireKey = null)}
									>
										Cancel
									</Button>
								</div>
							{:else}
								<Button
									type="button"
									size="sm"
									variant="outline"
									disabled={busy}
									onclick={() =>
										(confirmRetireKey = `${template.secret_type}:${template.revision}`)}
								>
									Retire
								</Button>
							{/if}
						{/if}
					</li>
				{/each}
			</ul>
		{/if}
	</div>

	<div class="flex flex-col gap-2">
		<h3 class="text-sm font-semibold">Built-in templates ({builtins.length})</h3>
		{#if builtins.length === 0 && !loading}
			<p class="text-sm text-muted-foreground">No built-in templates returned.</p>
		{:else}
			<ul class="divide-y divide-border">
				{#each builtins as template (`${template.secret_type}:${template.revision}`)}
					<li class="py-2.5">
						<span class="text-sm font-medium">{template.display_name}</span>
						<p class="font-mono text-xs text-muted-foreground">
							{template.secret_type} · revision {template.revision} · {template.fields.length} fields
						</p>
					</li>
				{/each}
			</ul>
		{/if}
	</div>
</section>
