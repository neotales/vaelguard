<script lang="ts">
	/**
	 * Custom secret templates: list built-ins and scope templates, publish a
	 * new custom template from the same field descriptor shape the built-ins
	 * use, and retire a published custom revision.
	 */
	import { SvelteSet } from 'svelte/reactivity';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import * as Sheet from '#lib/components/ui/sheet/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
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
	let retireTarget = $state<TemplateDto | null>(null);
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

	const builtins = $derived(templates.filter((template) => template.owner_scope_id === null));
	const customs = $derived(templates.filter((template) => template.owner_scope_id !== null));
	const aliasFieldCandidates = $derived(fieldRows.filter((field) => field.field_key.trim() !== ''));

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

	function blankFieldRows(): FieldRow[] {
		return [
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
		];
	}

	/** Drop the whole draft so a discarded or published sheet cannot be reused. */
	function resetDraft() {
		displayName = '';
		leafLabel = 'Title';
		valueLabel = 'Value';
		fieldRows = blankFieldRows();
		aliasRows = [];
		nextRowId = 2;
		errorMsg = null;
	}

	function openCreate() {
		resetDraft();
		noticeMsg = null;
		showCreate = true;
	}

	function closeCreate() {
		if (busy) return;
		resetDraft();
		showCreate = false;
	}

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
			resetDraft();
			showCreate = false;
			await load();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function openRetire(template: TemplateDto) {
		errorMsg = null;
		retireTarget = template;
	}

	async function handleRetire(template: TemplateDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await retireTemplate(template.secret_type, template.revision);
			retireTarget = null;
			const message = `Retired ${template.display_name} revision ${template.revision}. Existing items remain readable.`;
			noticeMsg = message;
			onannounce(message);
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
			<Button type="button" size="sm" disabled={busy} onclick={openCreate}>New template</Button>
		</div>
	</div>

	{#if errorMsg && !showCreate}
		<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
	{/if}
	{#if noticeMsg}
		<p class="text-sm text-muted-foreground" role="status">{noticeMsg}</p>
	{/if}

	<div class="flex flex-col gap-2">
		<h3 class="text-sm font-semibold">Custom templates ({customs.length})</h3>
		{#if loading}
			<p class="text-sm text-muted-foreground">Loading templates…</p>
		{:else if customs.length === 0}
			<p class="text-sm text-muted-foreground">No custom templates yet.</p>
		{:else}
			<div
				class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
			>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Name</Table.Head>
							<Table.Head>Type</Table.Head>
							<Table.Head>Revision</Table.Head>
							<Table.Head>Fields</Table.Head>
							<Table.Head>Status</Table.Head>
							<Table.Head class="text-right">Actions</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each customs as template (`${template.secret_type}:${template.revision}`)}
							<Table.Row>
								<Table.Cell class="text-sm font-medium">{template.display_name}</Table.Cell>
								<Table.Cell>
									<code class="font-mono text-xs">{template.secret_type}</code>
								</Table.Cell>
								<Table.Cell class="text-sm">{template.revision}</Table.Cell>
								<Table.Cell class="text-sm">{template.fields.length}</Table.Cell>
								<Table.Cell>
									{#if template.state === 'retired'}
										<Badge variant="outline">Retired</Badge>
									{/if}
								</Table.Cell>
								<Table.Cell>
									<div class="flex justify-end">
										{#if template.state === 'published'}
											<Button
												type="button"
												size="xs"
												variant="outline"
												disabled={busy}
												onclick={() => openRetire(template)}
											>
												Retire
											</Button>
										{/if}
									</div>
								</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>
		{/if}
	</div>

	<div class="flex flex-col gap-2">
		<h3 class="text-sm font-semibold">Built-in templates ({builtins.length})</h3>
		{#if builtins.length === 0 && !loading}
			<p class="text-sm text-muted-foreground">No built-in templates returned.</p>
		{:else if builtins.length > 0}
			<div
				class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
			>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Name</Table.Head>
							<Table.Head>Type</Table.Head>
							<Table.Head>Revision</Table.Head>
							<Table.Head>Fields</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each builtins as template (`${template.secret_type}:${template.revision}`)}
							<Table.Row>
								<Table.Cell class="text-sm font-medium">{template.display_name}</Table.Cell>
								<Table.Cell>
									<code class="font-mono text-xs">{template.secret_type}</code>
								</Table.Cell>
								<Table.Cell class="text-sm">{template.revision}</Table.Cell>
								<Table.Cell class="text-sm">{template.fields.length}</Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
			</div>
		{/if}
	</div>

	{#if showCreate}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeCreate();
			}}
		>
			<Sheet.Content side="right" class="sm:max-w-xl lg:max-w-2xl">
				<Sheet.Header>
					<Sheet.Title>New template</Sheet.Title>
					<Sheet.Description>Define the fields shown when an item is created.</Sheet.Description>
				</Sheet.Header>
				<form class="flex flex-col gap-4" onsubmit={handlePublish}>
					<div class="grid gap-3 sm:grid-cols-3">
						<div class="flex flex-col gap-1.5">
							<Label for="tpl-display-name" class="text-xs">Display name</Label>
							<Input id="tpl-display-name" bind:value={displayName} disabled={busy} required />
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="tpl-leaf-label" class="text-xs">Name label</Label>
							<Input id="tpl-leaf-label" bind:value={leafLabel} disabled={busy} required />
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="tpl-value-label" class="text-xs">Value label</Label>
							<Input id="tpl-value-label" bind:value={valueLabel} disabled={busy} required />
						</div>
					</div>

					<fieldset class="flex flex-col gap-2">
						<legend class="text-xs font-medium">Fields</legend>
						{#each fieldRows as row, index (row.id)}
							<div class="flex flex-col gap-2 border-b border-border pb-3 last:border-b-0">
								<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
									<div class="flex flex-col gap-1">
										<Label for={`tpl-field-key-${row.id}`} class="text-xs text-muted-foreground">
											Field key
										</Label>
										<Input
											id={`tpl-field-key-${row.id}`}
											bind:value={row.field_key}
											class="font-mono text-xs"
											disabled={busy}
											required
										/>
									</div>
									<div class="flex flex-col gap-1">
										<Label for={`tpl-field-label-${row.id}`} class="text-xs text-muted-foreground">
											Label
										</Label>
										<Input
											id={`tpl-field-label-${row.id}`}
											bind:value={row.label}
											disabled={busy}
										/>
									</div>
									<div class="flex flex-col gap-1">
										<Label for={`tpl-field-target-${row.id}`} class="text-xs text-muted-foreground">
											Target
										</Label>
										<Select.Root
											type="single"
											value={row.target}
											onValueChange={(value: string) => {
												if (value) row.target = value as TemplateFieldTarget;
											}}
											disabled={busy}
										>
											<Select.Trigger id={`tpl-field-target-${row.id}`} class="w-full">
												<span class="truncate">{humanize(row.target)}</span>
											</Select.Trigger>
											<Select.Content>
												{#each TARGETS as target (target)}
													<Select.Item value={target} label={humanize(target)}>
														{humanize(target)}
													</Select.Item>
												{/each}
											</Select.Content>
										</Select.Root>
									</div>
									<div class="flex flex-col gap-1">
										<Label for={`tpl-field-hint-${row.id}`} class="text-xs text-muted-foreground">
											Type
										</Label>
										<Select.Root
											type="single"
											value={row.type_hint}
											onValueChange={(value: string) => {
												if (!value) return;
												row.type_hint = value as FieldTypeHint;
												if (isMandatorySealedTypeHint(row.type_hint)) row.storage = 'sealed';
											}}
											disabled={busy}
										>
											<Select.Trigger id={`tpl-field-hint-${row.id}`} class="w-full">
												<span class="truncate">{humanize(row.type_hint)}</span>
											</Select.Trigger>
											<Select.Content>
												{#each TYPE_HINTS as hint (hint)}
													<Select.Item value={hint} label={humanize(hint)}>
														{humanize(hint)}
													</Select.Item>
												{/each}
											</Select.Content>
										</Select.Root>
									</div>
								</div>
								<div class="flex flex-wrap items-end gap-3">
									<div class="flex min-w-36 flex-col gap-1">
										<Label
											for={`tpl-field-storage-${row.id}`}
											class="text-xs text-muted-foreground"
										>
											Storage
										</Label>
										<Select.Root
											type="single"
											value={storageFor(row)}
											onValueChange={(value: string) => {
												if (value) row.storage = value as FieldStorage;
											}}
											disabled={busy || isMandatorySealedTypeHint(row.type_hint)}
										>
											<Select.Trigger id={`tpl-field-storage-${row.id}`} class="w-full">
												<span class="truncate">
													{storageFor(row) === 'sealed' ? 'Sealed' : 'Plain'}
												</span>
											</Select.Trigger>
											<Select.Content>
												<Select.Item value="plain" label="Plain">Plain</Select.Item>
												<Select.Item value="sealed" label="Sealed">Sealed</Select.Item>
											</Select.Content>
										</Select.Root>
									</div>
									<div class="flex items-center gap-2 pb-1">
										<Checkbox
											id={`tpl-field-required-${row.id}`}
											checked={row.required}
											onCheckedChange={(checked: boolean) => (row.required = checked)}
											disabled={busy}
										/>
										<Label for={`tpl-field-required-${row.id}`} class="text-sm font-normal">
											Required
										</Label>
									</div>
									<div class="flex items-center gap-2 pb-1">
										<Checkbox
											id={`tpl-field-featured-${row.id}`}
											checked={row.featured}
											onCheckedChange={(checked: boolean) => (row.featured = checked)}
											disabled={busy}
										/>
										<Label for={`tpl-field-featured-${row.id}`} class="text-sm font-normal">
											Show on the main form
										</Label>
									</div>
									<Button
										type="button"
										size="sm"
										variant="ghost"
										class="ml-auto text-destructive"
										disabled={busy || fieldRows.length <= 1}
										onclick={() => removeFieldRow(row.id)}
									>
										Remove field {index + 1}
									</Button>
								</div>
								{#if isMandatorySealedTypeHint(row.type_hint)}
									<p class="text-xs text-muted-foreground">Always sealed for this type.</p>
								{/if}
							</div>
						{/each}
						<div>
							<Button
								type="button"
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={addFieldRow}
							>
								Add field
							</Button>
						</div>
					</fieldset>

					<fieldset class="flex flex-col gap-2">
						<legend class="text-xs font-medium">Aliases (optional)</legend>
						{#each aliasRows as row (row.id)}
							<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
								<div class="flex flex-col gap-1">
									<Label for={`tpl-alias-${row.id}`} class="text-xs text-muted-foreground">
										Alias
									</Label>
									<Input
										id={`tpl-alias-${row.id}`}
										bind:value={row.alias}
										class="font-mono text-xs"
										disabled={busy}
										placeholder="password"
									/>
								</div>
								<div class="flex flex-col gap-1">
									<Label for={`tpl-alias-field-${row.id}`} class="text-xs text-muted-foreground">
										For field
									</Label>
									<Select.Root
										type="single"
										value={row.field_key}
										onValueChange={(value: string) => {
											if (value) row.field_key = value;
										}}
										disabled={busy}
									>
										<Select.Trigger id={`tpl-alias-field-${row.id}`} class="w-full">
											<span class="truncate">{row.field_key || '(unnamed)'}</span>
										</Select.Trigger>
										<Select.Content>
											{#each aliasFieldCandidates as field (field.id)}
												<Select.Item value={field.field_key} label={field.field_key}>
													{field.field_key}
												</Select.Item>
											{/each}
										</Select.Content>
									</Select.Root>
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
							<Button
								type="button"
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={addAliasRow}
							>
								Add alias
							</Button>
						</div>
					</fieldset>

					{#if errorMsg}
						<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
					{/if}
					<Sheet.Footer>
						<Button type="button" variant="outline" disabled={busy} onclick={closeCreate}>
							Cancel
						</Button>
						<Button type="submit" disabled={busy}>
							{busy ? 'Publishing…' : 'Publish template'}
						</Button>
					</Sheet.Footer>
				</form>
			</Sheet.Content>
		</Sheet.Root>
	{/if}

	<Dialog.Root
		open={retireTarget !== null}
		onOpenChange={(open: boolean) => {
			if (!open && !busy) retireTarget = null;
		}}
	>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>Retire template</Dialog.Title>
				<Dialog.Description>
					Retire “{retireTarget?.display_name}” revision {retireTarget?.revision}? Existing items
					remain readable.
				</Dialog.Description>
			</Dialog.Header>
			{#if errorMsg}
				<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
			{/if}
			<Dialog.Footer>
				<Button
					type="button"
					variant="outline"
					disabled={busy}
					onclick={() => (retireTarget = null)}
				>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					disabled={busy}
					onclick={() => retireTarget && void handleRetire(retireTarget)}
				>
					{busy ? 'Retiring…' : 'Retire'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>
</section>
