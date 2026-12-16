<script lang="ts">
	/**
	 * Template-driven secret create/edit form (Mark 2).
	 *
	 * One form serves every built-in and custom template. Tree mode picks a
	 * group and a leaf key; Flat mode takes a full key and creates missing
	 * groups. Sealed values (primary value, notes, sealed fields) are held in
	 * SecretBuffers and wiped on cancel, submit, or destroy.
	 */
	import { onDestroy } from 'svelte';
	import { untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import {
		buildVgUri,
		humanize,
		isMandatorySealedTypeHint,
		parseTagPair,
		parseTags,
		pathSuggestions,
		type FieldTypeHint,
		type GroupTreeNode
	} from '#lib/hierarchy';
	import { SecretBuffer, wipeBuffers } from '#lib/secret-buffer';
	import {
		createSecret,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		updateSecret,
		type CreateSecretInput,
		type EncryptionMode,
		type GroupDto,
		type SecretDetailDto,
		type SecretFieldInput,
		type SecretFieldUpdateInput,
		type SecretSummaryDto,
		type SecretTagDto,
		type TemplateDto,
		type UpdateSecretInput
	} from '#lib/vault-api';

	type Props = {
		vaultId: string;
		vaultSlug: string;
		viewMode: 'tree' | 'flat';
		groups: GroupDto[];
		groupTree: GroupTreeNode[];
		items: SecretSummaryDto[];
		templates: TemplateDto[];
		initialGroupId?: string | null;
		editDetail?: SecretDetailDto | null;
		vaultEncryptionMode?: EncryptionMode | null;
		onclose: () => void;
		onsaved: (secret: SecretSummaryDto, isNew: boolean) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaultId,
		vaultSlug,
		viewMode,
		groups,
		groupTree,
		items,
		templates,
		initialGroupId = null,
		editDetail = null,
		vaultEncryptionMode = null,
		onclose,
		onsaved,
		onlocked,
		onunauthorized
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';
	const textareaClass =
		'w-full rounded-md border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';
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
	const RESERVED_KEYS = ['value', 'username', 'url', 'notes'];

	type FieldRow = {
		id: number;
		fieldKey: string;
		label: string;
		typeHint: FieldTypeHint;
		encrypted: boolean;
		required: boolean;
		fromTemplate: boolean;
		plainValue: string;
		sealedBuffer: SecretBuffer | null;
		existingFieldId?: string;
	};

	const isEditing = untrack(() => editDetail !== null);
	const compId = $props.id();
	let nextRowId = 1;

	function initialTemplate(): TemplateDto | null {
		if (editDetail) {
			return (
				templates.find(
					(t) =>
						t.secret_type === editDetail.secret.secret_type &&
						t.revision === editDetail.secret.template_revision
				) ?? null
			);
		}
		return (
			templates.find((t) => t.secret_type === 'login' && t.state === 'published') ??
			templates.find((t) => t.state === 'published') ??
			templates[0] ??
			null
		);
	}

	function buildRows(template: TemplateDto | null, detail: SecretDetailDto | null): FieldRow[] {
		const templateKeys = new SvelteSet<string>();
		const rows: FieldRow[] = [];
		if (template) {
			const customFields = template.fields
				.filter((field) => field.target === 'custom')
				.sort((a, b) => a.sort_order - b.sort_order);
			for (const field of customFields) {
				templateKeys.add(field.field_key);
				const existing = detail?.fields.find((f) => f.name === field.field_key);
				const encrypted = field.storage === 'sealed';
				rows.push({
					id: nextRowId++,
					fieldKey: field.field_key,
					label: field.label,
					typeHint: field.type_hint,
					encrypted,
					required: field.required,
					fromTemplate: true,
					plainValue: encrypted ? '' : (existing?.value ?? ''),
					sealedBuffer: encrypted ? SecretBuffer.fromUtf8('') : null,
					existingFieldId: existing?.field_id
				});
			}
		}
		if (detail) {
			const extra = detail.fields
				.filter((f) => !templateKeys.has(f.name))
				.sort((a, b) => a.sort_order - b.sort_order);
			for (const field of extra) {
				rows.push({
					id: nextRowId++,
					fieldKey: field.name,
					label: field.label ?? field.name,
					typeHint: field.type_hint,
					encrypted: field.encrypted,
					required: false,
					fromTemplate: false,
					plainValue: field.encrypted ? '' : (field.value ?? ''),
					sealedBuffer: field.encrypted ? SecretBuffer.fromUtf8('') : null,
					existingFieldId: field.field_id
				});
			}
		}
		return rows;
	}

	const firstTemplate = untrack(() => initialTemplate());
	let template = $state<TemplateDto | null>(firstTemplate);
	let fieldRows = $state<FieldRow[]>(untrack(() => buildRows(firstTemplate, editDetail)));
	const initialFieldKeys = untrack(() => (editDetail ? editDetail.fields.map((f) => f.name) : []));

	let selectedGroupId = $state<string | null>(
		untrack(() => editDetail?.secret.group_id ?? initialGroupId ?? null)
	);
	let leafKey = $state(untrack(() => editDetail?.secret.leaf_key ?? ''));
	let fullKey = $state(untrack(() => editDetail?.secret.key ?? ''));
	let username = $state(untrack(() => editDetail?.secret.username ?? ''));
	let url = $state(untrack(() => editDetail?.secret.url ?? ''));
	let tagsInput = $state(
		untrack(() =>
			editDetail ? editDetail.secret.tags.map((t) => `${t.key}=${t.value}`).join(', ') : ''
		)
	);

	let valueBuffer = $state<SecretBuffer>(SecretBuffer.fromUtf8(''));
	let notesBuffer = $state<SecretBuffer>(SecretBuffer.fromUtf8(''));
	let clearNotes = $state(false);

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	// Custom field adder state
	let newFieldKey = $state('');
	let newFieldLabel = $state('');
	let newFieldType = $state<FieldTypeHint>('text');
	let newFieldEncrypted = $state(false);

	const publishedTemplates = $derived(
		templates.filter(
			(t) =>
				t.state === 'published' ||
				(editDetail !== null &&
					t.secret_type === editDetail.secret.secret_type &&
					t.revision === editDetail.secret.template_revision)
		)
	);

	const selectedGroup = $derived(groups.find((g) => g.id === selectedGroupId) ?? null);
	const treeFullKey = $derived(
		selectedGroup
			? selectedGroup.full_prefix
				? `${selectedGroup.full_prefix}/${leafKey.trim()}`
				: leafKey.trim()
			: leafKey.trim()
	);
	const effectiveKey = $derived(viewMode === 'tree' ? treeFullKey : fullKey.trim());
	const vgPreview = $derived.by(() => {
		if (effectiveKey === '') return null;
		try {
			return buildVgUri(vaultSlug, effectiveKey);
		} catch {
			return null;
		}
	});

	/** Group prefix suggestions for the Flat mode key combobox. */
	function suggestGroupPrefixes(prefix: string): string[] {
		const all = pathSuggestions(groupTree, items);
		return prefix === '' ? all : all.filter((value) => value.startsWith(prefix));
	}
	const keySuggestions = $derived(suggestGroupPrefixes(''));

	/** Parse strict comma-separated `key=value` tags, throwing on the first bad entry. */
	function parseTagsInput(raw: string): SecretTagDto[] {
		const parts = raw
			.split(',')
			.map((part) => part.trim())
			.filter((part) => part !== '');
		return parseTags(parts).map((pair) => {
			const parsed = parseTagPair(pair);
			if (parsed === null) throw new Error('Invalid tag: expected strict key=value');
			return { key: parsed.key, value: parsed.value };
		});
	}
	const tagsError = $derived.by(() => {
		if (tagsInput.trim() === '') return null;
		try {
			parseTagsInput(tagsInput);
			return null;
		} catch {
			return 'Tags must use key=value form, separated by commas.';
		}
	});

	const templateByIndex = (value: string): TemplateDto | null => {
		const index = Number(value);
		return Number.isInteger(index) ? (publishedTemplates[index] ?? null) : null;
	};
	const templateIndex = $derived.by(() => {
		const current = template;
		if (!current) return -1;
		return publishedTemplates.findIndex(
			(t) => t.secret_type === current.secret_type && t.revision === current.revision
		);
	});

	const valueTargetField = $derived(template?.fields.find((f) => f.target === 'value') ?? null);
	const usernameLabel = $derived(
		template?.fields.find((f) => f.target === 'username')?.label ?? 'Username'
	);
	const urlLabel = $derived(template?.fields.find((f) => f.target === 'url')?.label ?? 'URL');
	const notesLabel = $derived(template?.fields.find((f) => f.target === 'notes')?.label ?? 'Notes');

	function setValueBuffer(text: string) {
		valueBuffer.wipe();
		valueBuffer = SecretBuffer.fromUtf8(text);
	}

	function setNotesBuffer(text: string) {
		notesBuffer.wipe();
		notesBuffer = SecretBuffer.fromUtf8(text);
	}

	function setRowBuffer(row: FieldRow, text: string) {
		row.sealedBuffer?.wipe();
		row.sealedBuffer = SecretBuffer.fromUtf8(text);
	}

	function allSealedBuffers(): SecretBuffer[] {
		const buffers: SecretBuffer[] = [valueBuffer, notesBuffer];
		for (const row of fieldRows) {
			if (row.sealedBuffer) buffers.push(row.sealedBuffer);
		}
		return buffers;
	}

	function wipeAll() {
		wipeBuffers(allSealedBuffers());
		valueBuffer = SecretBuffer.fromUtf8('');
		notesBuffer = SecretBuffer.fromUtf8('');
		for (const row of fieldRows) {
			if (row.sealedBuffer) row.sealedBuffer = SecretBuffer.fromUtf8('');
		}
	}

	function cancel() {
		wipeAll();
		onclose();
	}

	onDestroy(() => {
		wipeBuffers(allSealedBuffers());
	});

	function handleTemplateChange(value: string) {
		const next = templateByIndex(value);
		if (!next || next === template) return;
		const oldByKey = new Map(fieldRows.map((row) => [row.fieldKey, row]));
		const reused = new SvelteSet<number>();
		const rows = buildRows(next, editDetail).map((row) => {
			const old = oldByKey.get(row.fieldKey);
			if (!old) return row;
			reused.add(old.id);
			row.plainValue = old.plainValue;
			if (row.sealedBuffer && old.sealedBuffer) {
				row.sealedBuffer.wipe();
				row.sealedBuffer = old.sealedBuffer;
				old.sealedBuffer = null;
			}
			return row;
		});
		for (const old of fieldRows) {
			if (!reused.has(old.id)) old.sealedBuffer?.wipe();
		}
		template = next;
		fieldRows = rows;
	}

	function addCustomField() {
		errorMsg = null;
		const key = newFieldKey.trim();
		if (!/^[a-z][a-z0-9_]{0,63}$/.test(key)) {
			errorMsg =
				'Custom field key must start with a letter and contain only lowercase letters, digits, and underscores.';
			return;
		}
		if (RESERVED_KEYS.includes(key)) {
			errorMsg = `“${key}” is a reserved field name.`;
			return;
		}
		if (fieldRows.some((row) => row.fieldKey === key)) {
			errorMsg = `Field “${key}” already exists on this item.`;
			return;
		}
		if (
			template &&
			(template.fields.some((f) => f.field_key === key) ||
				template.aliases.some((a) => a.alias === key))
		) {
			errorMsg = `“${key}” conflicts with the selected template.`;
			return;
		}
		const encrypted = newFieldEncrypted || isMandatorySealedTypeHint(newFieldType);
		fieldRows = [
			...fieldRows,
			{
				id: nextRowId++,
				fieldKey: key,
				label: newFieldLabel.trim() === '' ? key : newFieldLabel.trim(),
				typeHint: newFieldType,
				encrypted,
				required: false,
				fromTemplate: false,
				plainValue: '',
				sealedBuffer: encrypted ? SecretBuffer.fromUtf8('') : null
			}
		];
		newFieldKey = '';
		newFieldLabel = '';
	}

	function removeFieldRow(row: FieldRow) {
		row.sealedBuffer?.wipe();
		fieldRows = fieldRows.filter((candidate) => candidate.id !== row.id);
	}

	function rowHasValue(row: FieldRow): boolean {
		return row.encrypted
			? row.sealedBuffer !== null && row.sealedBuffer.length > 0
			: row.plainValue !== '';
	}

	function assertMandatorySealed(row: FieldRow): void {
		if (isMandatorySealedTypeHint(row.typeHint) && !row.encrypted) {
			throw new Error(`${row.label} must be sealed.`);
		}
	}

	function buildCreateFields(): SecretFieldInput[] {
		const out: SecretFieldInput[] = [];
		fieldRows.forEach((row) => assertMandatorySealed(row));
		fieldRows.forEach((row, index) => {
			if (!rowHasValue(row)) {
				if (row.required) throw new Error(`${row.label} is required.`);
				return;
			}
			out.push({
				name: row.fieldKey,
				label: row.label,
				type_hint: row.typeHint,
				encrypted: row.encrypted,
				sort_order: index,
				value: row.encrypted ? (row.sealedBuffer ?? '') : row.plainValue
			});
		});
		return out;
	}

	function buildUpdateFields(): SecretFieldUpdateInput[] {
		const out: SecretFieldUpdateInput[] = [];
		fieldRows.forEach((row) => assertMandatorySealed(row));
		const currentKeys = new Set(fieldRows.map((row) => row.fieldKey));
		fieldRows.forEach((row, index) => {
			const base: SecretFieldInput = {
				name: row.fieldKey,
				label: row.label,
				type_hint: row.typeHint,
				encrypted: row.encrypted,
				sort_order: index,
				value: row.encrypted ? (row.sealedBuffer ?? '') : row.plainValue,
				field_id: row.existingFieldId
			};
			if (row.encrypted) {
				if (rowHasValue(row)) {
					out.push({ action: 'set', field: base });
				} else if (row.existingFieldId) {
					out.push({ action: 'keep', field: { field_key: row.fieldKey } });
				} else if (row.required) {
					throw new Error(`${row.label} is required.`);
				}
			} else if (row.fromTemplate || row.existingFieldId || row.plainValue !== '') {
				out.push({ action: 'set', field: base });
			}
		});
		for (const key of initialFieldKeys) {
			if (!currentKeys.has(key)) out.push({ action: 'clear', field: { field_key: key } });
		}
		return out;
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;
		if (!template) {
			errorMsg = 'No template is available.';
			return;
		}
		if (vaultEncryptionMode === 'client_e2ee_double') {
			errorMsg = 'This vault uses client E2EE. Create items with the CLI or desktop app.';
			return;
		}
		if (viewMode === 'tree' && leafKey.trim() === '') {
			errorMsg = `${template.leaf_label} is required.`;
			return;
		}
		if (viewMode === 'flat' && fullKey.trim() === '') {
			errorMsg = 'Key is required.';
			return;
		}
		if (!isEditing && valueBuffer.length === 0) {
			errorMsg = `${template.value_label} is required.`;
			return;
		}
		let tags: SecretTagDto[];
		try {
			tags = parseTagsInput(tagsInput);
		} catch {
			errorMsg = 'Tags must use strict key=value form (no bare tags), separated by commas.';
			return;
		}

		busy = true;
		try {
			let saved: SecretSummaryDto;
			if (editDetail) {
				let fields: SecretFieldUpdateInput[];
				try {
					fields = buildUpdateFields();
				} catch (fieldError) {
					errorMsg = fieldError instanceof Error ? fieldError.message : 'Check the fields.';
					busy = false;
					return;
				}
				const payload: UpdateSecretInput = {
					expected_row_version: editDetail.secret.row_version,
					username: username.trim() === '' ? null : username.trim(),
					url: url.trim() === '' ? null : url.trim(),
					tags,
					fields
				};
				if (viewMode === 'tree') {
					if (selectedGroupId === null) {
						payload.key = leafKey.trim();
						payload.create_missing_groups = false;
					} else {
						payload.group_id = selectedGroupId;
						payload.leaf_key = leafKey.trim();
					}
				} else {
					payload.key = fullKey.trim();
					payload.create_missing_groups = true;
				}
				if (valueBuffer.length > 0) payload.value = valueBuffer;
				if (clearNotes) payload.notes = null;
				else if (notesBuffer.length > 0) payload.notes = notesBuffer;
				saved = await updateSecret(vaultId, editDetail.secret.id, payload);
				wipeAll();
				onsaved(saved, false);
			} else {
				let fields: SecretFieldInput[];
				try {
					fields = buildCreateFields();
				} catch (fieldError) {
					errorMsg = fieldError instanceof Error ? fieldError.message : 'Check the fields.';
					busy = false;
					return;
				}
				const payload: CreateSecretInput = {
					secret_type: template.secret_type,
					template_revision: template.revision,
					username: username.trim() === '' ? undefined : username.trim(),
					url: url.trim() === '' ? undefined : url.trim(),
					tags,
					fields
				};
				if (viewMode === 'tree') {
					payload.group_id = selectedGroupId ?? undefined;
					payload.leaf_key = leafKey.trim();
				} else {
					payload.key = fullKey.trim();
					payload.create_missing_groups = true;
				}
				payload.value = valueBuffer;
				if (notesBuffer.length > 0) payload.notes = notesBuffer;
				saved = await createSecret(vaultId, payload);
				wipeAll();
				onsaved(saved, true);
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				wipeAll();
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				wipeAll();
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}
</script>

<section
	class="flex min-w-0 flex-col gap-4 border-t border-border pt-4"
	aria-label={isEditing ? 'Edit item' : 'New item'}
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h3 class="text-base font-semibold">
			{isEditing ? `Edit ${editDetail?.secret.leaf_key ?? 'item'}` : 'New item'}
		</h3>
		<Button type="button" size="sm" variant="ghost" disabled={busy} onclick={cancel}>Cancel</Button>
	</div>

	<form class="flex flex-col gap-4" onsubmit={handleSubmit}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div class="flex flex-col gap-1.5">
				<label for="{compId}-template" class="text-xs font-medium">Type</label>
				<select
					id="{compId}-template"
					class={selectClass}
					value={templateIndex}
					disabled={busy || isEditing || publishedTemplates.length === 0}
					onchange={(event) => handleTemplateChange(event.currentTarget.value)}
				>
					{#each publishedTemplates as option, index (index)}
						<option value={index}>{option.display_name}</option>
					{/each}
				</select>
				{#if isEditing}
					<span class="text-xs text-muted-foreground">The type is fixed for an existing item.</span>
				{/if}
			</div>

			{#if viewMode === 'tree'}
				<div class="flex flex-col gap-1.5">
					<label for="{compId}-group" class="text-xs font-medium">Group</label>
					<select
						id="{compId}-group"
						class={selectClass}
						bind:value={selectedGroupId}
						disabled={busy}
					>
						<option value={null}>Root</option>
						{#each groups as group (group.id)}
							<option value={group.id}>{group.full_prefix}</option>
						{/each}
					</select>
				</div>
				<div class="flex flex-col gap-1.5">
					<label for="{compId}-leaf" class="text-xs font-medium">
						{template?.leaf_label ?? 'Title'}
					</label>
					<Input id="{compId}-leaf" bind:value={leafKey} disabled={busy} required />
				</div>
			{:else}
				<div class="flex flex-col gap-1.5 sm:col-span-2">
					<label for="{compId}-key" class="text-xs font-medium">Key</label>
					<Input
						id="{compId}-key"
						bind:value={fullKey}
						list="{compId}-key-suggestions"
						class="font-mono text-xs"
						placeholder="prod/api/stripe-key"
						disabled={busy}
						required
					/>
					<datalist id="{compId}-key-suggestions">
						{#each keySuggestions as suggestion (suggestion)}
							<option value={suggestion}></option>
						{/each}
					</datalist>
					<span class="text-xs text-muted-foreground">
						Full key. Missing groups are created with this item.
					</span>
				</div>
			{/if}

			<div class="flex flex-col gap-1.5 sm:col-span-2" aria-label="Item address">
				<span class="text-xs font-medium">Address</span>
				{#if vgPreview}
					<code class="font-mono text-xs break-all">{vgPreview}</code>
				{:else if effectiveKey !== ''}
					<span class="text-xs text-muted-foreground">The address is not valid yet.</span>
				{:else}
					<span class="text-xs text-muted-foreground">The address preview appears here.</span>
				{/if}
			</div>
		</div>

		<div class="flex flex-col gap-1.5">
			<label for="{compId}-value" class="text-xs font-medium">
				{template?.value_label ?? 'Value'}
				{#if isEditing}<span class="font-normal text-muted-foreground">
						(leave empty to keep)
					</span>{/if}
			</label>
			<textarea
				id="{compId}-value"
				class={textareaClass}
				rows={3}
				spellcheck={false}
				autocomplete="off"
				placeholder={valueTargetField?.label ?? 'Value'}
				disabled={busy}
				oninput={(event) => setValueBuffer(event.currentTarget.value)}></textarea>
		</div>

		<div class="grid gap-3 sm:grid-cols-2">
			<div class="flex flex-col gap-1.5">
				<label for="{compId}-username" class="text-xs font-medium">{usernameLabel}</label>
				<Input id="{compId}-username" bind:value={username} autocomplete="off" disabled={busy} />
			</div>
			<div class="flex flex-col gap-1.5">
				<label for="{compId}-url" class="text-xs font-medium">{urlLabel}</label>
				<Input
					id="{compId}-url"
					bind:value={url}
					placeholder="https://example.com"
					autocomplete="off"
					disabled={busy}
				/>
			</div>
		</div>
		<p class="text-xs text-muted-foreground">
			Username and URL are stored as plain metadata and are never fetched by this page.
		</p>

		<div class="flex flex-col gap-1.5">
			<label for="{compId}-notes" class="text-xs font-medium">
				{notesLabel}
				{#if isEditing}<span class="font-normal text-muted-foreground">
						(leave empty to keep)
					</span>{/if}
			</label>
			<textarea
				id="{compId}-notes"
				class={textareaClass}
				rows={3}
				spellcheck={false}
				autocomplete="off"
				disabled={busy || clearNotes}
				oninput={(event) => setNotesBuffer(event.currentTarget.value)}></textarea>
			{#if isEditing}
				<label class="flex items-center gap-2 text-sm">
					<input type="checkbox" bind:checked={clearNotes} disabled={busy} />
					Clear notes
				</label>
			{/if}
		</div>

		<fieldset class="flex flex-col gap-3">
			<legend class="text-xs font-medium">Fields</legend>
			{#each fieldRows as row (row.id)}
				<div class="flex flex-col gap-1.5">
					<div class="flex items-center justify-between gap-2">
						<label for="{compId}-field-{row.id}" class="text-xs font-medium">
							{row.label}
							{#if row.required}<span class="text-muted-foreground">(required)</span>{/if}
							{#if row.encrypted}<span class="font-normal text-muted-foreground">
									(sealed)
								</span>{/if}
						</label>
						{#if !row.fromTemplate || isEditing}
							<Button
								type="button"
								size="xs"
								variant="ghost"
								class="text-destructive"
								disabled={busy}
								onclick={() => removeFieldRow(row)}
							>
								Remove
							</Button>
						{/if}
					</div>
					{#if row.encrypted}
						{#if row.typeHint === 'multiline' || row.typeHint === 'recovery_codes' || row.typeHint === 'passkey'}
							<textarea
								id="{compId}-field-{row.id}"
								class={textareaClass}
								rows={3}
								spellcheck={false}
								autocomplete="off"
								placeholder={isEditing && row.existingFieldId
									? 'Leave empty to keep the stored value'
									: ''}
								disabled={busy}
								oninput={(event) => setRowBuffer(row, event.currentTarget.value)}></textarea>
						{:else}
							<Input
								id="{compId}-field-{row.id}"
								type="password"
								autocomplete="off"
								placeholder={isEditing && row.existingFieldId
									? 'Leave empty to keep the stored value'
									: ''}
								disabled={busy}
								oninput={(event: Event & { currentTarget: HTMLInputElement }) =>
									setRowBuffer(row, event.currentTarget.value)}
							/>
						{/if}
					{:else if row.typeHint === 'multiline' || row.typeHint === 'ssh_public_key'}
						<textarea
							id="{compId}-field-{row.id}"
							class={textareaClass}
							rows={3}
							spellcheck={false}
							autocomplete="off"
							bind:value={row.plainValue}
							disabled={busy}></textarea>
					{:else}
						<Input
							id="{compId}-field-{row.id}"
							bind:value={row.plainValue}
							type={row.typeHint === 'date'
								? 'date'
								: row.typeHint === 'number'
									? 'number'
									: row.typeHint === 'url'
										? 'url'
										: row.typeHint === 'email'
											? 'email'
											: 'text'}
							disabled={busy}
						/>
					{/if}
				</div>
			{/each}

			<div class="flex flex-col gap-2 border-t border-border pt-3">
				<span class="text-xs font-medium">Add a custom field</span>
				<div class="grid gap-2 sm:grid-cols-2">
					<div class="flex flex-col gap-1">
						<label for="{compId}-new-key" class="text-xs text-muted-foreground">Field key</label>
						<Input
							id="{compId}-new-key"
							bind:value={newFieldKey}
							class="font-mono text-xs"
							placeholder="api_version"
							disabled={busy}
						/>
					</div>
					<div class="flex flex-col gap-1">
						<label for="{compId}-new-label" class="text-xs text-muted-foreground">
							Label (optional)
						</label>
						<Input id="{compId}-new-label" bind:value={newFieldLabel} disabled={busy} />
					</div>
					<div class="flex flex-col gap-1">
						<label for="{compId}-new-type" class="text-xs text-muted-foreground">Type</label>
						<select
							id="{compId}-new-type"
							class={selectClass}
							bind:value={newFieldType}
							disabled={busy}
							onchange={() => {
								if (isMandatorySealedTypeHint(newFieldType)) newFieldEncrypted = true;
							}}
						>
							{#each TYPE_HINTS as hint (hint)}
								<option value={hint}>{humanize(hint)}</option>
							{/each}
						</select>
					</div>
					<label class="flex items-center gap-2 text-sm">
						<input
							type="checkbox"
							bind:checked={newFieldEncrypted}
							disabled={busy || isMandatorySealedTypeHint(newFieldType)}
						/>
						Sealed
						{#if isMandatorySealedTypeHint(newFieldType)}
							<span class="text-xs text-muted-foreground">(always sealed)</span>
						{/if}
					</label>
				</div>
				<div>
					<Button
						type="button"
						size="sm"
						variant="outline"
						disabled={busy || newFieldKey.trim() === ''}
						onclick={addCustomField}
					>
						Add field
					</Button>
				</div>
			</div>
		</fieldset>

		<div class="flex flex-col gap-1.5">
			<label for="{compId}-tags" class="text-xs font-medium">Tags</label>
			<Input
				id="{compId}-tags"
				bind:value={tagsInput}
				placeholder="env=prod, team=ops"
				disabled={busy}
			/>
			{#if tagsError}
				<p class="text-xs text-destructive" role="alert">{tagsError}</p>
			{:else}
				<span class="text-xs text-muted-foreground">
					Strict key=value pairs, separated by commas.
				</span>
			{/if}
		</div>

		{#if vaultEncryptionMode === 'client_e2ee_double'}
			<p class="text-sm text-muted-foreground">
				This vault uses client E2EE. Create items with the CLI or desktop app.
			</p>
		{/if}
		{#if errorMsg}
			<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
		{/if}

		<div class="flex flex-wrap gap-2">
			<Button type="submit" disabled={busy || vaultEncryptionMode === 'client_e2ee_double'}>
				{busy ? 'Saving…' : isEditing ? 'Save changes' : 'Create item'}
			</Button>
			<Button type="button" variant="outline" disabled={busy} onclick={cancel}>Cancel</Button>
		</div>
	</form>
</section>
