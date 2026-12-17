<script lang="ts">
	/**
	 * Template-driven secret create/edit form (Mark 2).
	 *
	 * One form serves every built-in and custom template. Tree mode picks a
	 * group and a leaf key; Flat mode takes a full key and creates missing
	 * groups. Sealed values (primary value, notes, sealed fields) are held in
	 * SecretBuffers and wiped on cancel, submit, or destroy.
	 */
	import { onDestroy, untrack } from 'svelte';
	import { SvelteSet } from 'svelte/reactivity';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import { Textarea } from '#lib/components/ui/textarea/index.js';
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
		type FieldValueRule,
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
		vaultName?: string;
		viewMode: 'tree' | 'flat';
		groups: GroupDto[];
		groupTree: GroupTreeNode[];
		items: SecretSummaryDto[];
		templates: TemplateDto[];
		loadingTemplates?: boolean;
		templatesError?: string | null;
		onretrytemplates?: () => void;
		initialGroupId?: string | null;
		editDetail?: SecretDetailDto | null;
		vaultEncryptionMode?: EncryptionMode | null;
		onclose: () => void;
		onsaved: (secret: SecretSummaryDto, isNew: boolean) => void;
		onbusy?: (busy: boolean) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaultId,
		vaultSlug,
		vaultName = 'Vault',
		viewMode,
		groups,
		groupTree,
		items,
		templates,
		loadingTemplates = false,
		templatesError = null,
		onretrytemplates,
		initialGroupId = null,
		editDetail = null,
		vaultEncryptionMode = null,
		onclose,
		onsaved,
		onbusy,
		onlocked,
		onunauthorized
	}: Props = $props();

	const VAULT_PARENT = '__vault__';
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
	let active = true;

	function setBusy(next: boolean) {
		busy = next;
		if (active) onbusy?.(next);
	}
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

	function templateOptionValue(option: TemplateDto): string {
		return `${option.secret_type}@${option.revision}`;
	}
	const templateItems = $derived(
		publishedTemplates.map((option) => ({
			value: templateOptionValue(option),
			label: option.display_name
		}))
	);
	const templateByValue = (value: string): TemplateDto | null =>
		publishedTemplates.find((option) => templateOptionValue(option) === value) ?? null;

	$effect(() => {
		const available = publishedTemplates;
		if (available.length === 0) return;
		untrack(() => {
			if (template !== null) return;
			const next = initialTemplate();
			if (!next) return;
			template = next;
			fieldRows = buildRows(next, editDetail);
		});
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
		active = false;
		onbusy?.(false);
		wipeBuffers(allSealedBuffers());
	});

	function handleTemplateChange(value: string) {
		const next = templateByValue(value);
		if (!next || next === template) return;
		const oldByKey = new Map(fieldRows.map((row) => [row.fieldKey, row]));
		const transferred = new SvelteSet<SecretBuffer>();
		const rows = buildRows(next, editDetail).map((row) => {
			const old = oldByKey.get(row.fieldKey);
			if (!old) return row;
			row.plainValue = old.plainValue;
			if (row.sealedBuffer && old.sealedBuffer) {
				row.sealedBuffer.wipe();
				row.sealedBuffer = old.sealedBuffer;
				transferred.add(old.sealedBuffer);
				old.sealedBuffer = null;
			}
			return row;
		});
		for (const old of fieldRows) {
			if (old.sealedBuffer && !transferred.has(old.sealedBuffer)) {
				old.sealedBuffer.wipe();
				old.sealedBuffer = null;
			}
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

	function sshPublicKeyOptional(row: FieldRow): boolean {
		return (
			template?.secret_type === 'ssh' &&
			row.fieldKey === 'public_key' &&
			vaultEncryptionMode !== 'client_e2ee_double'
		);
	}

	function rowRequired(row: FieldRow): boolean {
		return row.required && !sshPublicKeyOptional(row);
	}

	function formatHint(
		typeHint: FieldTypeHint | undefined,
		rule: FieldValueRule | null | undefined,
		fieldKey: string
	): string {
		if (rule === 'date_month_only') return 'YYYY-MM';
		if (rule && typeof rule === 'object' && 'integer_range' in rule) {
			const { min, max } = rule.integer_range;
			if (fieldKey === 'port' || (min === 1 && max === 65_535)) return 'Port (1–65535)';
			return `${min}–${max}`;
		}
		if (typeHint === 'date') return 'YYYY-MM-DD';
		if (typeHint === 'number') {
			if (template?.secret_type === 'credit_card' || template?.secret_type === 'bank_account') {
				return 'Digits only';
			}
			return 'Number';
		}
		return '';
	}

	function fieldPlaceholder(row: FieldRow, keepStored: boolean): string {
		if (sshPublicKeyOptional(row)) return 'Auto-derived from private key if empty';
		if (keepStored) return 'Leave empty to keep the stored value';
		const rule = template?.fields.find((field) => field.field_key === row.fieldKey)?.value_rule;
		return formatHint(row.typeHint, rule, row.fieldKey);
	}

	const valuePlaceholder = $derived(
		formatHint(
			valueTargetField?.type_hint,
			valueTargetField?.value_rule,
			valueTargetField?.field_key ?? ''
		)
	);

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
				if (rowRequired(row)) throw new Error(`${row.label} is required.`);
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
				} else if (rowRequired(row)) {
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

		setBusy(true);
		try {
			let saved: SecretSummaryDto;
			if (editDetail) {
				let fields: SecretFieldUpdateInput[];
				try {
					fields = buildUpdateFields();
				} catch (fieldError) {
					errorMsg = fieldError instanceof Error ? fieldError.message : 'Check the fields.';
					setBusy(false);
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
				if (!active) return;
				wipeAll();
				onsaved(saved, false);
			} else {
				let fields: SecretFieldInput[];
				try {
					fields = buildCreateFields();
				} catch (fieldError) {
					errorMsg = fieldError instanceof Error ? fieldError.message : 'Check the fields.';
					setBusy(false);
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
				if (!active) return;
				wipeAll();
				onsaved(saved, true);
			}
		} catch (error) {
			if (!active) return;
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
			if (active) setBusy(false);
		}
	}
</script>

<section class="flex min-w-0 flex-col gap-4" aria-label={isEditing ? 'Edit item' : 'New item'}>
	<div class="flex flex-wrap items-center justify-between gap-2 pr-7">
		<h3 class="text-base font-semibold">
			{isEditing ? `Edit ${editDetail?.secret.leaf_key ?? 'item'}` : 'New item'}
		</h3>
		<Button type="button" size="sm" variant="ghost" disabled={busy} onclick={cancel}>Cancel</Button>
	</div>

	<form class="flex flex-col gap-4" onsubmit={handleSubmit}>
		<div class="grid gap-3 sm:grid-cols-2">
			<div class="flex flex-col gap-1.5">
				<Label for="{compId}-template" class="text-xs">Type</Label>
				{#if loadingTemplates && publishedTemplates.length === 0}
					<p class="text-xs text-muted-foreground">Loading types…</p>
				{:else if templatesError && publishedTemplates.length === 0}
					<p class="text-xs text-destructive" role="alert">{templatesError}</p>
					<Button type="button" size="xs" variant="outline" onclick={() => onretrytemplates?.()}>
						Retry
					</Button>
				{:else}
					<Select.Root
						type="single"
						value={template ? templateOptionValue(template) : ''}
						onValueChange={(value: string) => handleTemplateChange(value)}
						items={templateItems}
						disabled={busy || isEditing || publishedTemplates.length === 0}
					>
						<Select.Trigger id="{compId}-template" class="w-full">
							<span class="truncate">{template?.display_name ?? 'Select type'}</span>
						</Select.Trigger>
						<Select.Content strategy="fixed">
							{#each publishedTemplates as option (`${option.secret_type}:${option.revision}`)}
								<Select.Item value={templateOptionValue(option)} label={option.display_name}>
									{option.display_name}
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				{/if}
			</div>

			{#if viewMode === 'tree'}
				<div class="flex flex-col gap-1.5">
					<Label for="{compId}-group" class="text-xs">Group</Label>
					<Select.Root
						type="single"
						value={selectedGroupId ?? VAULT_PARENT}
						onValueChange={(value: string) => {
							selectedGroupId = value === VAULT_PARENT || value === '' ? null : value;
						}}
						disabled={busy}
					>
						<Select.Trigger id="{compId}-group" class="w-full">
							<span class="truncate">{selectedGroup?.full_prefix ?? vaultName}</span>
						</Select.Trigger>
						<Select.Content strategy="fixed">
							<Select.Item value={VAULT_PARENT} label={vaultName}>{vaultName}</Select.Item>
							{#each groups as group (group.id)}
								<Select.Item value={group.id} label={group.full_prefix}>
									{group.full_prefix}
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>
				<div class="flex flex-col gap-1.5">
					<Label for="{compId}-leaf" class="text-xs">
						{template?.leaf_label ?? 'Title'}
					</Label>
					<Input id="{compId}-leaf" bind:value={leafKey} disabled={busy} required />
				</div>
			{:else}
				<div class="flex flex-col gap-1.5 sm:col-span-2">
					<Label for="{compId}-key" class="text-xs">Key</Label>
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
				</div>
			{/if}

			{#if vgPreview || effectiveKey !== ''}
				<div class="flex flex-col gap-1.5 sm:col-span-2" aria-label="Item address">
					<span class="text-xs font-medium">Address</span>
					{#if vgPreview}
						<code class="font-mono text-xs break-all">{vgPreview}</code>
					{:else}
						<span class="text-xs text-muted-foreground">The address is not valid yet.</span>
					{/if}
				</div>
			{/if}
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="{compId}-value" class="text-xs">
				{template?.value_label ?? 'Value'}
				{#if isEditing}<span class="font-normal text-muted-foreground">
						(leave empty to keep)
					</span>{/if}
			</Label>
			<Textarea
				id="{compId}-value"
				class="font-mono text-xs"
				rows={3}
				spellcheck={false}
				autocomplete="off"
				placeholder={valuePlaceholder || (valueTargetField?.label ?? 'Value')}
				disabled={busy}
				oninput={(event: Event & { currentTarget: HTMLTextAreaElement }) =>
					setValueBuffer(event.currentTarget.value)}
			/>
		</div>

		<div class="grid gap-3 sm:grid-cols-2">
			<div class="flex flex-col gap-1.5">
				<Label for="{compId}-username" class="text-xs">{usernameLabel}</Label>
				<Input id="{compId}-username" bind:value={username} autocomplete="off" disabled={busy} />
			</div>
			<div class="flex flex-col gap-1.5">
				<Label for="{compId}-url" class="text-xs">{urlLabel}</Label>
				<Input
					id="{compId}-url"
					bind:value={url}
					placeholder="https://example.com"
					autocomplete="off"
					disabled={busy}
				/>
			</div>
		</div>

		<div class="flex flex-col gap-1.5">
			<Label for="{compId}-notes" class="text-xs">
				{notesLabel}
				{#if isEditing}<span class="font-normal text-muted-foreground">
						(leave empty to keep)
					</span>{/if}
			</Label>
			<Textarea
				id="{compId}-notes"
				class="font-mono text-xs"
				rows={3}
				spellcheck={false}
				autocomplete="off"
				disabled={busy || clearNotes}
				oninput={(event: Event & { currentTarget: HTMLTextAreaElement }) =>
					setNotesBuffer(event.currentTarget.value)}
			/>
			{#if isEditing}
				<div class="flex items-center gap-2">
					<Checkbox
						id="{compId}-clear-notes"
						checked={clearNotes}
						onCheckedChange={(checked: boolean) => (clearNotes = checked)}
						disabled={busy}
					/>
					<Label for="{compId}-clear-notes" class="text-sm font-normal">Clear notes</Label>
				</div>
			{/if}
		</div>

		<fieldset class="flex flex-col gap-3">
			<legend class="text-xs font-medium">Fields</legend>
			{#each fieldRows as row (row.id)}
				<div class="flex flex-col gap-1.5">
					<div class="flex items-center justify-between gap-2">
						<Label for="{compId}-field-{row.id}" class="text-xs">
							{row.label}
							{#if rowRequired(row)}<span class="text-muted-foreground">(required)</span>{/if}
							{#if row.encrypted}<span class="font-normal text-muted-foreground">
									(sealed)
								</span>{/if}
						</Label>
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
							<Textarea
								id="{compId}-field-{row.id}"
								class="font-mono text-xs"
								rows={3}
								spellcheck={false}
								autocomplete="off"
								placeholder={fieldPlaceholder(row, isEditing && Boolean(row.existingFieldId))}
								disabled={busy}
								oninput={(event: Event & { currentTarget: HTMLTextAreaElement }) =>
									setRowBuffer(row, event.currentTarget.value)}
							/>
						{:else}
							<Input
								id="{compId}-field-{row.id}"
								type="password"
								autocomplete="off"
								placeholder={fieldPlaceholder(row, isEditing && Boolean(row.existingFieldId))}
								disabled={busy}
								oninput={(event: Event & { currentTarget: HTMLInputElement }) =>
									setRowBuffer(row, event.currentTarget.value)}
							/>
						{/if}
					{:else if row.typeHint === 'multiline' || row.typeHint === 'ssh_public_key'}
						<Textarea
							id="{compId}-field-{row.id}"
							class="font-mono text-xs"
							rows={3}
							spellcheck={false}
							autocomplete="off"
							bind:value={row.plainValue}
							placeholder={fieldPlaceholder(row, false)}
							disabled={busy}
						/>
					{:else}
						<Input
							id="{compId}-field-{row.id}"
							bind:value={row.plainValue}
							placeholder={fieldPlaceholder(row, false)}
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
						<Label for="{compId}-new-key" class="text-xs text-muted-foreground">Field key</Label>
						<Input
							id="{compId}-new-key"
							bind:value={newFieldKey}
							class="font-mono text-xs"
							placeholder="api_version"
							disabled={busy}
						/>
					</div>
					<div class="flex flex-col gap-1">
						<Label for="{compId}-new-label" class="text-xs text-muted-foreground">
							Label (optional)
						</Label>
						<Input id="{compId}-new-label" bind:value={newFieldLabel} disabled={busy} />
					</div>
					<div class="flex flex-col gap-1">
						<Label for="{compId}-new-type" class="text-xs text-muted-foreground">Type</Label>
						<Select.Root
							type="single"
							value={newFieldType}
							onValueChange={(value: string) => {
								if (!value) return;
								newFieldType = value as FieldTypeHint;
								if (isMandatorySealedTypeHint(newFieldType)) newFieldEncrypted = true;
							}}
							disabled={busy}
						>
							<Select.Trigger id="{compId}-new-type" class="w-full">
								<span class="truncate">{humanize(newFieldType)}</span>
							</Select.Trigger>
							<Select.Content>
								{#each TYPE_HINTS as hint (hint)}
									<Select.Item value={hint} label={humanize(hint)}>{humanize(hint)}</Select.Item>
								{/each}
							</Select.Content>
						</Select.Root>
					</div>
					<div class="flex items-center gap-2">
						<Checkbox
							id="{compId}-new-sealed"
							checked={newFieldEncrypted || isMandatorySealedTypeHint(newFieldType)}
							onCheckedChange={(checked: boolean) => {
								if (!isMandatorySealedTypeHint(newFieldType)) newFieldEncrypted = checked;
							}}
							disabled={busy || isMandatorySealedTypeHint(newFieldType)}
						/>
						<Label for="{compId}-new-sealed" class="text-sm font-normal">
							Sealed
							{#if isMandatorySealedTypeHint(newFieldType)}
								<span class="text-xs text-muted-foreground">(always sealed)</span>
							{/if}
						</Label>
					</div>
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
			<Label for="{compId}-tags" class="text-xs">Tags</Label>
			<Input
				id="{compId}-tags"
				bind:value={tagsInput}
				placeholder="env=prod, team=ops"
				disabled={busy}
			/>
			{#if tagsError}
				<p class="text-xs text-destructive" role="alert">{tagsError}</p>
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
