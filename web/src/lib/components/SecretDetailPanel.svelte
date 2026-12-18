<script lang="ts">
	/**
	 * Secret detail panel (Mark 2): metadata, on-demand value/notes/field
	 * reveals in SecretBuffers with auto-wipe, attachments, version history,
	 * trash/restore, and member share creation.
	 */
	import { onDestroy, untrack } from 'svelte';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { flatKeyForSecret, humanize } from '#lib/hierarchy';
	import { downloadBlob } from '#lib/workflow';
	import {
		copySecretToClipboard,
		createAutoWipeTimer,
		DEFAULT_REVEAL_WIPE_MS,
		SecretBuffer,
		wipeBuffers
	} from '#lib/secret-buffer';
	import {
		deleteSecret,
		deleteSecretAttachment,
		describeVaultError,
		downloadSecretAttachment,
		getSecret,
		isLockedError,
		isUnauthorizedError,
		listSecretAttachments,
		listSecretVersions,
		restoreSecret,
		restoreSecretVersion,
		revealSecret,
		revealSecretField,
		uploadSecretAttachment,
		wipeRevealedSecret,
		wipeRevealedSecretField,
		type AttachmentMetaDto,
		type EncryptionMode,
		type GroupDto,
		type InstanceFlavor,
		type RevealedSecret,
		type RevealedSecretField,
		type SecretDetailDto,
		type SecretFieldDto,
		type SecretSummaryDto,
		type SecretVersionSummaryDto,
		type TemplateDto
	} from '#lib/vault-api';
	import MemberShareModal from './MemberShareModal.svelte';

	type Props = {
		vaultId: string;
		vaultSlug: string;
		secretSummary: SecretSummaryDto;
		groups: GroupDto[];
		templates?: TemplateDto[];
		flavor?: InstanceFlavor | null;
		vaultEncryptionMode?: EncryptionMode | null;
		mePrincipalId?: string | null;
		onedit: (detail: SecretDetailDto) => void;
		onannounce: (message: string) => void;
		onmutated: (message: string) => void;
		ondeleted: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaultId,
		vaultSlug,
		secretSummary,
		groups,
		templates = [],
		flavor = null,
		vaultEncryptionMode = null,
		mePrincipalId = null,
		onedit,
		onannounce,
		onmutated,
		ondeleted,
		onlocked,
		onunauthorized
	}: Props = $props();

	let detail = $state<SecretDetailDto | null>(null);
	let versions = $state<SecretVersionSummaryDto[]>([]);
	let attachments = $state<AttachmentMetaDto[]>([]);
	let loadingDetail = $state(true);
	let loadSeq = 0;
	let opGen = 0;
	let attachmentGen = 0;

	function invalidateOps() {
		opGen++;
		busy = false;
	}
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let noticeMsg = $state<string | null>(null);
	let confirmTrash = $state(false);
	let confirmPurge = $state(false);
	let restoreVersionNum = $state<number | null>(null);
	let shareOpen = $state(false);

	let revealed = $state<RevealedSecret | null>(null);
	let notesVisible = $state(false);
	let remainingSecs = $state(0);
	let fieldReveals = $state<Record<string, RevealedSecretField>>({});
	let recoveryInputs = $state<Record<string, SecretBuffer>>({});

	let attachName = $state('');
	let attachFile = $state<File | null>(null);
	let attachBuffer = $state<SecretBuffer | null>(null);
	let attachInputEl = $state<HTMLInputElement | null>(null);
	let uploading = $state(false);
	let confirmDeleteAttachmentId = $state<string | null>(null);

	const fullKey = $derived(flatKeyForSecret(secretSummary, groups));
	const template = $derived(
		templates.find(
			(t) =>
				t.secret_type === secretSummary.secret_type &&
				t.revision === secretSummary.template_revision
		) ?? null
	);
	const typeLabel = $derived(template?.display_name ?? humanize(secretSummary.secret_type));
	const valueLabel = $derived(template?.value_label ?? 'Value');
	const sharingAvailable = $derived(
		(flavor === 'family' || flavor === 'business') && vaultEncryptionMode === 'server_sealed'
	);
	const shareUnavailableNote = $derived(
		flavor === 'user'
			? 'Member links are available on family and business instances.'
			: vaultEncryptionMode === 'client_e2ee_double'
				? 'Member links are available only for server-sealed items.'
				: null
	);
	const projectionOptions = $derived(
		detail
			? Array.from(
					new Set(['value', 'username', 'url', 'notes', ...detail.fields.map((f) => f.name)])
				)
			: []
	);

	const wipeTimer = createAutoWipeTimer(
		DEFAULT_REVEAL_WIPE_MS,
		(secs) => {
			remainingSecs = secs;
		},
		() => {
			const msg = 'Revealed values were hidden and wiped after 30 seconds.';
			hideAndWipe(msg);
			onannounce(msg);
		}
	);

	function wipeFieldReveals() {
		for (const entry of Object.values(fieldReveals)) wipeRevealedSecretField(entry);
		fieldReveals = {};
		for (const buffer of Object.values(recoveryInputs)) buffer.wipe();
		recoveryInputs = {};
	}

	function hideAndWipe(notice?: string) {
		// Invalidate in-flight reveals before wiping so a late response cannot
		// become visible after an explicit or timed hide.
		opGen++;
		busy = false;
		wipeTimer.cancel();
		if (revealed) wipeRevealedSecret(revealed);
		revealed = null;
		notesVisible = false;
		remainingSecs = 0;
		wipeFieldReveals();
		if (notice) noticeMsg = notice;
	}

	function wipeAttachmentInput() {
		attachmentGen++;
		wipeBuffers([attachBuffer]);
		attachBuffer = null;
		attachFile = null;
		attachName = '';
		if (attachInputEl) attachInputEl.value = '';
	}

	function fail(error: unknown): boolean {
		if (isUnauthorizedError(error)) {
			hideAndWipe();
			wipeAttachmentInput();
			onunauthorized();
			return true;
		}
		if (isLockedError(error)) {
			hideAndWipe();
			wipeAttachmentInput();
			onlocked();
			return true;
		}
		errorMsg = describeVaultError(error);
		return false;
	}

	async function loadDetail() {
		const seq = ++loadSeq;
		const targetVault = vaultId;
		const targetId = secretSummary.id;
		loadingDetail = true;
		errorMsg = null;
		try {
			const [d, v, a] = await Promise.all([
				getSecret(targetVault, targetId),
				listSecretVersions(targetVault, targetId),
				listSecretAttachments(targetVault, targetId)
			]);
			if (seq !== loadSeq) return;
			detail = d;
			versions = v;
			attachments = a;
		} catch (error) {
			if (seq !== loadSeq) return;
			fail(error);
		} finally {
			if (seq === loadSeq) loadingDetail = false;
		}
	}

	$effect(() => {
		const currentId = secretSummary.id;
		const currentRowVersion = secretSummary.row_version;
		const currentVault = vaultId;
		void currentId;
		void currentRowVersion;
		void currentVault;
		untrack(() => {
			invalidateOps();
			hideAndWipe();
			wipeAttachmentInput();
			noticeMsg = null;
			errorMsg = null;
			confirmTrash = false;
			confirmPurge = false;
			restoreVersionNum = null;
			shareOpen = false;
			confirmDeleteAttachmentId = null;
			void loadDetail();
		});
		return () => {
			untrack(() => {
				invalidateOps();
				hideAndWipe();
				wipeAttachmentInput();
			});
		};
	});

	onDestroy(() => {
		loadSeq++;
		invalidateOps();
		hideAndWipe();
		wipeAttachmentInput();
	});

	async function handleReveal() {
		if (busy) return;
		hideAndWipe();
		const gen = ++opGen;
		errorMsg = null;
		noticeMsg = null;
		busy = true;
		try {
			const result = await revealSecret(vaultId, secretSummary.id, {
				row_version: secretSummary.row_version
			});
			if (gen !== opGen) {
				wipeRevealedSecret(result);
				return;
			}
			// Per-field values are fetched on demand; drop the bulk field copies.
			for (const field of result.fields) field.value?.wipe();
			result.fields = [];
			revealed = result;
			notesVisible = false;
			wipeTimer.start();
		} catch (error) {
			if (gen !== opGen) return;
			fail(error);
		} finally {
			if (gen === opGen) busy = false;
		}
	}

	function fieldLabel(field: SecretFieldDto): string {
		const fromTemplate = template?.fields.find((f) => f.field_key === field.name);
		return fromTemplate?.label ?? field.label ?? field.name;
	}

	async function revealField(field: SecretFieldDto) {
		if (busy) return;
		const existing = fieldReveals[field.name];
		if (existing) {
			wipeRevealedSecretField(existing);
			const next = { ...fieldReveals };
			delete next[field.name];
			fieldReveals = next;
			return;
		}
		const gen = ++opGen;
		busy = true;
		errorMsg = null;
		try {
			const entry = await revealSecretField(vaultId, secretSummary.id, field.name, {
				consume: field.type_hint === 'totp' || field.type_hint === 'hotp',
				valueKind: 'text'
			});
			if (gen !== opGen) {
				wipeRevealedSecretField(entry);
				return;
			}
			fieldReveals = { ...fieldReveals, [field.name]: entry };
			wipeTimer.start();
			if (field.type_hint === 'hotp') {
				onmutated('HOTP code consumed.');
				await loadDetail();
			}
		} catch (error) {
			if (gen !== opGen) return;
			fail(error);
		} finally {
			if (gen === opGen) busy = false;
		}
	}

	function fieldRevealText(entry: RevealedSecretField): string {
		return entry.kind === 'text' || entry.kind === 'bytes'
			? entry.value.toUtf8()
			: entry.code.toUtf8();
	}

	function setRecoveryInput(fieldKey: string, value: string) {
		recoveryInputs[fieldKey]?.wipe();
		recoveryInputs = {
			...recoveryInputs,
			[fieldKey]: SecretBuffer.fromUtf8(value)
		};
	}

	async function consumeRecoveryCode(field: SecretFieldDto) {
		if (busy) return;
		const buffer = recoveryInputs[field.name];
		if (!buffer || buffer.length === 0) {
			errorMsg = 'Enter the recovery code to mark used.';
			return;
		}
		const gen = ++opGen;
		busy = true;
		errorMsg = null;
		let consumed: RevealedSecretField | null = null;
		try {
			consumed = await revealSecretField(vaultId, secretSummary.id, field.name, {
				consume: true,
				code: buffer
			});
			if (gen !== opGen) return;
			buffer.wipe();
			const nextInputs = { ...recoveryInputs };
			delete nextInputs[field.name];
			recoveryInputs = nextInputs;
			const existing = fieldReveals[field.name];
			if (existing) {
				wipeRevealedSecretField(existing);
				const next = { ...fieldReveals };
				delete next[field.name];
				fieldReveals = next;
			}
			noticeMsg = 'Recovery code marked used.';
			onmutated('Recovery code marked used.');
			if (consumed) {
				wipeRevealedSecretField(consumed);
				consumed = null;
			}
			await loadDetail();
		} catch (error) {
			if (gen !== opGen) return;
			fail(error);
		} finally {
			if (consumed) wipeRevealedSecretField(consumed);
			if (gen === opGen) busy = false;
		}
	}

	async function handleCopy(label: string, source: SecretBuffer | string) {
		const ok = await copySecretToClipboard(source);
		noticeMsg = ok ? `Copied ${label}.` : 'Clipboard write was blocked or unavailable.';
	}

	async function handleTrashOrPurge(purge: boolean) {
		if (busy || !detail) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteSecret(vaultId, detail.secret.id, {
				purge,
				expectedRowVersion: detail.secret.row_version
			});
			hideAndWipe();
			ondeleted(
				purge ? `Deleted ${detail.secret.leaf_key}.` : `Moved ${detail.secret.leaf_key} to trash.`
			);
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
			confirmPurge = false;
			confirmTrash = false;
		}
	}

	async function handleRestore() {
		if (busy || !detail) return;
		busy = true;
		errorMsg = null;
		try {
			await restoreSecret(vaultId, detail.secret.id, detail.secret.row_version);
			onmutated(`Restored ${detail.secret.leaf_key}.`);
			await loadDetail();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleRestoreVersion(version: SecretVersionSummaryDto) {
		if (busy || !detail) return;
		busy = true;
		errorMsg = null;
		try {
			await restoreSecretVersion(
				vaultId,
				detail.secret.id,
				version.row_version,
				detail.secret.row_version
			);
			hideAndWipe();
			restoreVersionNum = null;
			onmutated(`Restored version ${version.row_version} of ${detail.secret.leaf_key}.`);
			await loadDetail();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function slugifyAttachment(base: string): string {
		return base
			.toLowerCase()
			.replace(/[^a-z0-9._-]+/g, '-')
			.replace(/^-+|-+$/g, '')
			.replace(/\.+$/, '')
			.slice(0, 64);
	}

	async function handleAttachFile(event: Event) {
		const input = event.currentTarget as HTMLInputElement;
		const file = input.files?.[0] ?? null;
		wipeAttachmentInput();
		attachInputEl = input;
		if (!file) return;
		attachFile = file;
		if (attachName.trim() === '') {
			const stem = file.name.replace(/\.[^.]*$/, '');
			attachName = slugifyAttachment(stem);
		}
		const gen = attachmentGen;
		let bytes: Uint8Array | null = null;
		try {
			bytes = new Uint8Array(await file.arrayBuffer());
			if (gen !== attachmentGen) return;
			attachBuffer = SecretBuffer.fromBytes(bytes);
		} catch {
			if (gen !== attachmentGen) return;
			attachFile = null;
			input.value = '';
			errorMsg = 'The selected file could not be read.';
		} finally {
			bytes?.fill(0);
		}
	}

	async function handleUploadAttachment(event: SubmitEvent) {
		event.preventDefault();
		if (uploading || !attachFile || !attachBuffer) return;
		const name = attachName.trim();
		if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name) || name === '.' || name === '..') {
			errorMsg =
				'Attachment name must start with a letter or digit and contain only lowercase letters, digits, dots, underscores, and hyphens.';
			return;
		}
		uploading = true;
		errorMsg = null;
		try {
			await uploadSecretAttachment(vaultId, secretSummary.id, {
				name,
				filename: attachFile.name,
				media_type: attachFile.type === '' ? undefined : attachFile.type,
				data: attachBuffer
			});
			wipeAttachmentInput();
			noticeMsg = `Added attachment ${name}.`;
			onmutated(`Added attachment ${name}.`);
			await loadDetail();
		} catch (error) {
			fail(error);
		} finally {
			uploading = false;
		}
	}

	function sanitizeDownloadFilename(raw: string | null | undefined, fallback: string): string {
		const cleanPart = (value: string): string =>
			(value.split(/[\\/]/).pop() ?? '')
				// eslint-disable-next-line no-control-regex
				.replace(/[\u0000-\u001f\u007f-\u009f<>:"|?*]/gu, '')
				.trim()
				.replace(/^\.+/, '')
				.slice(0, 255);
		const cleaned = cleanPart(raw ?? '');
		if (cleaned !== '') return cleaned;
		const fallbackCleaned = cleanPart(fallback ?? '');
		return fallbackCleaned === '' ? 'attachment' : fallbackCleaned;
	}

	async function handleDownloadAttachment(attachment: AttachmentMetaDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			const blob = await downloadSecretAttachment(
				vaultId,
				secretSummary.id,
				attachment.attachment_id
			);
			downloadBlob(
				blob,
				sanitizeDownloadFilename(attachment.filename ?? attachment.name, attachment.name)
			);
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleDeleteAttachment(attachment: AttachmentMetaDto) {
		if (busy || !detail) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteSecretAttachment(
				vaultId,
				secretSummary.id,
				attachment.attachment_id,
				detail.secret.row_version
			);
			confirmDeleteAttachmentId = null;
			noticeMsg = `Deleted attachment ${attachment.name}.`;
			onmutated(`Deleted attachment ${attachment.name}.`);
			await loadDetail();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function openEdit() {
		if (!detail) return;
		hideAndWipe();
		wipeAttachmentInput();
		onedit(detail);
	}
</script>

<section class="flex min-w-0 flex-col gap-4" aria-label="Item details">
	<div class="flex flex-wrap items-start justify-between gap-2 pr-7">
		<div class="min-w-0">
			<div class="flex flex-wrap items-center gap-2">
				<h3 class="text-base font-semibold break-words">{secretSummary.leaf_key}</h3>
				{#if secretSummary.deleted_at}
					<Badge variant="destructive">Trashed</Badge>
				{/if}
				{#if secretSummary.disabled}
					<Badge variant="outline">Disabled</Badge>
				{/if}
			</div>
			<p class="mt-1 text-xs text-muted-foreground">
				{typeLabel}
				{#if vaultSlug}
					· <code class="font-mono">vk://{vaultSlug}/{fullKey}</code>
				{/if}
			</p>
		</div>
		<div class="flex flex-wrap items-center gap-1.5">
			{#if detail && !detail.secret.deleted_at}
				<Button size="sm" variant="outline" disabled={busy} onclick={openEdit}>Edit</Button>
			{/if}
			{#if detail?.secret.deleted_at}
				<Button size="sm" variant="outline" disabled={busy} onclick={() => void handleRestore()}>
					Restore
				</Button>
				{#if confirmPurge}
					<Button
						size="sm"
						variant="destructive"
						disabled={busy}
						onclick={() => void handleTrashOrPurge(true)}
					>
						Confirm delete
					</Button>
					<Button size="sm" variant="ghost" disabled={busy} onclick={() => (confirmPurge = false)}>
						Cancel
					</Button>
				{:else}
					<Button
						size="sm"
						variant="ghost"
						class="text-destructive"
						disabled={busy}
						onclick={() => (confirmPurge = true)}
					>
						Delete permanently
					</Button>
				{/if}
			{:else if detail}
				{#if confirmTrash}
					<Button
						size="sm"
						variant="destructive"
						disabled={busy}
						onclick={() => void handleTrashOrPurge(false)}
					>
						Confirm trash
					</Button>
					<Button size="sm" variant="ghost" disabled={busy} onclick={() => (confirmTrash = false)}>
						Cancel
					</Button>
				{:else}
					<Button
						size="sm"
						variant="ghost"
						class="text-destructive"
						disabled={busy}
						onclick={() => (confirmTrash = true)}
					>
						Trash
					</Button>
				{/if}
			{/if}
		</div>
	</div>

	{#if errorMsg}
		<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
	{/if}
	{#if noticeMsg}
		<p class="text-sm text-muted-foreground" role="status">{noticeMsg}</p>
	{/if}

	{#if loadingDetail}
		<p class="text-sm text-muted-foreground">Loading item…</p>
	{:else if detail}
		<dl class="grid grid-cols-1 gap-2 border-y border-border py-3 text-xs sm:grid-cols-2">
			<div>
				<dt class="text-muted-foreground">Key</dt>
				<dd class="font-mono break-all">{fullKey}</dd>
			</div>
			<div>
				<dt class="text-muted-foreground">Type</dt>
				<dd>{typeLabel}</dd>
			</div>
			{#if detail.secret.username}
				<div>
					<dt class="text-muted-foreground">Username</dt>
					<dd class="break-all">{detail.secret.username}</dd>
				</div>
			{/if}
			{#if detail.secret.url}
				<div>
					<dt class="text-muted-foreground">URL</dt>
					<dd class="font-mono break-all">{detail.secret.url}</dd>
				</div>
			{/if}
			{#if detail.secret.tags.length > 0}
				<div class="sm:col-span-2">
					<dt class="text-muted-foreground">Tags</dt>
					<dd class="mt-1 flex flex-wrap gap-1">
						{#each detail.secret.tags as tag (tag.key + '=' + tag.value)}
							<span class="rounded border border-border px-1.5 py-0.5 font-mono text-[11px]">
								{tag.key}={tag.value}
							</span>
						{/each}
					</dd>
				</div>
			{/if}
			<div>
				<dt class="text-muted-foreground">Version</dt>
				<dd class="font-mono">{detail.secret.row_version}</dd>
			</div>
			<div>
				<dt class="text-muted-foreground">Expires</dt>
				<dd class="font-mono">{detail.secret.expires_at ?? '—'}</dd>
			</div>
		</dl>

		<div class="flex flex-col gap-3 border-b border-border pb-4">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h4 class="text-sm font-semibold">{valueLabel}</h4>
				{#if revealed && remainingSecs > 0}
					<span class="text-xs text-muted-foreground" role="status">
						Hides in {remainingSecs}s
					</span>
				{/if}
			</div>
			{#if revealed}
				<div class="flex flex-col gap-2">
					<pre
						class="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{revealed.value.toUtf8()}</pre>
					<div class="flex flex-wrap gap-2">
						<Button
							type="button"
							size="xs"
							variant="outline"
							onclick={() => void handleCopy(valueLabel.toLowerCase(), revealed!.value)}
						>
							Copy
						</Button>
						<Button
							type="button"
							size="xs"
							variant="outline"
							onclick={() => {
								const msg = 'Revealed values hidden and wiped.';
								hideAndWipe(msg);
								onannounce(msg);
							}}
						>
							Hide and wipe
						</Button>
					</div>
				</div>
				<div class="flex flex-col gap-1.5">
					<span class="text-xs font-medium">Notes</span>
					{#if revealed.notes === null}
						<p class="text-xs text-muted-foreground">No notes on this item.</p>
					{:else if notesVisible}
						<pre
							class="max-h-48 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 text-xs break-words whitespace-pre-wrap">{revealed.notes.toUtf8()}</pre>
						<div>
							<Button
								type="button"
								size="xs"
								variant="outline"
								onclick={() => (notesVisible = false)}
							>
								Hide notes
							</Button>
						</div>
					{:else}
						<div>
							<Button
								type="button"
								size="xs"
								variant="outline"
								onclick={() => (notesVisible = true)}
							>
								Show notes
							</Button>
						</div>
					{/if}
				</div>
			{:else}
				<div>
					<Button
						type="button"
						size="sm"
						disabled={busy || detail.secret.deleted_at !== null}
						onclick={() => void handleReveal()}
					>
						{busy ? 'Revealing…' : 'Reveal value'}
					</Button>
				</div>
			{/if}
		</div>

		{#if detail.fields.length > 0}
			<div class="flex flex-col gap-2 border-b border-border pb-4">
				<h4 class="text-sm font-semibold">Fields</h4>
				<div class="flex flex-col divide-y divide-border">
					{#each detail.fields as field (field.name)}
						<div class="flex flex-wrap items-center justify-between gap-2 py-2">
							<div class="min-w-0 flex-1">
								<div class="text-xs text-muted-foreground">
									{fieldLabel(field)}
									{#if field.encrypted}<span>(sealed)</span>{/if}
								</div>
								{#if field.type_hint === 'ssh_public_key' && field.value}
									<div class="font-mono text-xs break-all whitespace-pre-wrap">{field.value}</div>
								{:else if !field.encrypted}
									<div class="font-mono text-xs break-all whitespace-pre-wrap">
										{field.value ?? '—'}
									</div>
								{:else if fieldReveals[field.name]}
									{@const entry = fieldReveals[field.name]}
									<div class="font-mono text-xs break-all whitespace-pre-wrap">
										{fieldRevealText(entry)}
									</div>
									{#if entry.kind === 'totp'}
										<p class="mt-0.5 text-xs text-muted-foreground">
											Period {entry.period}s · {entry.remaining_secs}s remaining
										</p>
									{:else if entry.kind === 'hotp'}
										<p class="mt-0.5 text-xs text-muted-foreground">Counter {entry.counter}</p>
									{:else if entry.kind === 'recovery_codes'}
										<p class="mt-0.5 text-xs text-muted-foreground">
											{entry.remaining} unused codes remain
										</p>
									{/if}
								{:else}
									<div class="font-mono text-xs text-muted-foreground">••••••••</div>
								{/if}
							</div>
							<div class="flex shrink-0 flex-wrap items-center gap-1.5">
								{#if field.type_hint === 'ssh_public_key' && field.value}
									<Button
										type="button"
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('public key', field.value ?? '')}
									>
										Copy
									</Button>
								{:else if field.encrypted}
									<Button
										type="button"
										size="xs"
										variant="outline"
										disabled={busy}
										onclick={() => void revealField(field)}
									>
										{fieldReveals[field.name]
											? 'Hide'
											: field.type_hint === 'totp'
												? 'Show code'
												: field.type_hint === 'hotp'
													? 'Show next code'
													: field.type_hint === 'recovery_codes'
														? 'Reveal a code'
														: 'Reveal'}
									</Button>
									{#if fieldReveals[field.name]}
										<Button
											type="button"
											size="xs"
											variant="outline"
											onclick={() =>
												void handleCopy(
													fieldLabel(field).toLowerCase(),
													fieldRevealText(fieldReveals[field.name])
												)}
										>
											Copy
										</Button>
									{/if}
								{/if}
							</div>
							{#if field.type_hint === 'recovery_codes' && field.encrypted}
								<div class="flex w-full flex-wrap items-center gap-2">
									<label class="sr-only" for="recovery-{field.name}">
										Recovery code to mark used
									</label>
									<Input
										id="recovery-{field.name}"
										placeholder="Recovery code to mark used"
										autocomplete="off"
										disabled={busy}
										oninput={(event: Event & { currentTarget: HTMLInputElement }) =>
											setRecoveryInput(field.name, event.currentTarget.value)}
									/>
									<Button
										type="button"
										size="xs"
										variant="outline"
										disabled={busy}
										onclick={() => void consumeRecoveryCode(field)}
									>
										Mark used
									</Button>
								</div>
							{/if}
						</div>
					{/each}
				</div>
			</div>
		{/if}

		<div class="flex flex-col gap-2 border-b border-border pb-4">
			<h4 class="text-sm font-semibold">Attachments ({attachments.length})</h4>
			{#if attachments.length === 0}
				<p class="text-xs text-muted-foreground">No attachments.</p>
			{:else}
				<ul class="flex flex-col divide-y divide-border">
					{#each attachments as attachment (attachment.attachment_id)}
						<li class="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
							<div class="min-w-0">
								<code class="font-mono">{attachment.name}</code>
								<span class="text-muted-foreground">
									· {attachment.filename ?? '—'} · {attachment.byte_len} bytes
								</span>
							</div>
							<div class="flex shrink-0 items-center gap-1.5">
								<Button
									type="button"
									size="xs"
									variant="outline"
									disabled={busy}
									onclick={() => void handleDownloadAttachment(attachment)}
								>
									Download
								</Button>
								{#if confirmDeleteAttachmentId === attachment.attachment_id}
									<Button
										type="button"
										size="xs"
										variant="destructive"
										disabled={busy}
										onclick={() => void handleDeleteAttachment(attachment)}
									>
										Confirm delete
									</Button>
									<Button
										type="button"
										size="xs"
										variant="ghost"
										disabled={busy}
										onclick={() => (confirmDeleteAttachmentId = null)}
									>
										Cancel
									</Button>
								{:else}
									<Button
										type="button"
										size="xs"
										variant="ghost"
										class="text-destructive"
										disabled={busy}
										onclick={() => (confirmDeleteAttachmentId = attachment.attachment_id)}
									>
										Delete
									</Button>
								{/if}
							</div>
						</li>
					{/each}
				</ul>
			{/if}
			{#if !detail.secret.deleted_at}
				<form class="flex flex-col gap-2" onsubmit={handleUploadAttachment}>
					<div class="grid gap-2 sm:grid-cols-2">
						<div class="flex flex-col gap-1">
							<label for="attach-name" class="text-xs font-medium">Attachment name</label>
							<Input
								id="attach-name"
								bind:value={attachName}
								class="font-mono text-xs"
								placeholder="report"
								disabled={uploading}
							/>
						</div>
						<div class="flex flex-col gap-1">
							<label for="attach-file" class="text-xs font-medium">File</label>
							<input
								id="attach-file"
								type="file"
								bind:this={attachInputEl}
								class="h-8 w-full min-w-0 text-xs"
								disabled={uploading}
								onchange={handleAttachFile}
							/>
						</div>
					</div>
					<div>
						<Button
							type="submit"
							size="sm"
							variant="outline"
							disabled={uploading || !attachFile || attachName.trim() === ''}
						>
							{uploading ? 'Uploading…' : 'Upload attachment'}
						</Button>
					</div>
				</form>
			{/if}
		</div>

		<div class="flex flex-col gap-2 border-b border-border pb-4">
			<h4 class="text-sm font-semibold">Sharing</h4>
			{#if sharingAvailable}
				<div>
					<Button
						type="button"
						size="sm"
						variant="outline"
						disabled={busy || detail.secret.deleted_at !== null}
						onclick={() => (shareOpen = true)}
					>
						Create member link
					</Button>
				</div>
			{:else if shareUnavailableNote}
				<p class="text-xs text-muted-foreground">{shareUnavailableNote}</p>
			{/if}
		</div>

		<div class="flex flex-col gap-2">
			<h4 class="text-sm font-semibold">Version history ({versions.length})</h4>
			{#if versions.length === 0}
				<p class="text-xs text-muted-foreground">No versions recorded.</p>
			{:else}
				<ul class="flex flex-col divide-y divide-border">
					{#each versions as version (version.row_version)}
						<li class="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
							<div class="flex flex-wrap items-center gap-2">
								<span class="font-medium">Version {version.row_version}</span>
								<span class="font-mono text-muted-foreground">{version.recorded_at}</span>
								<span class="font-mono text-muted-foreground">{version.leaf_key}</span>
								{#if version.disabled}
									<span class="text-muted-foreground">disabled</span>
								{/if}
								{#if version.deleted_at}
									<span class="text-destructive">trashed</span>
								{/if}
							</div>
							{#if restoreVersionNum === version.row_version}
								<div class="flex gap-1.5">
									<Button
										type="button"
										size="xs"
										variant="destructive"
										disabled={busy}
										onclick={() => void handleRestoreVersion(version)}
									>
										Confirm restore
									</Button>
									<Button
										type="button"
										size="xs"
										variant="ghost"
										disabled={busy}
										onclick={() => (restoreVersionNum = null)}
									>
										Cancel
									</Button>
								</div>
							{:else}
								<Button
									type="button"
									size="xs"
									variant="outline"
									disabled={busy || detail.secret.deleted_at !== null}
									onclick={() => (restoreVersionNum = version.row_version)}
								>
									Restore
								</Button>
							{/if}
						</li>
					{/each}
				</ul>
			{/if}
		</div>
	{/if}

	{#if shareOpen && sharingAvailable && detail}
		<MemberShareModal
			{vaultId}
			domain="secret"
			itemId={detail.secret.id}
			itemLabel={fullKey}
			pinnedRowVersion={detail.secret.row_version}
			{projectionOptions}
			{mePrincipalId}
			onclose={() => (shareOpen = false)}
			{onannounce}
			{onlocked}
			{onunauthorized}
		/>
	{/if}
</section>
