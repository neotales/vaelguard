<script lang="ts">
	/**
	 * Secret Detail Panel: metadata, cert expiry / key revocation badges,
	 * secret links (`cert_key`, etc.), masked Reveal backed by `SecretBuffer` with
	 * 30s auto-wipe, Copy, Hide & Wipe, Version History with per-version reveal,
	 * and trash / restore / purge controls.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Separator } from '#lib/components/ui/separator/index.js';
	import { humanize, parseTag } from '#lib/hierarchy';
	import {
		copySecretToClipboard,
		createAutoWipeTimer,
		DEFAULT_REVEAL_WIPE_MS,
		SecretBuffer,
		wipeBuffers
	} from '#lib/secret-buffer';
	import {
		createLink,
		deleteLink,
		deleteTypedSecret,
		describeVaultError,
		getTypedSecret,
		isLockedError,
		isUnauthorizedError,
		listTypedSecretVersions,
		restoreTypedSecret,
		revealTypedSecret,
		revealTypedSecretVersion,
		revokeKey,
		type KeyMetaDto,
		type RevealSecretResponseDto,
		type SecretDetailDto,
		type SecretLinkDto,
		type SecretLinkKind,
		type SecretSummaryDto,
		type SecretVersionMetaDto,
		type VaultPayloadDto
	} from '#lib/vault-api';

	type Props = {
		vaultId: string;
		secretSummary: SecretSummaryDto;
		vaultSecrets: SecretSummaryDto[];
		onedit: (detail: SecretDetailDto) => void;
		onannounce: (message: string) => void;
		onmutated: (message: string) => void;
		ondeleted: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	type SecretExtrasView = {
		urls: string[];
		notes: SecretBuffer;
		customFields: Array<{ name: string; kind: 'text' | 'hidden'; buffer: SecretBuffer }>;
	};

	type RevealedView =
		| ({ kind: 'secret_opaque'; buffer: SecretBuffer } & SecretExtrasView)
		| ({
				kind: 'secret_kv';
				fields: Array<{ name: string; buffer: SecretBuffer }>;
		  } & SecretExtrasView)
		| {
				kind: 'login';
				username: SecretBuffer;
				password: SecretBuffer;
				urls: string[];
				notes: SecretBuffer;
		  }
		| { kind: 'certificate'; encoding: string; leaf: SecretBuffer; chainCount: number }
		| {
				kind: 'key_generic';
				usage: string;
				visibility: string;
				algorithm: string;
				material: SecretBuffer;
		  }
		| {
				kind: 'key_unified';
				usage: string;
				keyKind: string;
				visibility: string;
				algorithm: string;
				publicKey?: string;
				privateKey?: SecretBuffer;
				comment: string;
		  }
		| {
				kind: 'key_ssh';
				usage: string;
				visibility: string;
				algorithm: string;
				alg: string;
				pubBlob: string;
				comment: string;
				privateParts: Array<{ label: string; buffer: SecretBuffer }>;
		  }
		| { kind: 'note'; body: SecretBuffer; tags: string[] }
		| { kind: 'e2ee_ciphertext'; dekId: string; dekEpoch: number; ciphertext: SecretBuffer };

	let {
		vaultId,
		secretSummary,
		vaultSecrets,
		onedit,
		onannounce,
		onmutated,
		ondeleted,
		onlocked,
		onunauthorized
	}: Props = $props();

	let detail = $state<SecretDetailDto | null>(null);
	let versions = $state<SecretVersionMetaDto[]>([]);
	let keyMetaById = $state<Record<string, KeyMetaDto>>({});
	let loadingDetail = $state(true);
	let detailRequestSeq = 0;
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let noticeMsg = $state<string | null>(null);
	let confirmPurge = $state(false);
	let confirmTrash = $state(false);
	let confirmRevoke = $state(false);

	// Link creation state
	let linkTargetId = $state('');
	let linkKind = $state<SecretLinkKind>('cert_key');

	// Revealed payload state (held strictly in SecretBuffer instances, never persisted)
	let revealedVersion = $state<number | null>(null);
	let revealedView = $state<RevealedView | null>(null);
	let remainingSecs = $state(0);
	let activeBuffers: SecretBuffer[] = [];

	const wipeTimer = createAutoWipeTimer(
		DEFAULT_REVEAL_WIPE_MS,
		(secs) => {
			remainingSecs = secs;
		},
		() => {
			const msg = 'Revealed secret auto-wiped after 30 seconds.';
			hideAndWipe(msg);
			onannounce(msg);
		}
	);

	function hideAndWipe(notice?: string) {
		wipeTimer.cancel();
		wipeBuffers(activeBuffers);
		activeBuffers = [];
		revealedView = null;
		revealedVersion = null;
		remainingSecs = 0;
		if (notice) noticeMsg = notice;
	}

	function trackBuffer(buf: SecretBuffer): SecretBuffer {
		activeBuffers.push(buf);
		return buf;
	}

	function buildRevealedView(res: RevealSecretResponseDto): RevealedView {
		if (res.encryption_mode === 'client_e2ee_double') {
			return {
				kind: 'e2ee_ciphertext',
				dekId: res.dek_id,
				dekEpoch: res.dek_epoch,
				ciphertext: trackBuffer(SecretBuffer.fromUtf8(res.inner_ciphertext))
			};
		}

		const p: VaultPayloadDto = res.payload;
		switch (p.kind) {
			case 'secret': {
				const extras: SecretExtrasView = {
					urls: [...(p.urls ?? [])],
					notes: trackBuffer(SecretBuffer.fromUtf8(p.notes ?? '')),
					customFields: (p.custom_fields ?? []).map((cf) => ({
						name: cf.name,
						kind: cf.kind,
						buffer: trackBuffer(SecretBuffer.fromUtf8(cf.value))
					}))
				};
				if (p.mode === 'opaque') {
					return {
						kind: 'secret_opaque',
						buffer: trackBuffer(SecretBuffer.fromBase64(p.value)),
						...extras
					};
				}
				return {
					kind: 'secret_kv',
					fields: p.fields.map((f) => ({
						name: f.name,
						buffer: trackBuffer(SecretBuffer.fromBase64(f.value))
					})),
					...extras
				};
			}
			case 'login':
				return {
					kind: 'login',
					username: trackBuffer(SecretBuffer.fromUtf8(p.username)),
					password: trackBuffer(SecretBuffer.fromUtf8(p.password)),
					urls: [...p.urls],
					notes: trackBuffer(SecretBuffer.fromUtf8(p.notes))
				};
			case 'certificate':
				return {
					kind: 'certificate',
					encoding: p.encoding,
					leaf: trackBuffer(SecretBuffer.fromBase64(p.leaf)),
					chainCount: p.chain.length
				};
			case 'key':
				if (p.body.format === 'generic_raw') {
					return {
						kind: 'key_generic',
						usage: p.key_usage,
						visibility: p.visibility,
						algorithm: p.algorithm,
						material: trackBuffer(SecretBuffer.fromBase64(p.body.bytes))
					};
				} else if (p.body.format === 'unified') {
					return {
						kind: 'key_unified',
						usage: p.key_usage,
						keyKind: p.body.key_kind,
						visibility: p.visibility,
						algorithm: p.algorithm,
						publicKey: p.body.public_key,
						privateKey: p.body.private_key
							? trackBuffer(SecretBuffer.fromBase64(p.body.private_key))
							: undefined,
						comment: p.body.comment
					};
				} else {
					const parts: Array<{ label: string; buffer: SecretBuffer }> = [];
					if (p.body.private) {
						if (p.body.private.alg === 'ed25519') {
							parts.push({
								label: 'Ed25519 Seed (hex)',
								buffer: trackBuffer(SecretBuffer.fromBase64(p.body.private.seed))
							});
						} else if (p.body.private.alg === 'ecdsa_nist_p256') {
							parts.push({
								label: 'P-256 Scalar (hex)',
								buffer: trackBuffer(SecretBuffer.fromBase64(p.body.private.scalar))
							});
						} else {
							parts.push({
								label: 'RSA e (base64)',
								buffer: trackBuffer(SecretBuffer.fromBase64(p.body.private.e_be))
							});
							parts.push({
								label: 'RSA p (base64)',
								buffer: trackBuffer(SecretBuffer.fromBase64(p.body.private.p_be))
							});
							parts.push({
								label: 'RSA q (base64)',
								buffer: trackBuffer(SecretBuffer.fromBase64(p.body.private.q_be))
							});
						}
					}
					return {
						kind: 'key_ssh',
						usage: p.key_usage,
						visibility: p.visibility,
						algorithm: p.algorithm,
						alg: p.body.alg,
						pubBlob: p.body.pub_blob,
						comment: p.body.comment,
						privateParts: parts
					};
				}
			case 'note':
				return {
					kind: 'note',
					body: trackBuffer(SecretBuffer.fromUtf8(p.body)),
					tags: [...p.tags]
				};
		}
	}

	async function loadDetailAndVersions() {
		const seq = ++detailRequestSeq;
		const targetVaultId = vaultId;
		const targetKind = secretSummary.secret_kind;
		const targetId = secretSummary.id;

		loadingDetail = true;
		errorMsg = null;
		try {
			const [d, v] = await Promise.all([
				getTypedSecret(targetVaultId, targetKind, targetId),
				listTypedSecretVersions(targetVaultId, targetKind, targetId)
			]);
			if (seq !== detailRequestSeq) return;
			detail = d;
			versions = v;
			linkKind =
				d.secret.secret_kind === 'certificate'
					? 'cert_key'
					: d.secret.secret_kind === 'login'
						? 'login_ssh_key'
						: 'rotates_with';
			linkTargetId = '';

			const activeKeys = vaultSecrets
				.filter((i) => i.secret_kind === 'key' && i.deleted_at === null && !i.disabled)
				.slice(0, 50);
			if (activeKeys.length > 0) {
				const keyDetails = await Promise.all(
					activeKeys.map((k) => getTypedSecret(targetVaultId, 'key', k.id).catch(() => null))
				);
				if (seq !== detailRequestSeq) return;
				const nextMeta: Record<string, KeyMetaDto> = {};
				for (const kd of keyDetails) {
					if (kd?.key_meta) {
						nextMeta[kd.secret.id] = kd.key_meta;
					}
				}
				keyMetaById = nextMeta;
			} else {
				keyMetaById = {};
			}
		} catch (error) {
			if (seq !== detailRequestSeq) return;
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			if (seq === detailRequestSeq) {
				loadingDetail = false;
			}
		}
	}

	$effect(() => {
		const _currentId = secretSummary.id;
		const _currentRowVer = secretSummary.row_version;
		void _currentId;
		void _currentRowVer;
		hideAndWipe();
		noticeMsg = null;
		confirmPurge = false;
		confirmTrash = false;
		confirmRevoke = false;
		void loadDetailAndVersions();
		return () => {
			hideAndWipe();
		};
	});

	async function handleReveal(versionNum?: number) {
		if (busy) return;
		hideAndWipe();
		errorMsg = null;
		noticeMsg = null;
		busy = true;
		try {
			const res =
				versionNum !== undefined
					? await revealTypedSecretVersion(
							vaultId,
							secretSummary.secret_kind,
							secretSummary.id,
							versionNum
						)
					: await revealTypedSecret(vaultId, secretSummary.secret_kind, secretSummary.id);
			revealedVersion = res.version_num;
			revealedView = buildRevealedView(res);
			wipeTimer.start();
			onannounce(`Revealed version v${res.version_num}; auto-wipes in 30 seconds.`);
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleCopy(label: string, source: SecretBuffer | string) {
		const ok = await copySecretToClipboard(source);
		noticeMsg = ok
			? `Copied ${label} to clipboard.`
			: 'Clipboard write was blocked or unavailable.';
	}

	async function handleTrashOrPurge(purge: boolean) {
		if (busy || !detail) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteTypedSecret(
				vaultId,
				detail.secret.secret_kind,
				detail.secret.id,
				detail.secret.row_version,
				purge
			);
			hideAndWipe();
			ondeleted(purge ? `Purged ${detail.secret.path}.` : `Moved ${detail.secret.path} to trash.`);
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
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
			await restoreTypedSecret(
				vaultId,
				detail.secret.secret_kind,
				detail.secret.id,
				detail.secret.row_version
			);
			onmutated(`Restored ${detail.secret.path}.`);
			await loadDetailAndVersions();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleRevokeKey() {
		if (busy || !detail?.key_meta) return;
		busy = true;
		errorMsg = null;
		try {
			await revokeKey(vaultId, detail.secret.id, detail.key_meta.row_version);
			hideAndWipe();
			confirmRevoke = false;
			onmutated(`Revoked key ${detail.secret.path}.`);
			await loadDetailAndVersions();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleAddLink(event: SubmitEvent) {
		event.preventDefault();
		if (busy || !detail || linkTargetId === '') return;
		const target = vaultSecrets.find((i) => i.id === linkTargetId);
		if (!target) return;

		busy = true;
		errorMsg = null;
		try {
			await createLink(vaultId, {
				link_kind: linkKind,
				source_id: detail.secret.id,
				source_kind: detail.secret.secret_kind,
				target_id: target.id,
				target_kind: target.secret_kind
			});
			linkTargetId = '';
			noticeMsg = `Linked to ${target.path}.`;
			await loadDetailAndVersions();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleDeleteLink(link: SecretLinkDto) {
		if (busy) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteLink(vaultId, link);
			noticeMsg = 'Removed secret link.';
			await loadDetailAndVersions();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	function certExpiryStatus(notAfterIso: string): {
		label: string;
		variant: 'destructive' | 'secondary' | 'default';
	} {
		const ms = Date.parse(notAfterIso);
		if (Number.isNaN(ms)) return { label: 'Unknown expiry', variant: 'secondary' };
		const diffDays = (ms - Date.now()) / (1000 * 60 * 60 * 24);
		if (diffDays < 0) return { label: 'Expired', variant: 'destructive' };
		if (diffDays <= 30)
			return { label: `Expires in ${Math.ceil(diffDays)}d`, variant: 'secondary' };
		return { label: 'Valid', variant: 'default' };
	}

	const linkableSecrets = $derived(
		vaultSecrets.filter((i) => {
			if (i.id === secretSummary.id || i.deleted_at !== null || i.disabled) return false;
			if (linkKind === 'cert_key') {
				if (i.secret_kind !== 'key') return false;
				const km = keyMetaById[i.id];
				return km ? km.visibility === 'private' && !km.revoked_at : true;
			}
			if (linkKind === 'login_ssh_key') {
				if (i.secret_kind !== 'key') return false;
				const km = keyMetaById[i.id];
				return km ? km.key_usage === 'ssh' && km.visibility === 'private' && !km.revoked_at : true;
			}
			if (linkKind === 'passphrase') {
				return i.secret_kind === 'secret';
			}
			if (i.secret_kind === 'key') {
				const km = keyMetaById[i.id];
				if (km?.revoked_at) return false;
			}
			return true;
		})
	);
</script>

<Card.Root class="min-w-0">
	<Card.Header>
		<div class="flex flex-wrap items-start justify-between gap-2">
			<div class="flex min-w-0 flex-col gap-1">
				<div class="flex flex-wrap items-center gap-2">
					<Badge variant="outline">{humanize(secretSummary.secret_kind)}</Badge>
					<Card.Title class="min-w-0 text-base break-words">
						{secretSummary.title ?? secretSummary.path}
					</Card.Title>
					{#if secretSummary.deleted_at}
						<Badge variant="destructive">Trashed</Badge>
					{/if}
					{#if detail?.key_meta?.revoked_at}
						<Badge variant="destructive">Key Revoked</Badge>
					{/if}
					{#if detail?.cert_meta}
						{@const exp = certExpiryStatus(detail.cert_meta.not_after)}
						<Badge variant={exp.variant}>{exp.label}</Badge>
					{/if}
				</div>
				<code class="text-xs break-all text-muted-foreground">{secretSummary.path}</code>
			</div>

			<div class="flex flex-wrap items-center gap-1.5">
				{#if detail && !detail.secret.deleted_at}
					<Button
						size="sm"
						variant="outline"
						disabled={busy || Boolean(detail.key_meta?.revoked_at)}
						onclick={() => onedit(detail!)}
					>
						New Version
					</Button>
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
							Confirm Purge
						</Button>
						<Button
							size="sm"
							variant="ghost"
							disabled={busy}
							onclick={() => {
								confirmPurge = false;
							}}
						>
							Cancel
						</Button>
					{:else}
						<Button
							size="sm"
							variant="destructive"
							disabled={busy}
							onclick={() => {
								confirmPurge = true;
							}}
						>
							Purge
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
							Confirm Trash
						</Button>
						<Button
							size="sm"
							variant="ghost"
							disabled={busy}
							onclick={() => (confirmTrash = false)}
						>
							Cancel
						</Button>
					{:else}
						<Button
							size="sm"
							variant="ghost"
							class="text-destructive hover:text-destructive"
							disabled={busy}
							onclick={() => (confirmTrash = true)}
						>
							Trash
						</Button>
					{/if}
				{/if}
			</div>
		</div>
	</Card.Header>

	<Card.Content class="flex flex-col gap-4">
		{#if errorMsg}
			<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
		{/if}
		{#if noticeMsg}
			<p class="text-xs text-muted-foreground" role="status">{noticeMsg}</p>
		{/if}

		{#if loadingDetail}
			<p class="text-sm text-muted-foreground">Loading secret metadata…</p>
		{:else if detail}
			<dl
				class="grid grid-cols-1 gap-2 rounded-lg border border-border bg-muted/20 p-3 text-xs sm:grid-cols-2"
			>
				<div>
					<dt class="text-muted-foreground">Version</dt>
					<dd class="font-mono">
						v{detail.secret.current_version_num}{#if detail.secret.dek_epoch != null}
							· DEK epoch {detail.secret.dek_epoch}{/if}
					</dd>
				</div>
				<div>
					<dt class="text-muted-foreground">Updated</dt>
					<dd class="font-mono">{detail.secret.updated_at}</dd>
				</div>
				{#if detail.secret.tags.length > 0}
					<div class="sm:col-span-2">
						<dt class="text-muted-foreground">Tags</dt>
						<dd class="mt-1 flex flex-wrap gap-1">
							{#each detail.secret.tags as tag (tag)}
								{@const parsed = parseTag(tag)}
								<Badge variant="secondary">
									{#if 'key' in parsed}<span class="inline-flex items-center">
											<span class="text-muted-foreground">{parsed.key}=</span><span>
												{parsed.value}
											</span>
										</span>{:else}{parsed.raw}{/if}
								</Badge>
							{/each}
						</dd>
					</div>
				{/if}
				{#if detail.field_manifest && detail.field_manifest.length > 0}
					<div class="sm:col-span-2">
						<dt class="text-muted-foreground">KV Field Manifest</dt>
						<dd class="mt-1 flex flex-wrap gap-1">
							{#each detail.field_manifest as fname (fname)}
								<Badge variant="outline" class="font-mono text-[11px]">{fname}</Badge>
							{/each}
						</dd>
					</div>
				{/if}
			</dl>

			{#if detail.cert_meta}
				<div class="flex flex-col gap-2 rounded-lg border border-border p-3 text-xs">
					<div class="flex items-center justify-between gap-2">
						<span class="font-semibold">Certificate Metadata</span>
						<Badge variant="outline">{detail.cert_meta.encoding}</Badge>
					</div>
					<dl class="grid gap-2 sm:grid-cols-2">
						<div>
							<dt class="text-muted-foreground">Subject</dt>
							<dd class="font-mono break-all">{detail.cert_meta.subject || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Issuer</dt>
							<dd class="font-mono break-all">{detail.cert_meta.issuer || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Serial</dt>
							<dd class="font-mono break-all">{detail.cert_meta.serial}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">SHA-256 Thumbprint</dt>
							<dd class="font-mono break-all">{detail.cert_meta.fingerprint}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Not Before</dt>
							<dd class="font-mono">{detail.cert_meta.not_before}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Not After</dt>
							<dd class="font-mono">{detail.cert_meta.not_after}</dd>
						</div>
					</dl>
				</div>
			{/if}

			{#if detail.key_meta}
				<div class="flex flex-col gap-2 rounded-lg border border-border p-3 text-xs">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="font-semibold">Key Metadata</span>
						<div class="flex flex-wrap items-center gap-1.5">
							<Badge variant="outline">{detail.key_meta.key_usage}</Badge>
							{#if detail.secret.key_kind}
								<Badge variant="outline">{detail.secret.key_kind}</Badge>
							{/if}
							<Badge variant="outline">{detail.key_meta.visibility}</Badge>
							{#if !detail.key_meta.revoked_at}
								{#if confirmRevoke}
									<Button
										size="xs"
										variant="destructive"
										disabled={busy}
										onclick={() => void handleRevokeKey()}
									>
										Confirm Revoke
									</Button>
									<Button
										size="xs"
										variant="ghost"
										disabled={busy}
										onclick={() => {
											confirmRevoke = false;
										}}
									>
										Cancel
									</Button>
								{:else}
									<Button
										size="xs"
										variant="destructive"
										disabled={busy}
										onclick={() => {
											confirmRevoke = true;
										}}
									>
										Revoke Key
									</Button>
								{/if}
							{/if}
						</div>
					</div>
					<dl class="grid gap-2 sm:grid-cols-2">
						<div>
							<dt class="text-muted-foreground">Algorithm</dt>
							<dd class="font-mono">{detail.key_meta.algorithm}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">SHA-256 Fingerprint</dt>
							<dd class="font-mono break-all">{detail.key_meta.fingerprint}</dd>
						</div>
						{#if detail.key_meta.comment}
							<div>
								<dt class="text-muted-foreground">Comment</dt>
								<dd>{detail.key_meta.comment}</dd>
							</div>
						{/if}
						{#if detail.key_meta.revoked_at}
							<div>
								<dt class="text-muted-foreground">Revoked At</dt>
								<dd class="font-mono text-destructive">{detail.key_meta.revoked_at}</dd>
							</div>
						{/if}
					</dl>
				</div>
			{/if}

			<!-- Reveal / Secret Material Section -->
			<div class="flex flex-col gap-3 rounded-lg border border-border p-3">
				<div class="flex flex-wrap items-center justify-between gap-2">
					<div class="flex items-center gap-2">
						<span class="text-xs font-semibold">Secret Payload</span>
						{#if revealedView && remainingSecs > 0}
							<Badge variant="secondary" class="font-mono text-[11px]">
								Auto-wiping in {remainingSecs}s
							</Badge>
						{/if}
					</div>

					<div class="flex flex-wrap items-center gap-2">
						{#if revealedView}
							<Button
								size="sm"
								variant="outline"
								onclick={() => {
									const msg = 'Revealed secret hidden and wiped from memory.';
									hideAndWipe(msg);
									onannounce(msg);
								}}
							>
								Hide &amp; Wipe
							</Button>
						{:else}
							<Button
								size="sm"
								disabled={busy ||
									detail.secret.deleted_at !== null ||
									Boolean(detail.key_meta?.revoked_at)}
								onclick={() => void handleReveal()}
							>
								{busy ? 'Revealing…' : 'Reveal'}
							</Button>
						{/if}
					</div>
				</div>

				{#if !revealedView}
					<p class="font-mono text-xs text-muted-foreground">
						•••••••••••••••••••••••• (masked — click Reveal to decrypt into volatile memory)
					</p>
				{:else}
					<div class="flex flex-col gap-2.5 text-xs">
						<div class="text-[11px] text-muted-foreground">
							Showing decrypted version <span class="font-mono">v{revealedVersion}</span>
						</div>

						{#if revealedView.kind === 'secret_opaque'}
							{@const secretBuf = revealedView.buffer}
							<div class="flex flex-col gap-2">
								<pre
									class="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{secretBuf.toUtf8()}</pre>
								<div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('secret value', secretBuf)}
									>
										Copy Value
									</Button>
								</div>
								{#if revealedView.urls.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">Website URLs</div>
										<ul class="mt-1 flex flex-col gap-0.5 font-mono">
											{#each revealedView.urls as url (url)}
												<li>{url}</li>
											{/each}
										</ul>
									</div>
								{/if}
								{#if revealedView.notes.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">Notes</div>
										<p class="mt-1 whitespace-pre-wrap">{revealedView.notes.toUtf8()}</p>
									</div>
								{/if}
								{#if revealedView.customFields.length > 0}
									<div class="flex flex-col divide-y rounded-md border border-border">
										{#each revealedView.customFields as cf (cf.name)}
											<div class="flex flex-wrap items-center justify-between gap-2 p-2">
												<div class="min-w-0 flex-1">
													<div class="text-[11px] text-muted-foreground">
														{cf.name} ({cf.kind})
													</div>
													<div class="font-mono break-all">{cf.buffer.toUtf8()}</div>
												</div>
												<Button
													size="xs"
													variant="outline"
													onclick={() => void handleCopy(cf.name, cf.buffer)}
												>
													Copy
												</Button>
											</div>
										{/each}
									</div>
								{/if}
							</div>
						{:else if revealedView.kind === 'secret_kv'}
							<div class="flex flex-col gap-2">
								<div class="flex flex-col divide-y rounded-md border border-border">
									{#each revealedView.fields as field (field.name)}
										<div class="flex flex-wrap items-center justify-between gap-2 p-2">
											<div class="min-w-0 flex-1">
												<div class="font-mono text-[11px] text-muted-foreground">{field.name}</div>
												<div class="font-mono break-all">{field.buffer.toUtf8()}</div>
											</div>
											<Button
												size="xs"
												variant="outline"
												onclick={() => void handleCopy(field.name, field.buffer)}
											>
												Copy
											</Button>
										</div>
									{/each}
								</div>
								{#if revealedView.urls.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">Website URLs</div>
										<ul class="mt-1 flex flex-col gap-0.5 font-mono">
											{#each revealedView.urls as url (url)}
												<li>{url}</li>
											{/each}
										</ul>
									</div>
								{/if}
								{#if revealedView.notes.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">Notes</div>
										<p class="mt-1 whitespace-pre-wrap">{revealedView.notes.toUtf8()}</p>
									</div>
								{/if}
								{#if revealedView.customFields.length > 0}
									<div class="flex flex-col divide-y rounded-md border border-border">
										{#each revealedView.customFields as cf (cf.name)}
											<div class="flex flex-wrap items-center justify-between gap-2 p-2">
												<div class="min-w-0 flex-1">
													<div class="text-[11px] text-muted-foreground">
														{cf.name} ({cf.kind})
													</div>
													<div class="font-mono break-all">{cf.buffer.toUtf8()}</div>
												</div>
												<Button
													size="xs"
													variant="outline"
													onclick={() => void handleCopy(cf.name, cf.buffer)}
												>
													Copy
												</Button>
											</div>
										{/each}
									</div>
								{/if}
							</div>
						{:else if revealedView.kind === 'login'}
							{@const loginUser = revealedView.username}
							{@const loginPass = revealedView.password}
							<div class="flex flex-col gap-2">
								<div
									class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
								>
									<div>
										<div class="text-[11px] text-muted-foreground">Username</div>
										<div class="font-mono">{loginUser.toUtf8() || '—'}</div>
									</div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('username', loginUser)}
									>
										Copy
									</Button>
								</div>
								<div
									class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
								>
									<div>
										<div class="text-[11px] text-muted-foreground">Password</div>
										<div class="font-mono">{loginPass.toUtf8() || '—'}</div>
									</div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('password', loginPass)}
									>
										Copy
									</Button>
								</div>
								{#if revealedView.urls.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">URLs</div>
										<ul class="mt-1 flex flex-col gap-0.5 font-mono">
											{#each revealedView.urls as url (url)}
												<li>{url}</li>
											{/each}
										</ul>
									</div>
								{/if}
								{#if revealedView.notes.length > 0}
									<div class="rounded-md border border-border p-2">
										<div class="text-[11px] text-muted-foreground">Notes</div>
										<p class="mt-1 whitespace-pre-wrap">{revealedView.notes.toUtf8()}</p>
									</div>
								{/if}
							</div>
						{:else if revealedView.kind === 'certificate'}
							{@const certText =
								revealedView.encoding === 'pem'
									? revealedView.leaf.toUtf8()
									: revealedView.leaf.toBase64()}
							<div class="flex flex-col gap-1.5">
								<pre
									class="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{certText}</pre>
								<div class="flex items-center gap-2">
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('certificate leaf', certText)}
									>
										Copy Leaf
									</Button>
									{#if revealedView.chainCount > 0}
										<span class="text-muted-foreground">
											+{revealedView.chainCount} chain cert(s)
										</span>
									{/if}
								</div>
							</div>
						{:else if revealedView.kind === 'key_generic'}
							{@const keyMat = revealedView.material}
							<div class="flex flex-col gap-1.5">
								<pre
									class="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{keyMat.toUtf8()}</pre>
								<div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('key material', keyMat)}
									>
										Copy Key Material
									</Button>
								</div>
							</div>
						{:else if revealedView.kind === 'key_unified'}
							<div class="flex flex-col gap-2">
								<div class="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
									<span>Kind: <span class="font-mono">{revealedView.keyKind}</span></span>
									{#if revealedView.comment}
										<span>Comment: {revealedView.comment}</span>
									{/if}
								</div>
								{#if revealedView.publicKey}
									{@const pubB64 = revealedView.publicKey}
									<div
										class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
									>
										<div class="min-w-0 flex-1">
											<div class="text-[11px] text-muted-foreground">Public Key (Base64)</div>
											<div class="font-mono break-all">{pubB64}</div>
										</div>
										<Button
											size="xs"
											variant="outline"
											onclick={() => void handleCopy('public key', pubB64)}
										>
											Copy
										</Button>
									</div>
								{/if}
								{#if revealedView.privateKey}
									{@const privBuf = revealedView.privateKey}
									<div
										class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
									>
										<div class="min-w-0 flex-1">
											<div class="text-[11px] text-muted-foreground">
												Private / Key Material (Base64)
											</div>
											<div class="font-mono break-all">{privBuf.toBase64()}</div>
										</div>
										<Button
											size="xs"
											variant="outline"
											onclick={() => void handleCopy('private key', privBuf.toBase64())}
										>
											Copy
										</Button>
									</div>
								{/if}
							</div>
						{:else if revealedView.kind === 'key_ssh'}
							{@const sshPub = revealedView.pubBlob}
							<div class="flex flex-col gap-2">
								<div
									class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
								>
									<div class="min-w-0 flex-1">
										<div class="text-[11px] text-muted-foreground">
											Public Blob ({revealedView.alg})
										</div>
										<div class="font-mono break-all">{sshPub}</div>
									</div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('public blob', sshPub)}
									>
										Copy
									</Button>
								</div>
								{#each revealedView.privateParts as part (part.label)}
									{@const val = part.label.includes('hex')
										? part.buffer.toHex()
										: part.buffer.toBase64()}
									<div
										class="flex items-center justify-between gap-2 rounded-md border border-border p-2"
									>
										<div class="min-w-0 flex-1">
											<div class="text-[11px] text-muted-foreground">{part.label}</div>
											<div class="font-mono break-all">{val}</div>
										</div>
										<Button
											size="xs"
											variant="outline"
											onclick={() => void handleCopy(part.label, val)}
										>
											Copy
										</Button>
									</div>
								{/each}
							</div>
						{:else if revealedView.kind === 'note'}
							{@const noteBuf = revealedView.body}
							<div class="flex flex-col gap-1.5">
								<pre
									class="max-h-60 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 text-xs break-words whitespace-pre-wrap">{noteBuf.toUtf8()}</pre>
								<div>
									<Button
										size="xs"
										variant="outline"
										onclick={() => void handleCopy('note body', noteBuf)}
									>
										Copy Note
									</Button>
								</div>
							</div>
						{:else}
							<div class="flex flex-col gap-1.5">
								<p class="text-muted-foreground">
									Client E2EE vault secret (inner DEK {revealedView.dekId}, epoch {revealedView.dekEpoch}).
									Unwrap inner VG01 ciphertext using CLI or desktop client.
								</p>
								<pre
									class="max-h-40 overflow-auto rounded-md border border-border bg-muted/40 p-2 font-mono text-[11px] break-all whitespace-pre-wrap">{revealedView.ciphertext.toUtf8()}</pre>
							</div>
						{/if}
					</div>
				{/if}
			</div>

			<Separator />

			<!-- Secret Links -->
			<div class="flex flex-col gap-2">
				<span class="text-xs font-semibold">Secret Links</span>
				{#if detail.links.length === 0}
					<p class="text-xs text-muted-foreground">No linked secrets.</p>
				{:else}
					<ul class="flex flex-col gap-1.5">
						{#each detail.links as link (`${link.link_kind}:${link.source_id}:${link.target_id}`)}
							{@const otherId =
								link.source_id === detail.secret.id ? link.target_id : link.source_id}
							{@const otherSecret = vaultSecrets.find((i) => i.id === otherId)}
							<li
								class="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border px-2.5 py-1.5 text-xs"
							>
								<div class="flex flex-wrap items-center gap-2">
									<Badge variant="outline">{link.link_kind}</Badge>
									<span class="font-mono">{otherSecret?.path ?? otherId}</span>
								</div>
								<Button
									size="xs"
									variant="ghost"
									class="text-destructive hover:text-destructive"
									disabled={busy}
									onclick={() => void handleDeleteLink(link)}
								>
									Unlink
								</Button>
							</li>
						{/each}
					</ul>
				{/if}

				{#if !detail.secret.deleted_at && !detail.secret.disabled && !detail.key_meta?.revoked_at && linkableSecrets.length > 0}
					<form class="flex flex-wrap items-end gap-2 pt-1" onsubmit={handleAddLink}>
						<div class="flex min-w-0 flex-col gap-1">
							<label for="link-kind" class="text-[11px] text-muted-foreground">Link Type</label>
							<select
								id="link-kind"
								bind:value={linkKind}
								disabled={busy}
								onchange={() => {
									linkTargetId = '';
								}}
								class="h-7 w-full max-w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
							>
								<option value="cert_key">Certificate key</option>
								<option value="login_ssh_key">Login SSH key</option>
								<option value="passphrase">Passphrase</option>
								<option value="login_passkey">Login passkey</option>
								<option value="rotates_with">Rotates with</option>
							</select>
						</div>
						<div class="flex min-w-0 flex-1 flex-col gap-1">
							<label for="link-target" class="text-[11px] text-muted-foreground">
								Target Secret
							</label>
							<select
								id="link-target"
								bind:value={linkTargetId}
								disabled={busy}
								class="h-7 w-full max-w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
							>
								<option value="">Select secret…</option>
								{#each linkableSecrets as candidate (candidate.id)}
									<option value={candidate.id}>
										[{candidate.secret_kind}] {candidate.path}
									</option>
								{/each}
							</select>
						</div>
						<Button
							type="submit"
							size="xs"
							variant="outline"
							disabled={busy || linkTargetId === ''}
						>
							Link
						</Button>
					</form>
				{/if}
			</div>

			<Separator />

			<!-- Version History -->
			<div class="flex flex-col gap-2">
				<span class="text-xs font-semibold">Version History ({versions.length})</span>
				{#if versions.length === 0}
					<p class="text-xs text-muted-foreground">No versions recorded.</p>
				{:else}
					<ul class="flex flex-col divide-y rounded-lg border border-border">
						{#each versions as ver (ver.id)}
							<li class="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
								<div class="flex flex-wrap items-center gap-2">
									<Badge
										variant={ver.version_num === detail.secret.current_version_num
											? 'default'
											: 'outline'}
									>
										v{ver.version_num}
									</Badge>
									<span class="font-mono text-muted-foreground">{ver.created_at}</span>
									<span class="font-mono text-[11px] text-muted-foreground">
										epoch {ver.dek_epoch}
									</span>
								</div>
								<Button
									size="xs"
									variant="outline"
									disabled={busy ||
										detail.secret.deleted_at !== null ||
										Boolean(detail.key_meta?.revoked_at)}
									onclick={() => void handleReveal(ver.version_num)}
								>
									Reveal v{ver.version_num}
								</Button>
							</li>
						{/each}
					</ul>
				{/if}
			</div>
		{/if}
	</Card.Content>
</Card.Root>
