<script lang="ts">
	/**
	 * Top-level Certs and Keys domain views.
	 *
	 * Certs and Keys are separate collections with no groups, templates, or
	 * custom fields. Revealed certificate material and private key bytes are
	 * held in SecretBuffers and wiped on selection change, hide, or destroy.
	 */
	import { onDestroy } from 'svelte';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { humanize } from '#lib/hierarchy';
	import {
		copySecretToClipboard,
		createAutoWipeTimer,
		DEFAULT_REVEAL_WIPE_MS,
		SecretBuffer,
		wipeBuffers
	} from '#lib/secret-buffer';
	import {
		createCert,
		createKey,
		deleteCert,
		deleteKey,
		describeVaultError,
		getCert,
		getKey,
		isLockedError,
		isUnauthorizedError,
		listCerts,
		listKeys,
		revealKey,
		revokeKey,
		updateCert,
		updateKey,
		type CertEncoding,
		type CertSummaryDto,
		type EncryptionMode,
		type InstanceFlavor,
		type KeyKind,
		type KeySummaryDto,
		type KeyUsage,
		type KeyVisibility
	} from '#lib/vault-api';
	import MemberShareModal from './MemberShareModal.svelte';

	type Props = {
		vaultId: string;
		domain: 'cert' | 'key';
		flavor?: InstanceFlavor | null;
		vaultEncryptionMode?: EncryptionMode | null;
		mePrincipalId?: string | null;
		onannounce?: (message: string) => void;
		onlocked?: () => void;
		onunauthorized?: () => void;
	};

	let {
		vaultId,
		domain,
		flavor = null,
		vaultEncryptionMode = null,
		mePrincipalId = null,
		onannounce = () => {},
		onlocked = () => {},
		onunauthorized = () => {}
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';
	const textareaClass =
		'w-full rounded-md border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	const KEY_USAGES: KeyUsage[] = ['ssh', 'tls', 'signing', 'symmetric', 'age', 'pgp'];
	const KEY_KINDS: KeyKind[] = [
		'rsa-2048',
		'rsa-3072',
		'rsa-4096',
		'ec-p256',
		'ec-p384',
		'ec-p521',
		'ed25519',
		'x25519',
		'symmetric-128',
		'symmetric-192',
		'symmetric-256'
	];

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

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let noticeMsg = $state<string | null>(null);
	let loading = $state(false);
	let loadSeq = 0;

	// Certs state
	let certs = $state<CertSummaryDto[]>([]);
	let keysForPairing = $state<KeySummaryDto[]>([]);
	let selectedCert = $state<CertSummaryDto | null>(null);
	let certLeafBuffer = $state<SecretBuffer | null>(null);
	let certChain = $state<string[]>([]);
	let confirmDeleteCert = $state(false);
	let shareOpen = $state(false);

	// Keys state
	let keys = $state<KeySummaryDto[]>([]);
	let selectedKey = $state<KeySummaryDto | null>(null);
	let privateBuffer = $state<SecretBuffer | null>(null);
	let confirmRevokeKey = $state(false);
	let confirmDeleteKey = $state(false);
	let clearChain = $state(false);
	let privateRemainingSecs = $state(0);

	// Shared create/edit form state
	let formOpen = $state(false);
	let editingId = $state<string | null>(null);
	let certForm = $state<{
		name: string;
		description: string;
		encoding: CertEncoding;
		fingerprint: string;
		subject: string;
		issuer: string;
		serial: string;
		notBefore: string;
		notAfter: string;
		keyId: string;
		leaf: string;
		chainText: string;
		expiresAt: string;
		disabled: boolean;
	}>({
		name: '',
		description: '',
		encoding: 'pem',
		fingerprint: '',
		subject: '',
		issuer: '',
		serial: '',
		notBefore: '',
		notAfter: '',
		keyId: '',
		leaf: '',
		chainText: '',
		expiresAt: '',
		disabled: false
	});
	let keyForm = $state<{
		name: string;
		description: string;
		keyUsage: KeyUsage;
		keyKind: KeyKind | '';
		visibility: KeyVisibility;
		algorithm: string;
		fingerprint: string;
		publicBlob: string;
		comment: string;
		expiresAt: string;
		disabled: boolean;
	}>({
		name: '',
		description: '',
		keyUsage: 'tls',
		keyKind: '',
		visibility: 'public',
		algorithm: '',
		fingerprint: '',
		publicBlob: '',
		comment: '',
		expiresAt: '',
		disabled: false
	});
	let privateInputBuffer = $state<SecretBuffer | null>(null);

	function fail(error: unknown): boolean {
		if (isUnauthorizedError(error)) {
			wipeAllBuffers();
			onunauthorized();
			return true;
		}
		if (isLockedError(error)) {
			wipeAllBuffers();
			onlocked();
			return true;
		}
		errorMsg = describeVaultError(error);
		return false;
	}

	function wipeBuffersLocal() {
		wipeTimer.cancel();
		privateRemainingSecs = 0;
		wipeBuffers([certLeafBuffer, privateBuffer, privateInputBuffer]);
		certLeafBuffer = null;
		privateBuffer = null;
		privateInputBuffer = null;
	}

	function wipeAllBuffers() {
		wipeBuffersLocal();
	}

	const wipeTimer = createAutoWipeTimer(
		DEFAULT_REVEAL_WIPE_MS,
		(secs) => {
			privateRemainingSecs = secs;
		},
		() => {
			wipeBuffers([privateBuffer]);
			privateBuffer = null;
			privateRemainingSecs = 0;
			const msg = 'Private key was hidden and wiped after 30 seconds.';
			noticeMsg = msg;
			onannounce(msg);
		}
	);

	function resetSelection() {
		wipeBuffersLocal();
		selectedCert = null;
		certChain = [];
		confirmDeleteCert = false;
		selectedKey = null;
		confirmRevokeKey = false;
		confirmDeleteKey = false;
		formOpen = false;
		editingId = null;
		shareOpen = false;
		clearChain = false;
	}

	async function loadList() {
		const seq = ++loadSeq;
		loading = true;
		errorMsg = null;
		try {
			if (domain === 'cert') {
				const [certRows, keyRows] = await Promise.all([listCerts(vaultId), listKeys(vaultId)]);
				if (seq !== loadSeq) return;
				certs = certRows;
				keysForPairing = keyRows;
				if (selectedCert && !certRows.some((row) => row.id === selectedCert?.id)) {
					selectedCert = certRows[0] ?? null;
				} else if (!selectedCert) {
					selectedCert = certRows[0] ?? null;
				}
			} else {
				const rows = await listKeys(vaultId);
				if (seq !== loadSeq) return;
				keys = rows;
				keysForPairing = rows;
				if (selectedKey && !rows.some((row) => row.id === selectedKey?.id)) {
					selectedKey = rows[0] ?? null;
				} else if (!selectedKey) {
					selectedKey = rows[0] ?? null;
				}
			}
		} catch (error) {
			if (seq === loadSeq) fail(error);
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	$effect(() => {
		const currentVault = vaultId;
		const currentDomain = domain;
		void currentVault;
		void currentDomain;
		resetSelection();
		void loadList();
	});

	onDestroy(() => {
		loadSeq++;
		wipeAllBuffers();
	});

	function selectCert(cert: CertSummaryDto) {
		wipeBuffersLocal();
		certChain = [];
		confirmDeleteCert = false;
		formOpen = false;
		editingId = null;
		selectedCert = cert;
	}

	function selectKey(key: KeySummaryDto) {
		wipeBuffersLocal();
		confirmRevokeKey = false;
		confirmDeleteKey = false;
		formOpen = false;
		editingId = null;
		selectedKey = key;
	}

	function openCreate() {
		wipeBuffersLocal();
		editingId = null;
		clearChain = false;
		formOpen = true;
		if (domain === 'cert') {
			certForm = {
				name: '',
				description: '',
				encoding: 'pem',
				fingerprint: '',
				subject: '',
				issuer: '',
				serial: '',
				notBefore: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
				notAfter: new Date(Date.now() + 365 * 86_400_000).toISOString().replace(/\.\d{3}Z$/, 'Z'),
				keyId: '',
				leaf: '',
				chainText: '',
				expiresAt: '',
				disabled: false
			};
		} else {
			keyForm = {
				name: '',
				description: '',
				keyUsage: 'tls',
				keyKind: '',
				visibility: 'public',
				algorithm: '',
				fingerprint: '',
				publicBlob: '',
				comment: '',
				expiresAt: '',
				disabled: false
			};
		}
	}

	function openEditCert() {
		if (!selectedCert) return;
		wipeBuffersLocal();
		clearChain = false;
		certChain = [];
		editingId = selectedCert.id;
		formOpen = true;
		certForm = {
			name: selectedCert.name,
			description: selectedCert.description ?? '',
			encoding: selectedCert.encoding,
			fingerprint: selectedCert.fingerprint,
			subject: selectedCert.subject,
			issuer: selectedCert.issuer,
			serial: selectedCert.serial,
			notBefore: selectedCert.not_before,
			notAfter: selectedCert.not_after,
			keyId: selectedCert.key_id ?? '',
			leaf: '',
			chainText: '',
			expiresAt: selectedCert.expires_at ?? '',
			disabled: selectedCert.disabled
		};
	}

	function openEditKey() {
		if (!selectedKey) return;
		wipeBuffersLocal();
		editingId = selectedKey.id;
		formOpen = true;
		let editablePublicBlob = selectedKey.public_blob ?? '';
		if (editablePublicBlob !== '') {
			try {
				const decoded = SecretBuffer.fromBase64(editablePublicBlob);
				editablePublicBlob = decoded.toUtf8();
				decoded.wipe();
			} catch {
				// Keep the stored representation when it is not base64 text.
			}
		}
		keyForm = {
			name: selectedKey.name,
			description: selectedKey.description ?? '',
			keyUsage: selectedKey.key_usage,
			keyKind: selectedKey.key_kind ?? '',
			visibility: selectedKey.visibility,
			algorithm: selectedKey.algorithm,
			fingerprint: selectedKey.fingerprint,
			publicBlob: editablePublicBlob,
			comment: selectedKey.comment ?? '',
			expiresAt: selectedKey.expires_at ?? '',
			disabled: selectedKey.disabled
		};
	}

	function setPrivateInput(value: string) {
		privateInputBuffer?.wipe();
		privateInputBuffer = SecretBuffer.fromUtf8(value);
	}

	async function submitCert(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;
		const name = certForm.name.trim();
		if (name === '') {
			errorMsg = 'Name is required.';
			return;
		}
		busy = true;
		try {
			const chain = certForm.chainText
				.split('\n')
				.map((line) => line.trim())
				.filter((line) => line !== '');
			const chainForUpdate = certForm.chainText.trim() === '' && !clearChain ? undefined : chain;
			if (editingId && selectedCert) {
				const detail = await updateCert(vaultId, editingId, {
					expected_row_version: selectedCert.row_version,
					name,
					description: certForm.description.trim() === '' ? undefined : certForm.description.trim(),
					encoding: certForm.encoding,
					fingerprint: certForm.fingerprint.trim() === '' ? undefined : certForm.fingerprint.trim(),
					subject: certForm.subject.trim(),
					issuer: certForm.issuer.trim(),
					serial: certForm.serial.trim(),
					not_before: certForm.notBefore.trim(),
					not_after: certForm.notAfter.trim(),
					key_id: certForm.keyId === '' ? undefined : certForm.keyId,
					leaf: certForm.leaf.trim() === '' ? undefined : certForm.leaf,
					chain: chainForUpdate,
					expires_at: certForm.expiresAt.trim() === '' ? undefined : certForm.expiresAt.trim(),
					disabled: certForm.disabled
				});
				selectedCert = detail.cert;
				onannounce(`Saved certificate ${detail.cert.name}.`);
			} else {
				const detail = await createCert(vaultId, {
					name,
					description: certForm.description.trim() === '' ? undefined : certForm.description.trim(),
					encoding: certForm.encoding,
					fingerprint: certForm.fingerprint.trim() === '' ? undefined : certForm.fingerprint.trim(),
					subject: certForm.subject.trim(),
					issuer: certForm.issuer.trim(),
					serial: certForm.serial.trim(),
					not_before: certForm.notBefore.trim(),
					not_after: certForm.notAfter.trim(),
					key_id: certForm.keyId === '' ? undefined : certForm.keyId,
					leaf: certForm.leaf.trim() === '' ? undefined : certForm.leaf,
					chain,
					expires_at: certForm.expiresAt.trim() === '' ? undefined : certForm.expiresAt.trim(),
					disabled: certForm.disabled
				});
				selectedCert = detail.cert;
				onannounce(`Created certificate ${detail.cert.name}.`);
			}
			certLeafBuffer?.wipe();
			certLeafBuffer = null;
			formOpen = false;
			editingId = null;
			await loadList();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function submitKey(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;
		const name = keyForm.name.trim();
		if (name === '') {
			errorMsg = 'Name is required.';
			return;
		}
		if (keyForm.algorithm.trim() === '') {
			errorMsg = 'Algorithm is required.';
			return;
		}
		const hasPrivate = privateInputBuffer !== null && privateInputBuffer.length > 0;
		if (keyForm.visibility === 'private' && !editingId && !hasPrivate) {
			errorMsg = 'Private key material is required for a private key.';
			return;
		}
		busy = true;
		try {
			const base = {
				name,
				description: keyForm.description.trim() === '' ? undefined : keyForm.description.trim(),
				key_usage: keyForm.keyUsage,
				key_kind: keyForm.keyKind === '' ? undefined : keyForm.keyKind,
				visibility: keyForm.visibility,
				algorithm: keyForm.algorithm.trim(),
				fingerprint: keyForm.fingerprint.trim() === '' ? undefined : keyForm.fingerprint.trim(),
				public_blob: keyForm.publicBlob.trim() === '' ? undefined : keyForm.publicBlob.trim(),
				comment: keyForm.comment.trim() === '' ? undefined : keyForm.comment.trim(),
				private_key:
					privateInputBuffer && privateInputBuffer.length > 0 ? privateInputBuffer : undefined,
				expires_at: keyForm.expiresAt.trim() === '' ? undefined : keyForm.expiresAt.trim(),
				disabled: keyForm.disabled
			};
			let saved: KeySummaryDto;
			if (editingId && selectedKey) {
				saved = await updateKey(vaultId, editingId, {
					...base,
					description: keyForm.description.trim() === '' ? undefined : keyForm.description.trim(),
					expected_row_version: selectedKey.row_version
				});
				onannounce(`Saved key ${saved.name}.`);
			} else {
				saved = await createKey(vaultId, base);
				onannounce(`Created key ${saved.name}.`);
			}
			selectedKey = saved;
			privateInputBuffer?.wipe();
			privateInputBuffer = null;
			formOpen = false;
			editingId = null;
			await loadList();
			selectedKey = keys.find((row) => row.id === saved.id) ?? saved;
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function revealCertMaterial() {
		if (busy || !selectedCert) return;
		busy = true;
		errorMsg = null;
		try {
			const detail = await getCert(vaultId, selectedCert.id);
			selectedCert = detail.cert;
			wipeBuffers([certLeafBuffer]);
			certLeafBuffer = detail.leaf === undefined ? null : SecretBuffer.fromBase64(detail.leaf);
			certChain = detail.chain.map((entry) => {
				try {
					const decoded = SecretBuffer.fromBase64(entry);
					const text = decoded.toUtf8();
					decoded.wipe();
					return text;
				} catch {
					return entry;
				}
			});
			if (certLeafBuffer === null) {
				noticeMsg = 'This certificate has no public leaf material to show.';
			}
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function hideCertMaterial() {
		wipeBuffers([certLeafBuffer]);
		certLeafBuffer = null;
		certChain = [];
	}

	async function revealPrivateKey() {
		if (busy || !selectedKey || selectedKey.revoked_at) return;
		busy = true;
		errorMsg = null;
		try {
			const revealed = await revealKey(vaultId, selectedKey.id);
			wipeBuffers([privateBuffer]);
			privateBuffer = revealed.private_key;
			if (privateBuffer !== null) wipeTimer.start();
			if (privateBuffer === null) {
				noticeMsg = 'This key has no private material to show.';
			}
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function hidePrivateKey() {
		wipeTimer.cancel();
		privateRemainingSecs = 0;
		wipeBuffers([privateBuffer]);
		privateBuffer = null;
	}

	async function copyValue(label: string, value: SecretBuffer | string) {
		const ok = await copySecretToClipboard(value);
		noticeMsg = ok ? `Copied ${label}.` : 'Clipboard write was blocked or unavailable.';
	}

	async function refreshSelectedKey() {
		if (!selectedKey) return;
		try {
			selectedKey = await getKey(vaultId, selectedKey.id);
		} catch {
			// The list reload below surfaces the error if the key is gone.
		}
	}

	async function handleRevokeKey() {
		if (busy || !selectedKey) return;
		busy = true;
		errorMsg = null;
		try {
			await revokeKey(vaultId, selectedKey.id, selectedKey.row_version);
			hidePrivateKey();
			confirmRevokeKey = false;
			onannounce(`Revoked key ${selectedKey.name}.`);
			await loadList();
			await refreshSelectedKey();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleDeleteCert() {
		if (busy || !selectedCert) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteCert(vaultId, selectedCert.id, {
				expectedRowVersion: selectedCert.row_version
			});
			onannounce(`Deleted certificate ${selectedCert.name}.`);
			confirmDeleteCert = false;
			selectedCert = null;
			hideCertMaterial();
			await loadList();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleDeleteKey() {
		if (busy || !selectedKey) return;
		busy = true;
		errorMsg = null;
		try {
			await deleteKey(vaultId, selectedKey.id, { expectedRowVersion: selectedKey.row_version });
			onannounce(`Deleted key ${selectedKey.name}.`);
			confirmDeleteKey = false;
			selectedKey = null;
			hidePrivateKey();
			await loadList();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}
</script>

<section
	class="flex min-w-0 flex-col gap-4"
	aria-label={domain === 'cert' ? 'Certificates' : 'Keys'}
>
	<div class="flex flex-wrap items-center justify-between gap-2">
		<h3 class="text-base font-semibold">{domain === 'cert' ? 'Certificates' : 'Keys'}</h3>
		<div class="flex gap-2">
			<Button
				type="button"
				size="sm"
				variant="outline"
				disabled={loading || busy}
				onclick={() => void loadList()}
			>
				Refresh
			</Button>
			<Button type="button" size="sm" disabled={busy} onclick={openCreate}>
				{domain === 'cert' ? 'New certificate' : 'New key'}
			</Button>
		</div>
	</div>

	{#if errorMsg}
		<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
	{/if}
	{#if noticeMsg}
		<p class="text-sm text-muted-foreground" role="status">{noticeMsg}</p>
	{/if}

	<div class="grid min-w-0 gap-4 lg:grid-cols-[280px_1fr]">
		<div class="min-w-0">
			{#if loading}
				<p class="text-sm text-muted-foreground">Loading…</p>
			{:else if domain === 'cert' && certs.length === 0}
				<p class="text-sm text-muted-foreground">No certificates in this vault.</p>
			{:else if domain === 'key' && keys.length === 0}
				<p class="text-sm text-muted-foreground">No keys in this vault.</p>
			{:else}
				<ul class="flex min-w-0 flex-col divide-y divide-border">
					{#if domain === 'cert'}
						{#each certs as cert (cert.id)}
							<li>
								<button
									type="button"
									aria-pressed={selectedCert?.id === cert.id}
									aria-current={selectedCert?.id === cert.id ? 'true' : undefined}
									class="flex w-full min-w-0 flex-col gap-0.5 px-2 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									class:bg-muted={selectedCert?.id === cert.id}
									onclick={() => selectCert(cert)}
								>
									<span class="truncate text-sm font-medium">{cert.name}</span>
									<span class="truncate text-xs text-muted-foreground">
										{humanize(cert.encoding)} · expires {cert.not_after}
									</span>
								</button>
							</li>
						{/each}
					{:else}
						{#each keys as key (key.id)}
							<li>
								<button
									type="button"
									aria-pressed={selectedKey?.id === key.id}
									aria-current={selectedKey?.id === key.id ? 'true' : undefined}
									class="flex w-full min-w-0 flex-col gap-0.5 px-2 py-2 text-left hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									class:bg-muted={selectedKey?.id === key.id}
									onclick={() => selectKey(key)}
								>
									<span class="truncate text-sm font-medium">{key.name}</span>
									<span class="truncate text-xs text-muted-foreground">
										{humanize(key.key_usage)} · {humanize(key.visibility)}
										{#if key.revoked_at}
											· revoked
										{/if}
									</span>
								</button>
							</li>
						{/each}
					{/if}
				</ul>
			{/if}
		</div>

		<div class="min-w-0">
			{#if formOpen}
				{#if domain === 'cert'}
					<form class="flex flex-col gap-3" onsubmit={submitCert}>
						<h4 class="text-sm font-semibold">
							{editingId ? 'Edit certificate' : 'New certificate'}
						</h4>
						<div class="grid gap-3 sm:grid-cols-2">
							<div class="flex flex-col gap-1.5">
								<label for="cert-name" class="text-xs font-medium">Name</label>
								<Input id="cert-name" bind:value={certForm.name} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-encoding" class="text-xs font-medium">Encoding</label>
								<select
									id="cert-encoding"
									class={selectClass}
									bind:value={certForm.encoding}
									disabled={busy}
								>
									<option value="pem">PEM</option>
									<option value="der">DER</option>
									<option value="openssh_cert">OpenSSH certificate</option>
								</select>
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-subject" class="text-xs font-medium">Subject</label>
								<Input id="cert-subject" bind:value={certForm.subject} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-issuer" class="text-xs font-medium">Issuer</label>
								<Input id="cert-issuer" bind:value={certForm.issuer} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-serial" class="text-xs font-medium">Serial</label>
								<Input id="cert-serial" bind:value={certForm.serial} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-fingerprint" class="text-xs font-medium">
									Fingerprint (SHA-256 hex, optional)
								</label>
								<Input id="cert-fingerprint" bind:value={certForm.fingerprint} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-not-before" class="text-xs font-medium">Not before</label>
								<Input id="cert-not-before" bind:value={certForm.notBefore} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-not-after" class="text-xs font-medium">Not after</label>
								<Input id="cert-not-after" bind:value={certForm.notAfter} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-key-pair" class="text-xs font-medium">Paired key (optional)</label>
								<select
									id="cert-key-pair"
									class={selectClass}
									bind:value={certForm.keyId}
									disabled={busy}
								>
									<option value="">None</option>
									{#each keysForPairing as key (key.id)}
										<option value={key.id}>{key.name}</option>
									{/each}
								</select>
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-expires" class="text-xs font-medium">Expires at (optional)</label>
								<Input id="cert-expires" bind:value={certForm.expiresAt} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="cert-description" class="text-xs font-medium">
									Description (optional)
								</label>
								<Input id="cert-description" bind:value={certForm.description} disabled={busy} />
							</div>
							<label class="flex items-center gap-2 text-sm">
								<input type="checkbox" bind:checked={certForm.disabled} disabled={busy} />
								Disabled
							</label>
						</div>
						<div class="flex flex-col gap-1.5">
							<label for="cert-leaf" class="text-xs font-medium">
								{certForm.encoding === 'pem'
									? 'Certificate (PEM)'
									: certForm.encoding === 'der'
										? 'Certificate (base64 DER)'
										: 'OpenSSH certificate'}
								{editingId ? ' (leave empty to keep the stored value)' : ''}
							</label>
							<textarea
								id="cert-leaf"
								class={textareaClass}
								rows={5}
								spellcheck={false}
								autocomplete="off"
								bind:value={certForm.leaf}
								disabled={busy}></textarea>
						</div>
						<div class="flex flex-col gap-1.5">
							<label for="cert-chain" class="text-xs font-medium">
								Chain certificates (one per line, optional)
							</label>
							<textarea
								id="cert-chain"
								class={textareaClass}
								rows={3}
								spellcheck={false}
								bind:value={certForm.chainText}
								disabled={busy || clearChain}></textarea>
							{#if editingId}
								<label class="flex items-center gap-2 text-sm">
									<input type="checkbox" bind:checked={clearChain} disabled={busy} />
									Clear chain
								</label>
							{/if}
						</div>
						<div class="flex flex-wrap gap-2">
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving…' : editingId ? 'Save certificate' : 'Create certificate'}
							</Button>
							<Button
								type="button"
								variant="outline"
								disabled={busy}
								onclick={() => {
									formOpen = false;
									editingId = null;
								}}
							>
								Cancel
							</Button>
						</div>
					</form>
				{:else}
					<form class="flex flex-col gap-3" onsubmit={submitKey}>
						<h4 class="text-sm font-semibold">{editingId ? 'Edit key' : 'New key'}</h4>
						<div class="grid gap-3 sm:grid-cols-2">
							<div class="flex flex-col gap-1.5">
								<label for="key-name" class="text-xs font-medium">Name</label>
								<Input id="key-name" bind:value={keyForm.name} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-algorithm" class="text-xs font-medium">Algorithm</label>
								<Input id="key-algorithm" bind:value={keyForm.algorithm} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-usage" class="text-xs font-medium">Usage</label>
								<select
									id="key-usage"
									class={selectClass}
									bind:value={keyForm.keyUsage}
									disabled={busy}
								>
									{#each KEY_USAGES as usage (usage)}
										<option value={usage}>{humanize(usage)}</option>
									{/each}
								</select>
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-kind" class="text-xs font-medium">Kind (optional)</label>
								<select
									id="key-kind"
									class={selectClass}
									bind:value={keyForm.keyKind}
									disabled={busy}
								>
									<option value="">Not set</option>
									{#each KEY_KINDS as kind (kind)}
										<option value={kind}>{humanize(kind)}</option>
									{/each}
								</select>
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-visibility" class="text-xs font-medium">Visibility</label>
								<select
									id="key-visibility"
									class={selectClass}
									bind:value={keyForm.visibility}
									disabled={busy}
								>
									<option value="public">Public</option>
									<option value="private">Private</option>
								</select>
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-fingerprint" class="text-xs font-medium">
									Fingerprint (optional)
								</label>
								<Input id="key-fingerprint" bind:value={keyForm.fingerprint} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-comment" class="text-xs font-medium">Comment (optional)</label>
								<Input id="key-comment" bind:value={keyForm.comment} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-expires" class="text-xs font-medium">Expires at (optional)</label>
								<Input id="key-expires" bind:value={keyForm.expiresAt} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<label for="key-description" class="text-xs font-medium">
									Description (optional)
								</label>
								<Input id="key-description" bind:value={keyForm.description} disabled={busy} />
							</div>
							<label class="flex items-center gap-2 text-sm">
								<input type="checkbox" bind:checked={keyForm.disabled} disabled={busy} />
								Disabled
							</label>
						</div>
						<div class="flex flex-col gap-1.5">
							<label for="key-public-blob" class="text-xs font-medium">Public key (optional)</label>
							<textarea
								id="key-public-blob"
								class={textareaClass}
								rows={3}
								spellcheck={false}
								bind:value={keyForm.publicBlob}
								disabled={busy}></textarea>
						</div>
						{#if keyForm.visibility === 'private'}
							<div class="flex flex-col gap-1.5">
								<label for="key-private" class="text-xs font-medium">
									Private key material
									{editingId ? ' (leave empty to keep the stored value)' : ''}
								</label>
								<textarea
									id="key-private"
									class={textareaClass}
									rows={4}
									spellcheck={false}
									autocomplete="off"
									disabled={busy}
									oninput={(event) => setPrivateInput(event.currentTarget.value)}></textarea>
							</div>
						{/if}
						<div class="flex flex-wrap gap-2">
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving…' : editingId ? 'Save key' : 'Create key'}
							</Button>
							<Button
								type="button"
								variant="outline"
								disabled={busy}
								onclick={() => {
									wipeBuffers([privateInputBuffer]);
									privateInputBuffer = null;
									formOpen = false;
									editingId = null;
								}}
							>
								Cancel
							</Button>
						</div>
					</form>
				{/if}
			{:else if domain === 'cert' && selectedCert}
				<div class="flex flex-col gap-3">
					<div class="flex flex-wrap items-center gap-2">
						<h4 class="text-sm font-semibold">{selectedCert.name}</h4>
						{#if selectedCert.disabled}
							<Badge variant="outline">Disabled</Badge>
						{/if}
						{#if Date.parse(selectedCert.not_after) < Date.now() && !Number.isNaN(Date.parse(selectedCert.not_after))}
							<Badge variant="destructive">Expired</Badge>
						{/if}
					</div>
					<dl class="grid gap-2 text-xs sm:grid-cols-2">
						<div>
							<dt class="text-muted-foreground">Encoding</dt>
							<dd>{humanize(selectedCert.encoding)}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Fingerprint</dt>
							<dd class="font-mono break-all">{selectedCert.fingerprint || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Subject</dt>
							<dd class="break-all">{selectedCert.subject || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Issuer</dt>
							<dd class="break-all">{selectedCert.issuer || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Serial</dt>
							<dd class="font-mono break-all">{selectedCert.serial || '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Valid</dt>
							<dd class="font-mono">
								{selectedCert.not_before} to {selectedCert.not_after}
							</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Paired key</dt>
							<dd class="break-all">
								{keysForPairing.find((key) => key.id === selectedCert?.key_id)?.name ??
									selectedCert?.key_id ??
									'—'}
							</dd>
						</div>
						{#if selectedCert.description}
							<div class="sm:col-span-2">
								<dt class="text-muted-foreground">Description</dt>
								<dd>{selectedCert.description}</dd>
							</div>
						{/if}
					</dl>

					{#if certLeafBuffer}
						<div class="flex flex-col gap-2">
							<pre
								class="max-h-64 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{certLeafBuffer.toUtf8()}</pre>
							{#if certChain.length > 0}
								<p class="text-xs text-muted-foreground">
									Chain: {certChain.length} additional certificate{certChain.length === 1
										? ''
										: 's'}
								</p>
								{#each certChain as entry, index (index)}
									<pre
										class="max-h-32 overflow-auto rounded-md border border-border bg-muted/40 p-2 font-mono text-xs break-all whitespace-pre-wrap">{entry}</pre>
								{/each}
							{/if}
							<div class="flex flex-wrap gap-2">
								<Button
									type="button"
									size="sm"
									variant="outline"
									onclick={() => void copyValue('certificate', certLeafBuffer!)}
								>
									Copy certificate
								</Button>
								<Button type="button" size="sm" variant="outline" onclick={hideCertMaterial}>
									Hide and wipe
								</Button>
							</div>
						</div>
					{:else}
						<div>
							<Button
								type="button"
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => void revealCertMaterial()}
							>
								Show certificate
							</Button>
						</div>
					{/if}

					<div class="flex flex-wrap items-center gap-2">
						<Button
							type="button"
							size="sm"
							variant="outline"
							disabled={busy}
							onclick={openEditCert}
						>
							Edit
						</Button>
						{#if sharingAvailable}
							<Button
								type="button"
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => (shareOpen = true)}
							>
								Create member link
							</Button>
						{/if}
						{#if confirmDeleteCert}
							<Button
								type="button"
								size="sm"
								variant="destructive"
								disabled={busy}
								onclick={() => void handleDeleteCert()}
							>
								Confirm delete
							</Button>
							<Button
								type="button"
								size="sm"
								variant="ghost"
								disabled={busy}
								onclick={() => (confirmDeleteCert = false)}
							>
								Cancel
							</Button>
						{:else}
							<Button
								type="button"
								size="sm"
								variant="ghost"
								class="text-destructive"
								disabled={busy}
								onclick={() => (confirmDeleteCert = true)}
							>
								Delete
							</Button>
						{/if}
					</div>
					{#if shareUnavailableNote}
						<p class="text-xs text-muted-foreground">{shareUnavailableNote}</p>
					{/if}
				</div>
			{:else if domain === 'key' && selectedKey}
				<div class="flex flex-col gap-3">
					<div class="flex flex-wrap items-center gap-2">
						<h4 class="text-sm font-semibold">{selectedKey.name}</h4>
						{#if selectedKey.revoked_at}
							<Badge variant="destructive">Revoked</Badge>
						{/if}
						{#if selectedKey.disabled}
							<Badge variant="outline">Disabled</Badge>
						{/if}
					</div>
					<dl class="grid gap-2 text-xs sm:grid-cols-2">
						<div>
							<dt class="text-muted-foreground">Usage</dt>
							<dd>{humanize(selectedKey.key_usage)}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Kind</dt>
							<dd>{selectedKey.key_kind ? humanize(selectedKey.key_kind) : '—'}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Visibility</dt>
							<dd>{humanize(selectedKey.visibility)}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Algorithm</dt>
							<dd class="font-mono">{selectedKey.algorithm}</dd>
						</div>
						<div>
							<dt class="text-muted-foreground">Fingerprint</dt>
							<dd class="font-mono break-all">{selectedKey.fingerprint || '—'}</dd>
						</div>
						{#if selectedKey.comment}
							<div>
								<dt class="text-muted-foreground">Comment</dt>
								<dd>{selectedKey.comment}</dd>
							</div>
						{/if}
						{#if selectedKey.revoked_at}
							<div>
								<dt class="text-muted-foreground">Revoked at</dt>
								<dd class="font-mono text-destructive">{selectedKey.revoked_at}</dd>
							</div>
						{/if}
						{#if selectedKey.public_blob}
							<div class="sm:col-span-2">
								<dt class="text-muted-foreground">Public key</dt>
								<dd class="font-mono break-all whitespace-pre-wrap">{selectedKey.public_blob}</dd>
								<Button
									type="button"
									size="xs"
									variant="outline"
									class="mt-1"
									onclick={() => void copyValue('public key', selectedKey!.public_blob!)}
								>
									Copy public key
								</Button>
							</div>
						{/if}
						{#if selectedKey.description}
							<div class="sm:col-span-2">
								<dt class="text-muted-foreground">Description</dt>
								<dd>{selectedKey.description}</dd>
							</div>
						{/if}
					</dl>

					{#if selectedKey.visibility === 'private'}
						{#if selectedKey.revoked_at}
							<p class="text-sm text-muted-foreground">
								This key is revoked. Its private material cannot be revealed.
							</p>
						{:else if privateBuffer}
							<div class="flex flex-col gap-2">
								<pre
									class="max-h-64 overflow-auto rounded-md border border-border bg-muted/40 p-2.5 font-mono text-xs break-all whitespace-pre-wrap">{privateBuffer.toBase64()}</pre>
								{#if privateRemainingSecs > 0}
									<p class="text-xs text-muted-foreground" role="status">
										Hides in {privateRemainingSecs}s
									</p>
								{/if}
								<div class="flex flex-wrap gap-2">
									<Button
										type="button"
										size="sm"
										variant="outline"
										onclick={() => void copyValue('private key', privateBuffer!)}
									>
										Copy private key
									</Button>
									<Button type="button" size="sm" variant="outline" onclick={hidePrivateKey}>
										Hide and wipe
									</Button>
								</div>
							</div>
						{:else}
							<div>
								<Button
									type="button"
									size="sm"
									variant="outline"
									disabled={busy}
									onclick={() => void revealPrivateKey()}
								>
									Reveal private key
								</Button>
							</div>
						{/if}
					{/if}

					<div class="flex flex-wrap items-center gap-2">
						<Button type="button" size="sm" variant="outline" disabled={busy} onclick={openEditKey}>
							Edit
						</Button>
						{#if sharingAvailable && !selectedKey.revoked_at && selectedKey.visibility === 'public' && selectedKey.public_blob !== null}
							<Button
								type="button"
								size="sm"
								variant="outline"
								disabled={busy}
								onclick={() => (shareOpen = true)}
							>
								Create member link
							</Button>
						{/if}
						{#if !selectedKey.revoked_at}
							{#if confirmRevokeKey}
								<Button
									type="button"
									size="sm"
									variant="destructive"
									disabled={busy}
									onclick={() => void handleRevokeKey()}
								>
									Confirm revoke
								</Button>
								<Button
									type="button"
									size="sm"
									variant="ghost"
									disabled={busy}
									onclick={() => (confirmRevokeKey = false)}
								>
									Cancel
								</Button>
							{:else}
								<Button
									type="button"
									size="sm"
									variant="outline"
									disabled={busy}
									onclick={() => (confirmRevokeKey = true)}
								>
									Revoke
								</Button>
							{/if}
						{/if}
						{#if confirmDeleteKey}
							<Button
								type="button"
								size="sm"
								variant="destructive"
								disabled={busy}
								onclick={() => void handleDeleteKey()}
							>
								Confirm delete
							</Button>
							<Button
								type="button"
								size="sm"
								variant="ghost"
								disabled={busy}
								onclick={() => (confirmDeleteKey = false)}
							>
								Cancel
							</Button>
						{:else}
							<Button
								type="button"
								size="sm"
								variant="ghost"
								class="text-destructive"
								disabled={busy}
								onclick={() => (confirmDeleteKey = true)}
							>
								Delete
							</Button>
						{/if}
					</div>
					{#if shareUnavailableNote}
						<p class="text-xs text-muted-foreground">{shareUnavailableNote}</p>
					{/if}
				</div>
			{:else}
				<p class="text-sm text-muted-foreground">Select an item, or create a new one.</p>
			{/if}
		</div>
	</div>

	{#if shareOpen && sharingAvailable}
		{#if domain === 'cert' && selectedCert}
			<MemberShareModal
				{vaultId}
				domain="cert"
				itemId={selectedCert.id}
				itemLabel={selectedCert.name}
				pinnedRowVersion={selectedCert.row_version}
				{mePrincipalId}
				onclose={() => (shareOpen = false)}
				{onannounce}
				{onlocked}
				{onunauthorized}
			/>
		{:else if domain === 'key' && selectedKey}
			<MemberShareModal
				{vaultId}
				domain="key"
				itemId={selectedKey.id}
				itemLabel={selectedKey.name}
				pinnedRowVersion={selectedKey.row_version}
				{mePrincipalId}
				onclose={() => (shareOpen = false)}
				{onannounce}
				{onlocked}
				{onunauthorized}
			/>
		{/if}
	{/if}
</section>
