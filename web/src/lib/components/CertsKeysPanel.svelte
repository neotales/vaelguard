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
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
	import * as Sheet from '#lib/components/ui/sheet/index.js';
	import * as Table from '#lib/components/ui/table/index.js';
	import { Textarea } from '#lib/components/ui/textarea/index.js';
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
		decodeBase64Text,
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

	const NONE_KEY = '__none__';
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
	let revealGen = 0;
	let formGen = 0;

	// Certs state
	let certs = $state<CertSummaryDto[]>([]);
	let keysForPairing = $state<KeySummaryDto[]>([]);
	let selectedCert = $state<CertSummaryDto | null>(null);
	let detailOpen = $state(false);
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
		revealGen++;
		formGen++;
		busy = false;
		wipeBuffersLocal();
		selectedCert = null;
		detailOpen = false;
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
				if (selectedCert) {
					const current = certRows.find((row) => row.id === selectedCert?.id) ?? null;
					if (current) selectedCert = current;
					else {
						selectedCert = null;
						if (detailOpen) closeDetail();
					}
				}
			} else {
				const rows = await listKeys(vaultId);
				if (seq !== loadSeq) return;
				keys = rows;
				keysForPairing = rows;
				if (selectedKey) {
					const current = rows.find((row) => row.id === selectedKey?.id) ?? null;
					if (current) selectedKey = current;
					else {
						selectedKey = null;
						if (detailOpen) closeDetail();
					}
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
		revealGen++;
		formGen++;
		wipeAllBuffers();
	});

	function closeDetail() {
		revealGen++;
		busy = false;
		wipeBuffersLocal();
		certChain = [];
		confirmDeleteCert = false;
		confirmRevokeKey = false;
		confirmDeleteKey = false;
		shareOpen = false;
		detailOpen = false;
	}

	function closeForm() {
		formGen++;
		revealGen++;
		wipeBuffersLocal();
		formOpen = false;
		editingId = null;
		busy = false;
	}

	function selectCert(cert: CertSummaryDto) {
		revealGen++;
		formGen++;
		busy = false;
		wipeBuffersLocal();
		certChain = [];
		confirmDeleteCert = false;
		formOpen = false;
		editingId = null;
		selectedCert = cert;
	}

	function openCert(cert: CertSummaryDto) {
		selectCert(cert);
		detailOpen = true;
	}

	function selectKey(key: KeySummaryDto) {
		revealGen++;
		formGen++;
		busy = false;
		wipeBuffersLocal();
		confirmRevokeKey = false;
		confirmDeleteKey = false;
		formOpen = false;
		editingId = null;
		selectedKey = key;
	}

	function openKey(key: KeySummaryDto) {
		selectKey(key);
		detailOpen = true;
	}

	function openCreate() {
		wipeBuffersLocal();
		detailOpen = false;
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
		detailOpen = false;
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
		detailOpen = false;
		editingId = selectedKey.id;
		formOpen = true;
		const editablePublicBlob = decodeBase64Text(selectedKey.public_blob ?? '');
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
		const gen = formGen;
		busy = true;
		try {
			const chain = certForm.chainText
				.split('\n')
				.map((line) => line.trim())
				.filter((line) => line !== '');
			const chainForUpdate = clearChain ? [] : certForm.chainText.trim() === '' ? undefined : chain;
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
				if (gen !== formGen) return;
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
				if (gen !== formGen) return;
				selectedCert = detail.cert;
				onannounce(`Created certificate ${detail.cert.name}.`);
			}
			certLeafBuffer?.wipe();
			certLeafBuffer = null;
			formOpen = false;
			editingId = null;
			detailOpen = true;
			await loadList();
		} catch (error) {
			if (gen !== formGen) return;
			fail(error);
		} finally {
			if (gen === formGen) busy = false;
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
		const gen = formGen;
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
				if (gen !== formGen) return;
				onannounce(`Saved key ${saved.name}.`);
			} else {
				saved = await createKey(vaultId, base);
				if (gen !== formGen) return;
				onannounce(`Created key ${saved.name}.`);
			}
			selectedKey = saved;
			privateInputBuffer?.wipe();
			privateInputBuffer = null;
			formOpen = false;
			editingId = null;
			detailOpen = true;
			await loadList();
			if (gen !== formGen) return;
			selectedKey = keys.find((row) => row.id === saved.id) ?? saved;
		} catch (error) {
			if (gen !== formGen) return;
			fail(error);
		} finally {
			if (gen === formGen) busy = false;
		}
	}

	async function revealCertMaterial() {
		if (busy || !selectedCert) return;
		const gen = ++revealGen;
		const certId = selectedCert.id;
		busy = true;
		errorMsg = null;
		try {
			const detail = await getCert(vaultId, certId);
			if (gen !== revealGen || selectedCert?.id !== certId) return;
			selectedCert = detail.cert;
			wipeBuffers([certLeafBuffer]);
			certLeafBuffer = detail.leaf === undefined ? null : SecretBuffer.fromBase64(detail.leaf);
			certChain = detail.chain.map(decodeBase64Text);
			if (certLeafBuffer === null) {
				noticeMsg = 'This certificate has no public leaf material to show.';
			}
		} catch (error) {
			if (gen !== revealGen) return;
			fail(error);
		} finally {
			if (gen === revealGen) busy = false;
		}
	}

	function hideCertMaterial() {
		wipeBuffers([certLeafBuffer]);
		certLeafBuffer = null;
		certChain = [];
	}

	async function revealPrivateKey() {
		if (busy || !selectedKey || selectedKey.revoked_at) return;
		const gen = ++revealGen;
		const keyId = selectedKey.id;
		busy = true;
		errorMsg = null;
		try {
			const revealed = await revealKey(vaultId, keyId);
			if (gen !== revealGen || selectedKey?.id !== keyId) {
				revealed.private_key?.wipe();
				return;
			}
			wipeBuffers([privateBuffer]);
			privateBuffer = revealed.private_key;
			if (privateBuffer !== null) wipeTimer.start();
			if (privateBuffer === null) {
				noticeMsg = 'This key has no private material to show.';
			}
		} catch (error) {
			if (gen !== revealGen) return;
			fail(error);
		} finally {
			if (gen === revealGen) busy = false;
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
			detailOpen = false;
			hideCertMaterial();
			await loadList();
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	function certificateExpired(cert: CertSummaryDto): boolean {
		const timestamp = Date.parse(cert.not_after);
		return !Number.isNaN(timestamp) && timestamp < Date.now();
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
			detailOpen = false;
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

	{#if loading}
		<p class="text-sm text-muted-foreground">Loading…</p>
	{:else if domain === 'cert' && certs.length === 0}
		<p class="text-sm text-muted-foreground">No certificates in this vault.</p>
	{:else if domain === 'key' && keys.length === 0}
		<p class="text-sm text-muted-foreground">No keys in this vault.</p>
	{:else if domain === 'cert'}
		<div
			class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
		>
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Encoding</Table.Head>
						<Table.Head>Subject</Table.Head>
						<Table.Head>Expires</Table.Head>
						<Table.Head>Status</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each certs as cert (cert.id)}
						<Table.Row>
							<Table.Cell>
								<button
									type="button"
									class="rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									onclick={() => openCert(cert)}
								>
									{cert.name}
								</button>
							</Table.Cell>
							<Table.Cell class="text-xs text-muted-foreground">
								{humanize(cert.encoding)}
							</Table.Cell>
							<Table.Cell class="max-w-64 text-xs break-all text-muted-foreground">
								{cert.subject || '—'}
							</Table.Cell>
							<Table.Cell class="font-mono text-xs text-muted-foreground">
								{cert.not_after}
							</Table.Cell>
							<Table.Cell>
								{#if cert.disabled || certificateExpired(cert)}
									<div class="flex flex-wrap gap-1">
										{#if cert.disabled}
											<Badge variant="outline">Disabled</Badge>
										{/if}
										{#if certificateExpired(cert)}
											<Badge variant="destructive">Expired</Badge>
										{/if}
									</div>
								{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
	{:else}
		<div
			class="overflow-hidden rounded-lg border [border-width:var(--vael-border-width,1px)] border-border bg-card"
		>
			<Table.Root>
				<Table.Header>
					<Table.Row>
						<Table.Head>Name</Table.Head>
						<Table.Head>Usage</Table.Head>
						<Table.Head>Visibility</Table.Head>
						<Table.Head>Algorithm</Table.Head>
						<Table.Head>Status</Table.Head>
					</Table.Row>
				</Table.Header>
				<Table.Body>
					{#each keys as key (key.id)}
						<Table.Row>
							<Table.Cell>
								<button
									type="button"
									class="rounded-sm text-left text-sm font-medium hover:underline focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
									onclick={() => openKey(key)}
								>
									{key.name}
								</button>
							</Table.Cell>
							<Table.Cell class="text-xs text-muted-foreground">
								{humanize(key.key_usage)}
							</Table.Cell>
							<Table.Cell class="text-xs text-muted-foreground">
								{humanize(key.visibility)}
							</Table.Cell>
							<Table.Cell>
								<code class="font-mono text-xs">{key.algorithm}</code>
							</Table.Cell>
							<Table.Cell>
								{#if key.revoked_at || key.disabled}
									<div class="flex flex-wrap gap-1">
										{#if key.revoked_at}
											<Badge variant="destructive">Revoked</Badge>
										{/if}
										{#if key.disabled}
											<Badge variant="outline">Disabled</Badge>
										{/if}
									</div>
								{/if}
							</Table.Cell>
						</Table.Row>
					{/each}
				</Table.Body>
			</Table.Root>
		</div>
	{/if}

	{#if detailOpen && domain === 'cert' && selectedCert}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeDetail();
			}}
		>
			<Sheet.Content side="right" class="sm:max-w-xl lg:max-w-2xl">
				<Sheet.Header class="sr-only">
					<Sheet.Title>{selectedCert.name}</Sheet.Title>
				</Sheet.Header>
				<div class="flex flex-col gap-4">
					{#if errorMsg}
						<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
					{/if}
					<div class="flex flex-wrap items-center gap-2 pr-7">
						<h4 class="text-base font-semibold">{selectedCert.name}</h4>
						{#if selectedCert.disabled}
							<Badge variant="outline">Disabled</Badge>
						{/if}
						{#if certificateExpired(selectedCert)}
							<Badge variant="destructive">Expired</Badge>
						{/if}
					</div>
					<dl class="grid gap-2 border-y border-border py-3 text-xs sm:grid-cols-2">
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
					</div>
					{#if shareUnavailableNote}
						<p class="text-xs text-muted-foreground">{shareUnavailableNote}</p>
					{/if}
				</div>
			</Sheet.Content>
		</Sheet.Root>
	{/if}

	{#if detailOpen && domain === 'key' && selectedKey}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open) closeDetail();
			}}
		>
			<Sheet.Content side="right" class="sm:max-w-xl lg:max-w-2xl">
				<Sheet.Header class="sr-only">
					<Sheet.Title>{selectedKey.name}</Sheet.Title>
				</Sheet.Header>
				<div class="flex flex-col gap-4">
					{#if errorMsg}
						<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
					{/if}
					<div class="flex flex-wrap items-center gap-2 pr-7">
						<h4 class="text-base font-semibold">{selectedKey.name}</h4>
						{#if selectedKey.revoked_at}
							<Badge variant="destructive">Revoked</Badge>
						{/if}
						{#if selectedKey.disabled}
							<Badge variant="outline">Disabled</Badge>
						{/if}
					</div>
					<dl class="grid gap-2 border-y border-border py-3 text-xs sm:grid-cols-2">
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
								<dd class="font-mono break-all whitespace-pre-wrap">
									{decodeBase64Text(selectedKey.public_blob)}
								</dd>
								<Button
									type="button"
									size="xs"
									variant="outline"
									class="mt-1"
									onclick={() =>
										void copyValue('public key', decodeBase64Text(selectedKey!.public_blob!))}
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
					</div>
					{#if shareUnavailableNote}
						<p class="text-xs text-muted-foreground">{shareUnavailableNote}</p>
					{/if}
				</div>
			</Sheet.Content>
		</Sheet.Root>
	{/if}

	{#if formOpen}
		<Sheet.Root
			open={true}
			onOpenChange={(open: boolean) => {
				if (!open && !busy) closeForm();
			}}
		>
			<Sheet.Content
				side="right"
				class="sm:max-w-xl lg:max-w-2xl"
				onEscapeKeydown={(event: KeyboardEvent) => {
					if (busy) event.preventDefault();
				}}
				onInteractOutside={(event: PointerEvent) => {
					if (busy) event.preventDefault();
				}}
			>
				<Sheet.Header>
					<Sheet.Title>
						{domain === 'cert'
							? editingId
								? 'Edit certificate'
								: 'New certificate'
							: editingId
								? 'Edit key'
								: 'New key'}
					</Sheet.Title>
				</Sheet.Header>
				{#if errorMsg}
					<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
				{/if}
				{#if domain === 'cert'}
					<form class="flex flex-col gap-4" onsubmit={submitCert}>
						<div class="grid gap-3 sm:grid-cols-2">
							<div class="flex flex-col gap-1.5">
								<Label for="cert-name" class="text-xs">Name</Label>
								<Input id="cert-name" bind:value={certForm.name} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-encoding" class="text-xs">Encoding</Label>
								<Select.Root
									type="single"
									value={certForm.encoding}
									onValueChange={(value: string) => {
										if (value) certForm.encoding = value as CertEncoding;
									}}
									disabled={busy}
								>
									<Select.Trigger id="cert-encoding" class="w-full">
										<span class="truncate">
											{certForm.encoding === 'pem'
												? 'PEM'
												: certForm.encoding === 'der'
													? 'DER'
													: 'OpenSSH certificate'}
										</span>
									</Select.Trigger>
									<Select.Content>
										<Select.Item value="pem" label="PEM">PEM</Select.Item>
										<Select.Item value="der" label="DER">DER</Select.Item>
										<Select.Item value="openssh_cert" label="OpenSSH certificate">
											OpenSSH certificate
										</Select.Item>
									</Select.Content>
								</Select.Root>
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-subject" class="text-xs">Subject</Label>
								<Input id="cert-subject" bind:value={certForm.subject} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-issuer" class="text-xs">Issuer</Label>
								<Input id="cert-issuer" bind:value={certForm.issuer} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-serial" class="text-xs">Serial</Label>
								<Input id="cert-serial" bind:value={certForm.serial} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-fingerprint" class="text-xs">
									Fingerprint (SHA-256 hex, optional)
								</Label>
								<Input id="cert-fingerprint" bind:value={certForm.fingerprint} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-not-before" class="text-xs">Not before</Label>
								<Input id="cert-not-before" bind:value={certForm.notBefore} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-not-after" class="text-xs">Not after</Label>
								<Input id="cert-not-after" bind:value={certForm.notAfter} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-key-pair" class="text-xs">Paired key (optional)</Label>
								<Select.Root
									type="single"
									value={certForm.keyId || NONE_KEY}
									onValueChange={(value: string) => {
										certForm.keyId = !value || value === NONE_KEY ? '' : value;
									}}
									disabled={busy}
								>
									<Select.Trigger id="cert-key-pair" class="w-full">
										<span class="truncate">
											{keysForPairing.find((key) => key.id === certForm.keyId)?.name ?? 'None'}
										</span>
									</Select.Trigger>
									<Select.Content>
										<Select.Item value={NONE_KEY} label="None">None</Select.Item>
										{#each keysForPairing as key (key.id)}
											<Select.Item value={key.id} label={key.name}>{key.name}</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-expires" class="text-xs">Expires at (optional)</Label>
								<Input id="cert-expires" bind:value={certForm.expiresAt} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="cert-description" class="text-xs">Description (optional)</Label>
								<Input id="cert-description" bind:value={certForm.description} disabled={busy} />
							</div>
							<div class="flex items-center gap-2">
								<Checkbox
									id="cert-disabled"
									checked={certForm.disabled}
									onCheckedChange={(checked: boolean) => (certForm.disabled = checked)}
									disabled={busy}
								/>
								<Label for="cert-disabled" class="text-sm font-normal">Disabled</Label>
							</div>
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="cert-leaf" class="text-xs">
								{certForm.encoding === 'pem'
									? 'Certificate (PEM)'
									: certForm.encoding === 'der'
										? 'Certificate (base64 DER)'
										: 'OpenSSH certificate'}
								{editingId ? ' (leave empty to keep the stored value)' : ''}
							</Label>
							<Textarea
								id="cert-leaf"
								class="font-mono text-xs"
								rows={5}
								spellcheck={false}
								autocomplete="off"
								bind:value={certForm.leaf}
								disabled={busy}
							/>
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="cert-chain" class="text-xs">
								Chain certificates (one per line, optional)
							</Label>
							<Textarea
								id="cert-chain"
								class="font-mono text-xs"
								rows={3}
								spellcheck={false}
								bind:value={certForm.chainText}
								disabled={busy || clearChain}
							/>
							{#if editingId}
								<div class="flex items-center gap-2">
									<Checkbox
										id="cert-clear-chain"
										checked={clearChain}
										onCheckedChange={(checked: boolean) => (clearChain = checked)}
										disabled={busy}
									/>
									<Label for="cert-clear-chain" class="text-sm font-normal">Clear chain</Label>
								</div>
							{/if}
						</div>
						<Sheet.Footer>
							<Button type="button" variant="outline" disabled={busy} onclick={closeForm}>
								Cancel
							</Button>
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving…' : editingId ? 'Save certificate' : 'Create certificate'}
							</Button>
						</Sheet.Footer>
					</form>
				{:else}
					<form class="flex flex-col gap-4" onsubmit={submitKey}>
						<div class="grid gap-3 sm:grid-cols-2">
							<div class="flex flex-col gap-1.5">
								<Label for="key-name" class="text-xs">Name</Label>
								<Input id="key-name" bind:value={keyForm.name} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-algorithm" class="text-xs">Algorithm</Label>
								<Input id="key-algorithm" bind:value={keyForm.algorithm} disabled={busy} required />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-usage" class="text-xs">Usage</Label>
								<Select.Root
									type="single"
									value={keyForm.keyUsage}
									onValueChange={(value: string) => {
										if (value) keyForm.keyUsage = value as KeyUsage;
									}}
									disabled={busy}
								>
									<Select.Trigger id="key-usage" class="w-full">
										<span class="truncate">{humanize(keyForm.keyUsage)}</span>
									</Select.Trigger>
									<Select.Content>
										{#each KEY_USAGES as usage (usage)}
											<Select.Item value={usage} label={humanize(usage)}>
												{humanize(usage)}
											</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-kind" class="text-xs">Kind (optional)</Label>
								<Select.Root
									type="single"
									value={keyForm.keyKind || NONE_KEY}
									onValueChange={(value: string) => {
										keyForm.keyKind = !value || value === NONE_KEY ? '' : (value as KeyKind);
									}}
									disabled={busy}
								>
									<Select.Trigger id="key-kind" class="w-full">
										<span class="truncate">
											{keyForm.keyKind ? humanize(keyForm.keyKind) : 'Not set'}
										</span>
									</Select.Trigger>
									<Select.Content>
										<Select.Item value={NONE_KEY} label="Not set">Not set</Select.Item>
										{#each KEY_KINDS as kind (kind)}
											<Select.Item value={kind} label={humanize(kind)}>
												{humanize(kind)}
											</Select.Item>
										{/each}
									</Select.Content>
								</Select.Root>
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-visibility" class="text-xs">Visibility</Label>
								<Select.Root
									type="single"
									value={keyForm.visibility}
									onValueChange={(value: string) => {
										if (value) keyForm.visibility = value as KeyVisibility;
									}}
									disabled={busy}
								>
									<Select.Trigger id="key-visibility" class="w-full">
										<span class="truncate">
											{keyForm.visibility === 'public' ? 'Public' : 'Private'}
										</span>
									</Select.Trigger>
									<Select.Content>
										<Select.Item value="public" label="Public">Public</Select.Item>
										<Select.Item value="private" label="Private">Private</Select.Item>
									</Select.Content>
								</Select.Root>
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-fingerprint" class="text-xs">Fingerprint (optional)</Label>
								<Input id="key-fingerprint" bind:value={keyForm.fingerprint} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-comment" class="text-xs">Comment (optional)</Label>
								<Input id="key-comment" bind:value={keyForm.comment} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-expires" class="text-xs">Expires at (optional)</Label>
								<Input id="key-expires" bind:value={keyForm.expiresAt} disabled={busy} />
							</div>
							<div class="flex flex-col gap-1.5">
								<Label for="key-description" class="text-xs">Description (optional)</Label>
								<Input id="key-description" bind:value={keyForm.description} disabled={busy} />
							</div>
							<div class="flex items-center gap-2">
								<Checkbox
									id="key-disabled"
									checked={keyForm.disabled}
									onCheckedChange={(checked: boolean) => (keyForm.disabled = checked)}
									disabled={busy}
								/>
								<Label for="key-disabled" class="text-sm font-normal">Disabled</Label>
							</div>
						</div>
						<div class="flex flex-col gap-1.5">
							<Label for="key-public-blob" class="text-xs">Public key (optional)</Label>
							<Textarea
								id="key-public-blob"
								class="font-mono text-xs"
								rows={3}
								spellcheck={false}
								bind:value={keyForm.publicBlob}
								disabled={busy}
							/>
						</div>
						{#if keyForm.visibility === 'private'}
							<div class="flex flex-col gap-1.5">
								<Label for="key-private" class="text-xs">
									Private key material
									{editingId ? ' (leave empty to keep the stored value)' : ''}
								</Label>
								<Textarea
									id="key-private"
									class="font-mono text-xs"
									rows={4}
									spellcheck={false}
									autocomplete="off"
									disabled={busy}
									oninput={(event: Event & { currentTarget: HTMLTextAreaElement }) =>
										setPrivateInput(event.currentTarget.value)}
								/>
							</div>
						{/if}
						<Sheet.Footer>
							<Button type="button" variant="outline" disabled={busy} onclick={closeForm}>
								Cancel
							</Button>
							<Button type="submit" disabled={busy}>
								{busy ? 'Saving…' : editingId ? 'Save key' : 'Create key'}
							</Button>
						</Sheet.Footer>
					</form>
				{/if}
			</Sheet.Content>
		</Sheet.Root>
	{/if}

	<Dialog.Root
		open={confirmDeleteCert}
		onOpenChange={(open: boolean) => {
			if (!open && !busy) confirmDeleteCert = false;
		}}
	>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>Delete certificate</Dialog.Title>
				<Dialog.Description>Delete “{selectedCert?.name ?? ''}”?</Dialog.Description>
			</Dialog.Header>
			{#if errorMsg}
				<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
			{/if}
			<Dialog.Footer>
				<Button
					type="button"
					variant="outline"
					disabled={busy}
					onclick={() => (confirmDeleteCert = false)}
				>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					disabled={busy}
					onclick={() => void handleDeleteCert()}
				>
					{busy ? 'Deleting…' : 'Delete certificate'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>

	<Dialog.Root
		open={confirmRevokeKey}
		onOpenChange={(open: boolean) => {
			if (!open && !busy) confirmRevokeKey = false;
		}}
	>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>Revoke key</Dialog.Title>
				<Dialog.Description>
					Revoke “{selectedKey?.name ?? ''}”? Its private material can no longer be revealed.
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
					onclick={() => (confirmRevokeKey = false)}
				>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					disabled={busy}
					onclick={() => void handleRevokeKey()}
				>
					{busy ? 'Revoking…' : 'Revoke key'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>

	<Dialog.Root
		open={confirmDeleteKey}
		onOpenChange={(open: boolean) => {
			if (!open && !busy) confirmDeleteKey = false;
		}}
	>
		<Dialog.Content class="sm:max-w-md">
			<Dialog.Header>
				<Dialog.Title>Delete key</Dialog.Title>
				<Dialog.Description>Delete “{selectedKey?.name ?? ''}”?</Dialog.Description>
			</Dialog.Header>
			{#if errorMsg}
				<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
			{/if}
			<Dialog.Footer>
				<Button
					type="button"
					variant="outline"
					disabled={busy}
					onclick={() => (confirmDeleteKey = false)}
				>
					Cancel
				</Button>
				<Button
					type="button"
					variant="destructive"
					disabled={busy}
					onclick={() => void handleDeleteKey()}
				>
					{busy ? 'Deleting…' : 'Delete key'}
				</Button>
			</Dialog.Footer>
		</Dialog.Content>
	</Dialog.Root>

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
