<script lang="ts">
	/**
	 * Create / New-Version form supporting all 5 typed vault resources:
	 * Secret, Certificate, Key / SSH Key, Login, and Note.
	 *
	 * Sensitive field values live only in component state and are cleared
	 * immediately after submission or cancellation.
	 */
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { untrack } from 'svelte';
	import { derivePath, parseTag, pathSuggestions, type GroupTreeNode } from '#lib/hierarchy';
	import { encodeUtf8ToBase64, hexToBase64, parseOpenSshPublicKeyLine } from '#lib/secret-buffer';
	import {
		createLink,
		createTypedSecret,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		updateTypedSecret,
		type CertEncoding,
		type CustomFieldDto,
		type KeyUsage,
		type KeyVisibility,
		type SecretDetailDto,
		type SecretSummaryDto,
		type SshKeyAlgDto,
		type SshPrivateKeyDto,
		type VaultPayloadDto,
		type VaultSecretKind
	} from '#lib/vault-api';

	type KvRow = { id: number; name: string; value: string };
	type CustomFieldRow = { id: number; name: string; kind: 'text' | 'hidden'; value: string };

	type Props = {
		vaultId: string;
		defaultKind: VaultSecretKind;
		editDetail?: SecretDetailDto | null;
		availableKeys: SecretSummaryDto[];
		groupTree: GroupTreeNode[];
		items: SecretSummaryDto[];
		initialGroup: string;
		onclose: () => void;
		onsaved: (secret: SecretSummaryDto, isNew: boolean) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		vaultId,
		defaultKind,
		editDetail = null,
		availableKeys,
		groupTree,
		items,
		initialGroup,
		onclose,
		onsaved,
		onlocked,
		onunauthorized
	}: Props = $props();

	const isEditing = $derived(editDetail !== null);

	// Shared metadata fields
	let kind = $state<VaultSecretKind>('secret');
	let path = $state('');
	let group = $state(untrack(() => initialGroup));
	let pathOverridden = $state(false);
	let title = $state('');
	let tagsInput = $state('');
	let summary = $state('');
	const suggestions = $derived(pathSuggestions(groupTree, items));
	const groupPaths = $derived(suggestions.filter((value) => value.endsWith('/')));
	const tagsPreview = $derived(
		tagsInput
			.split(',')
			.map((tag) => tag.trim())
			.filter(Boolean)
			.map(parseTag)
	);

	$effect(() => {
		if (!isEditing && !pathOverridden) path = derivePath(group, title);
	});

	// Secret fields
	let secretMode = $state<'opaque' | 'kv_fields'>('opaque');
	let secretOpaque = $state('');
	let secretUrls = $state('');
	let secretNotes = $state('');
	let nextRowId = 1;
	let kvRows = $state<KvRow[]>([{ id: 0, name: '', value: '' }]);
	let secretCustomFields = $state<CustomFieldRow[]>([]);

	// Certificate fields
	let certEncoding = $state<CertEncoding>('pem');
	let certLeaf = $state('');
	let certSubject = $state('');
	let certIssuer = $state('');
	let certSerial = $state('');
	let certNotBefore = $state(new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'));
	let certNotAfter = $state(
		new Date(Date.now() + 365 * 24 * 60 * 60 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z')
	);
	let certLinkedKeyId = $state('');

	// Key fields
	let keyUsage = $state<KeyUsage>('ssh');
	let keyVisibility = $state<KeyVisibility>('public');
	let keyAlgorithm = $state('ssh-ed25519');
	let keyRawText = $state('');
	let keyRawIsBase64 = $state(false);
	let sshPublicLine = $state('');
	let sshAlg = $state<SshKeyAlgDto>('ed25519');
	let sshPubBlobB64 = $state('');
	let sshComment = $state('');
	let sshPrivateSeedOrScalar = $state('');
	let sshRsaE = $state('');
	let sshRsaP = $state('');
	let sshRsaQ = $state('');

	// Login fields
	let loginUsername = $state('');
	let loginPassword = $state('');
	let loginUrls = $state('');
	let loginNotes = $state('');

	// Note fields
	let noteBody = $state('');

	let busy = $state(false);
	let errorMsg = $state<string | null>(null);

	$effect(() => {
		if (editDetail) {
			kind = editDetail.secret.secret_kind;
			path = editDetail.secret.path;
			group = editDetail.secret.path.split('/').slice(0, -1).join('/');
			title = editDetail.secret.title ?? '';
			tagsInput = editDetail.secret.tags.join(', ');
			summary = editDetail.secret.summary ?? '';
			if (editDetail.cert_meta) {
				certEncoding = editDetail.cert_meta.encoding;
				certSubject = editDetail.cert_meta.subject;
				certIssuer = editDetail.cert_meta.issuer;
				certSerial = editDetail.cert_meta.serial;
				certNotBefore = editDetail.cert_meta.not_before;
				certNotAfter = editDetail.cert_meta.not_after;
			}
			if (editDetail.key_meta) {
				keyUsage = editDetail.key_meta.key_usage;
				keyVisibility = editDetail.key_meta.visibility;
				keyAlgorithm = editDetail.key_meta.algorithm;
				sshComment = editDetail.key_meta.comment ?? '';
				if (editDetail.key_meta.public_blob) {
					sshPubBlobB64 = editDetail.key_meta.public_blob;
				}
			}
			if (editDetail.field_manifest && editDetail.field_manifest.length > 0) {
				secretMode = 'kv_fields';
				kvRows = editDetail.field_manifest.map((name) => ({
					id: nextRowId++,
					name,
					value: ''
				}));
			}
		} else {
			kind = defaultKind;
		}
	});

	function clearSensitiveInputs() {
		secretOpaque = '';
		secretUrls = '';
		secretNotes = '';
		kvRows = [{ id: nextRowId++, name: '', value: '' }];
		secretCustomFields = [];
		certLeaf = '';
		keyRawText = '';
		sshPrivateSeedOrScalar = '';
		sshRsaE = '';
		sshRsaP = '';
		sshRsaQ = '';
		loginPassword = '';
		loginNotes = '';
		noteBody = '';
	}

	$effect(() => {
		return () => {
			clearSensitiveInputs();
		};
	});

	function addKvRow() {
		if (kvRows.length >= 32) return;
		kvRows = [...kvRows, { id: nextRowId++, name: '', value: '' }];
	}

	function addSecretCustomField() {
		if (secretCustomFields.length >= 32) return;
		secretCustomFields = [
			...secretCustomFields,
			{ id: nextRowId++, name: '', kind: 'text', value: '' }
		];
	}

	function removeSecretCustomField(id: number) {
		secretCustomFields = secretCustomFields.filter((r) => r.id !== id);
	}

	function removeKvRow(rowId: number) {
		if (kvRows.length <= 1) return;
		kvRows = kvRows.filter((r) => r.id !== rowId);
	}

	function handleSshLineInput() {
		const parsed = parseOpenSshPublicKeyLine(sshPublicLine);
		if (parsed) {
			sshAlg = parsed.alg;
			keyAlgorithm = parsed.algorithmLabel;
			sshPubBlobB64 = parsed.pubBlobBase64;
			if (parsed.comment !== '') sshComment = parsed.comment;
		}
	}

	function toBase64Key32(raw: string): string | null {
		const trimmed = raw.trim();
		if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
			return hexToBase64(trimmed);
		}
		return trimmed === '' ? null : trimmed;
	}

	function buildPayload(): {
		payload: VaultPayloadDto;
		certMeta?: {
			encoding: CertEncoding;
			subject: string;
			issuer: string;
			serial: string;
			not_before: string;
			not_after: string;
		};
	} {
		const tags = tagsInput
			.split(',')
			.map((t) => t.trim())
			.filter((t) => t !== '');

		if (kind === 'secret') {
			const urls = secretUrls
				.split('\n')
				.map((u) => u.trim())
				.filter((u) => u !== '');
			const notes = secretNotes;
			const rawCustom = secretCustomFields
				.map((r) => ({ name: r.name.trim(), kind: r.kind, value: r.value }))
				.filter((r) => r.name !== '' || r.value !== '');
			const seenCf: Record<string, true> = Object.create(null) as Record<string, true>;
			const custom_fields: CustomFieldDto[] = [];
			for (const cf of rawCustom) {
				if (cf.name === '') throw new Error('Every custom field must have a name.');
				if (Object.hasOwn(seenCf, cf.name))
					throw new Error(`Duplicate custom field name: ${cf.name}`);
				seenCf[cf.name] = true;
				custom_fields.push(cf);
			}

			if (secretMode === 'opaque') {
				if (secretOpaque === '') {
					throw new Error('Secret value is required.');
				}
				return {
					payload: {
						kind: 'secret',
						mode: 'opaque',
						value: encodeUtf8ToBase64(secretOpaque),
						urls,
						notes,
						custom_fields
					}
				};
			}
			const fields = kvRows
				.map((r) => ({ name: r.name.trim(), value: r.value }))
				.filter((r) => r.name !== '' || r.value !== '');
			if (fields.length === 0) {
				throw new Error('Add at least one key-value field.');
			}
			const seen: Record<string, true> = Object.create(null) as Record<string, true>;
			for (const field of fields) {
				if (field.name === '') throw new Error('Every KV field must have a name.');
				if (Object.hasOwn(seen, field.name)) throw new Error(`Duplicate field name: ${field.name}`);
				seen[field.name] = true;
			}
			return {
				payload: {
					kind: 'secret',
					mode: 'kv_fields',
					fields: fields.map((f) => ({
						name: f.name,
						value: encodeUtf8ToBase64(f.value)
					})),
					urls,
					notes,
					custom_fields
				}
			};
		}

		if (kind === 'certificate') {
			const trimmedLeaf = certLeaf.trim();
			if (trimmedLeaf === '') throw new Error('Certificate body is required.');
			if (certSerial.trim() === '') throw new Error('Certificate serial is required.');

			let leafBase64: string;
			if (certEncoding === 'pem') {
				leafBase64 = encodeUtf8ToBase64(trimmedLeaf);
			} else if (certEncoding === 'openssh_cert') {
				const parts = trimmedLeaf.split(/\s+/);
				leafBase64 = parts.length >= 2 && parts[0].includes('-cert-') ? parts[1] : trimmedLeaf;
			} else {
				leafBase64 = trimmedLeaf;
			}

			return {
				payload: {
					kind: 'certificate',
					encoding: certEncoding,
					leaf: leafBase64,
					chain: []
				},
				certMeta: {
					encoding: certEncoding,
					subject: certSubject.trim(),
					issuer: certIssuer.trim(),
					serial: certSerial.trim(),
					not_before: certNotBefore.trim(),
					not_after: certNotAfter.trim()
				}
			};
		}

		if (kind === 'key') {
			const algLabel = keyAlgorithm.trim();
			if (algLabel === '') throw new Error('Key algorithm is required.');

			if (keyUsage === 'ssh') {
				if (sshPubBlobB64.trim() === '') {
					throw new Error('Paste an OpenSSH public key line or provide the public blob (base64).');
				}
				let privDto: SshPrivateKeyDto | undefined;
				if (keyVisibility === 'private') {
					if (sshAlg === 'ed25519') {
						const seed = toBase64Key32(sshPrivateSeedOrScalar);
						if (!seed)
							throw new Error('Ed25519 32-byte private seed (64 hex or base64) is required.');
						privDto = { alg: 'ed25519', seed };
					} else if (sshAlg === 'ecdsa_nist_p256') {
						const scalar = toBase64Key32(sshPrivateSeedOrScalar);
						if (!scalar) {
							throw new Error('ECDSA P-256 32-byte scalar (64 hex or base64) is required.');
						}
						privDto = { alg: 'ecdsa_nist_p256', scalar };
					} else {
						if (sshRsaE.trim() === '' || sshRsaP.trim() === '' || sshRsaQ.trim() === '') {
							throw new Error('RSA private parameters (e, p, q in base64) are required.');
						}
						privDto = {
							alg: 'rsa',
							e_be: sshRsaE.trim(),
							p_be: sshRsaP.trim(),
							q_be: sshRsaQ.trim()
						};
					}
				}
				return {
					payload: {
						kind: 'key',
						key_usage: 'ssh',
						visibility: keyVisibility,
						algorithm: algLabel,
						body: {
							format: 'ssh_parsed',
							alg: sshAlg,
							pub_blob: sshPubBlobB64.trim(),
							comment: sshComment.trim(),
							private: privDto
						}
					}
				};
			}

			if (keyRawText.trim() === '') {
				throw new Error('Key material is required.');
			}
			const rawBytes = keyRawIsBase64 ? keyRawText.trim() : encodeUtf8ToBase64(keyRawText);
			return {
				payload: {
					kind: 'key',
					key_usage: keyUsage,
					visibility: keyVisibility,
					algorithm: algLabel,
					body: {
						format: 'generic_raw',
						bytes: rawBytes
					}
				}
			};
		}

		if (kind === 'login') {
			if (loginUsername.trim() === '') {
				throw new Error('Username is required.');
			}
			const urls = loginUrls
				.split('\n')
				.map((u) => u.trim())
				.filter((u) => u !== '');
			return {
				payload: {
					kind: 'login',
					username: loginUsername,
					password: loginPassword,
					urls,
					recovery_codes: [],
					custom_fields: [],
					notes: loginNotes
				}
			};
		}

		// note
		return {
			payload: {
				kind: 'note',
				body: noteBody,
				tags,
				custom_fields: []
			}
		};
	}

	async function handleSubmit(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		errorMsg = null;

		const cleanPath = path.trim();
		if (cleanPath === '' || cleanPath.startsWith('/') || cleanPath.endsWith('/')) {
			errorMsg = 'Path is required (e.g. prod/db/password) without leading or trailing slashes.';
			return;
		}

		let built: ReturnType<typeof buildPayload>;
		try {
			built = buildPayload();
		} catch (err) {
			errorMsg = err instanceof Error ? err.message : 'Invalid form input.';
			return;
		}

		const tags = tagsInput
			.split(',')
			.map((t) => t.trim())
			.filter((t) => t !== '');

		busy = true;
		try {
			let saved: SecretSummaryDto;
			if (editDetail) {
				saved = await updateTypedSecret(vaultId, kind, editDetail.secret.id, {
					expected_row_version: editDetail.secret.row_version,
					path: cleanPath,
					folder_id: editDetail.secret.folder_id ?? undefined,
					title: title.trim() === '' ? undefined : title.trim(),
					tags,
					summary: summary.trim() === '' ? undefined : summary.trim(),
					payload: built.payload,
					cert_meta: built.certMeta
				});
			} else {
				saved = await createTypedSecret(vaultId, kind, {
					path: cleanPath,
					title: title.trim() === '' ? undefined : title.trim(),
					tags,
					summary: summary.trim() === '' ? undefined : summary.trim(),
					payload: built.payload,
					cert_meta: built.certMeta
				});

				if (kind === 'certificate' && certLinkedKeyId !== '') {
					await createLink(vaultId, {
						link_kind: 'cert_key',
						source_id: saved.id,
						source_kind: 'certificate',
						target_id: certLinkedKeyId,
						target_kind: 'key'
					});
				}
			}

			clearSensitiveInputs();
			onsaved(saved, !editDetail);
		} catch (error) {
			if (isUnauthorizedError(error)) {
				clearSensitiveInputs();
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				clearSensitiveInputs();
				onlocked();
				return;
			}
			errorMsg = describeVaultError(error);
		} finally {
			busy = false;
		}
	}
</script>

<Card.Root>
	<Card.Header>
		<div class="flex items-center justify-between gap-2">
			<Card.Title class="text-base">
				{isEditing
					? `New Version (v${(editDetail?.secret.current_version_num ?? 0) + 1})`
					: 'Create Entry'}
			</Card.Title>
			<Button
				size="sm"
				variant="ghost"
				disabled={busy}
				onclick={() => {
					clearSensitiveInputs();
					onclose();
				}}
			>
				Cancel
			</Button>
		</div>
		<Card.Description>
			{isEditing
				? `Creates a new immutable ciphertext version for ${editDetail?.secret.path}.`
				: 'All payload fields are encrypted server-side under the active vault DEK.'}
		</Card.Description>
	</Card.Header>

	<Card.Content>
		<form class="flex flex-col gap-4" onsubmit={handleSubmit}>
			<div class="grid gap-3 sm:grid-cols-2">
				<div class="flex flex-col gap-1.5">
					<label for="secret-kind" class="text-xs font-medium">Resource Kind</label>
					<select
						id="secret-kind"
						bind:value={kind}
						disabled={busy || isEditing}
						class="h-8 rounded-lg border border-input bg-background px-2.5 text-sm focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none disabled:opacity-60"
					>
						<option value="secret">Secret</option>
						<option value="certificate">Certificate</option>
						<option value="key">Key / SSH Key</option>
						<option value="login">Login</option>
						<option value="note">Note</option>
					</select>
				</div>

				<div class="flex flex-col gap-1.5">
					<label for="secret-group" class="text-xs font-medium">Group / Folder</label>
					<select
						id="secret-group"
						bind:value={group}
						onchange={(event) => {
							const nextGroup = event.currentTarget.value;
							const leaf = path.split('/').at(-1) ?? '';
							path = [nextGroup, leaf].filter(Boolean).join('/');
						}}
						disabled={busy || isEditing}
						class="h-8 rounded-lg border border-input bg-background px-2.5 text-sm"
					>
						<option value="">All entries (root)</option>
						{#if isEditing && group && !groupPaths.includes(`${group}/`)}
							<option value={group}>{group}</option>
						{/if}
						{#each groupPaths as groupPath (groupPath)}<option value={groupPath.slice(0, -1)}>
								{groupPath.slice(0, -1)}
							</option>{/each}
					</select>
				</div>
				<div class="flex flex-col gap-1.5">
					<label for="secret-path" class="text-xs font-medium">Path / Name</label>
					<Input
						id="secret-path"
						bind:value={path}
						oninput={() => (pathOverridden = true)}
						list="secret-path-suggestions"
						class="font-mono text-xs"
						placeholder="prod/api/token"
						disabled={busy}
					/>
					<datalist id="secret-path-suggestions">
						{#each suggestions as suggestion (suggestion)}<option value={suggestion}
							></option>{/each}
					</datalist>
				</div>

				<div class="flex flex-col gap-1.5">
					<label for="secret-title" class="text-xs font-medium">Title</label>
					<Input
						id="secret-title"
						bind:value={title}
						placeholder="Production API Token"
						disabled={busy}
					/>
				</div>

				<div class="flex flex-col gap-1.5">
					<label for="secret-tags" class="text-xs font-medium">Tags (comma-separated)</label>
					<Input
						id="secret-tags"
						bind:value={tagsInput}
						placeholder="prod, backend"
						disabled={busy}
					/>
					{#if tagsPreview.length}
						<div class="flex flex-wrap gap-1" aria-label="Tag preview">
							{#each tagsPreview as tag, index (index)}
								<span
									class="rounded-md border border-[var(--vael-border-subtle)] px-2 py-0.5 text-xs"
								>
									{#if 'key' in tag}<span class="inline-flex items-center">
											<span class="text-muted-foreground">{tag.key}=</span><span>{tag.value}</span>
										</span>{:else}{tag.raw}{/if}
								</span>
							{/each}
						</div>
					{/if}
				</div>
			</div>

			{#if kind === 'secret'}
				<div class="flex flex-col gap-3 rounded-lg border border-border p-3">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<span class="text-xs font-medium">Secret Format</span>
						<div class="flex gap-1.5" role="group" aria-label="Secret format">
							<Button
								type="button"
								size="xs"
								variant={secretMode === 'opaque' ? 'default' : 'outline'}
								aria-pressed={secretMode === 'opaque'}
								disabled={busy}
								onclick={() => {
									secretMode = 'opaque';
								}}
							>
								Raw Value
							</Button>
							<Button
								type="button"
								size="xs"
								variant={secretMode === 'kv_fields' ? 'default' : 'outline'}
								aria-pressed={secretMode === 'kv_fields'}
								disabled={busy}
								onclick={() => {
									secretMode = 'kv_fields';
								}}
							>
								Key-Value Fields
							</Button>
						</div>
					</div>

					{#if secretMode === 'opaque'}
						<div class="flex flex-col gap-1.5">
							<label for="secret-opaque" class="text-xs font-medium">Secret Value</label>
							<textarea
								id="secret-opaque"
								bind:value={secretOpaque}
								rows={4}
								autocomplete="off"
								spellcheck={false}
								placeholder="Enter secret value…"
								disabled={busy}
								class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							></textarea>
						</div>
					{:else}
						<div class="flex flex-col gap-2">
							{#each kvRows as row, idx (row.id)}
								<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1fr_auto]">
									<Input
										bind:value={row.name}
										aria-label={`Field ${idx + 1} name`}
										placeholder="KEY_NAME"
										class="font-mono text-xs"
										disabled={busy}
									/>
									<Input
										bind:value={row.value}
										type="password"
										aria-label={`Field ${idx + 1} value`}
										placeholder="Secret value"
										class="font-mono text-xs"
										disabled={busy}
									/>
									<Button
										type="button"
										size="sm"
										variant="ghost"
										disabled={busy || kvRows.length <= 1}
										onclick={() => removeKvRow(row.id)}
									>
										Remove
									</Button>
								</div>
							{/each}
							<div>
								<Button
									type="button"
									size="xs"
									variant="outline"
									disabled={busy}
									onclick={addKvRow}
								>
									+ Add field
								</Button>
							</div>
						</div>
					{/if}

					<div class="flex flex-col gap-1.5">
						<label for="secret-urls" class="text-xs font-medium">Website URLs (one per line)</label>
						<textarea
							id="secret-urls"
							bind:value={secretUrls}
							rows={2}
							placeholder="https://api.example.com"
							disabled={busy}
							class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
						></textarea>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="secret-notes" class="text-xs font-medium">Notes</label>
						<textarea
							id="secret-notes"
							bind:value={secretNotes}
							rows={2}
							autocomplete="off"
							spellcheck={false}
							placeholder="Optional secret notes…"
							disabled={busy}
							class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
						></textarea>
					</div>

					<div class="flex flex-col gap-2">
						<div class="flex items-center justify-between gap-2">
							<span class="text-xs font-medium">Custom Fields</span>
							<Button
								type="button"
								size="xs"
								variant="outline"
								disabled={busy || secretCustomFields.length >= 32}
								onclick={addSecretCustomField}
							>
								+ Add custom field
							</Button>
						</div>
						{#each secretCustomFields as cf, idx (cf.id)}
							<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_auto_1fr_auto]">
								<Input
									bind:value={cf.name}
									aria-label={`Custom field ${idx + 1} name`}
									placeholder="Field name"
									class="text-xs"
									disabled={busy}
								/>
								<select
									bind:value={cf.kind}
									aria-label={`Custom field ${idx + 1} kind`}
									disabled={busy}
									class="h-8 rounded-lg border border-input bg-background px-2 text-xs"
								>
									<option value="text">Text</option>
									<option value="hidden">Hidden</option>
								</select>
								<Input
									bind:value={cf.value}
									type={cf.kind === 'hidden' ? 'password' : 'text'}
									aria-label={`Custom field ${idx + 1} value`}
									placeholder="Value"
									class="font-mono text-xs"
									disabled={busy}
								/>
								<Button
									type="button"
									size="sm"
									variant="ghost"
									disabled={busy}
									onclick={() => removeSecretCustomField(cf.id)}
								>
									Remove
								</Button>
							</div>
						{/each}
					</div>
				</div>
			{:else if kind === 'certificate'}
				<div class="flex flex-col gap-3 rounded-lg border border-border p-3">
					<div class="grid gap-3 sm:grid-cols-2">
						<div class="flex flex-col gap-1.5">
							<label for="cert-encoding" class="text-xs font-medium">Encoding</label>
							<select
								id="cert-encoding"
								bind:value={certEncoding}
								disabled={busy}
								class="h-8 rounded-lg border border-input bg-background px-2.5 text-sm focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							>
								<option value="pem">PEM (X.509)</option>
								<option value="der">DER (Base64)</option>
								<option value="openssh_cert">OpenSSH Certificate</option>
							</select>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="cert-serial" class="text-xs font-medium">Serial</label>
							<Input
								id="cert-serial"
								bind:value={certSerial}
								class="font-mono text-xs"
								placeholder="01ab23cd"
								disabled={busy}
							/>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="cert-subject" class="text-xs font-medium">Subject</label>
							<Input
								id="cert-subject"
								bind:value={certSubject}
								placeholder="CN=api.example.internal"
								disabled={busy}
							/>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="cert-issuer" class="text-xs font-medium">Issuer</label>
							<Input
								id="cert-issuer"
								bind:value={certIssuer}
								placeholder="CN=Internal Root CA"
								disabled={busy}
							/>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="cert-not-before" class="text-xs font-medium">Not Before (RFC3339)</label>
							<Input
								id="cert-not-before"
								bind:value={certNotBefore}
								class="font-mono text-xs"
								disabled={busy}
							/>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="cert-not-after" class="text-xs font-medium">Not After (RFC3339)</label>
							<Input
								id="cert-not-after"
								bind:value={certNotAfter}
								class="font-mono text-xs"
								disabled={busy}
							/>
						</div>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="cert-leaf" class="text-xs font-medium">
							{certEncoding === 'pem'
								? 'PEM Certificate (-----BEGIN CERTIFICATE-----)'
								: certEncoding === 'openssh_cert'
									? 'OpenSSH Certificate Line or Base64 Blob'
									: 'DER Certificate (Base64)'}
						</label>
						<textarea
							id="cert-leaf"
							bind:value={certLeaf}
							rows={5}
							autocomplete="off"
							spellcheck={false}
							placeholder={certEncoding === 'pem'
								? '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----'
								: 'Base64 encoded certificate…'}
							disabled={busy}
							class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
						></textarea>
					</div>

					{#if !isEditing && availableKeys.length > 0}
						<div class="flex flex-col gap-1.5">
							<label for="cert-link-key" class="text-xs font-medium">
								Link to Key (<code>cert_key</code>, optional)
							</label>
							<select
								id="cert-link-key"
								bind:value={certLinkedKeyId}
								disabled={busy}
								class="h-8 rounded-lg border border-input bg-background px-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							>
								<option value="">None</option>
								{#each availableKeys as k (k.id)}
									<option value={k.id}>{k.title ?? k.path} ({k.path})</option>
								{/each}
							</select>
						</div>
					{/if}
				</div>
			{:else if kind === 'key'}
				<div class="flex flex-col gap-3 rounded-lg border border-border p-3">
					<div class="grid gap-3 sm:grid-cols-3">
						<div class="flex flex-col gap-1.5">
							<label for="key-usage" class="text-xs font-medium">Key Usage</label>
							<select
								id="key-usage"
								bind:value={keyUsage}
								disabled={busy}
								onchange={() => {
									if (keyUsage !== 'ssh' && keyAlgorithm.startsWith('ssh-')) {
										keyAlgorithm = 'aes-256-gcm';
									} else if (keyUsage === 'ssh' && !keyAlgorithm.startsWith('ssh-')) {
										keyAlgorithm = 'ssh-ed25519';
									}
								}}
								class="h-8 rounded-lg border border-input bg-background px-2.5 text-sm focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							>
								<option value="ssh">SSH (ssh)</option>
								<option value="tls">TLS Private/Public (tls)</option>
								<option value="signing">Signing (signing)</option>
								<option value="symmetric">Symmetric (symmetric)</option>
								<option value="age">Age (age)</option>
								<option value="pgp">PGP (pgp)</option>
							</select>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="key-visibility" class="text-xs font-medium">Visibility</label>
							<select
								id="key-visibility"
								bind:value={keyVisibility}
								disabled={busy}
								class="h-8 rounded-lg border border-input bg-background px-2.5 text-sm focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							>
								<option value="public">public</option>
								<option value="private">private</option>
							</select>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="key-alg" class="text-xs font-medium">Algorithm</label>
							<Input
								id="key-alg"
								bind:value={keyAlgorithm}
								class="font-mono text-xs"
								placeholder="ssh-ed25519"
								disabled={busy}
							/>
						</div>
					</div>

					{#if keyUsage === 'ssh'}
						<div class="flex flex-col gap-1.5">
							<label for="ssh-pub-line" class="text-xs font-medium">
								Paste OpenSSH Public Key Line (auto-parses algorithm, blob &amp; comment)
							</label>
							<Input
								id="ssh-pub-line"
								bind:value={sshPublicLine}
								oninput={handleSshLineInput}
								class="font-mono text-xs"
								placeholder="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... ops@host"
								disabled={busy}
							/>
						</div>

						<div class="grid gap-3 sm:grid-cols-2">
							<div class="flex flex-col gap-1.5">
								<label for="ssh-alg" class="text-xs font-medium">SSH Parsed Algorithm</label>
								<select
									id="ssh-alg"
									bind:value={sshAlg}
									disabled={busy}
									class="h-8 rounded-lg border border-input bg-background px-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
								>
									<option value="ed25519">ed25519</option>
									<option value="ecdsa_nist_p256">ecdsa_nist_p256</option>
									<option value="rsa">rsa</option>
								</select>
							</div>

							<div class="flex flex-col gap-1.5">
								<label for="ssh-comment" class="text-xs font-medium">Comment</label>
								<Input
									id="ssh-comment"
									bind:value={sshComment}
									placeholder="ops@prod"
									disabled={busy}
								/>
							</div>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="ssh-pub-blob" class="text-xs font-medium">Public Key Blob (Base64)</label>
							<Input
								id="ssh-pub-blob"
								bind:value={sshPubBlobB64}
								class="font-mono text-xs"
								placeholder="AAAAC3NzaC1lZDI1NTE5AAAAI..."
								disabled={busy}
							/>
						</div>

						{#if keyVisibility === 'private'}
							{#if sshAlg === 'rsa'}
								<div class="grid gap-2 sm:grid-cols-3">
									<div class="flex flex-col gap-1">
										<label for="ssh-rsa-e" class="text-xs font-medium">RSA e (Base64)</label>
										<Input
											id="ssh-rsa-e"
											bind:value={sshRsaE}
											type="password"
											class="font-mono text-xs"
											disabled={busy}
										/>
									</div>
									<div class="flex flex-col gap-1">
										<label for="ssh-rsa-p" class="text-xs font-medium">RSA p (Base64)</label>
										<Input
											id="ssh-rsa-p"
											bind:value={sshRsaP}
											type="password"
											class="font-mono text-xs"
											disabled={busy}
										/>
									</div>
									<div class="flex flex-col gap-1">
										<label for="ssh-rsa-q" class="text-xs font-medium">RSA q (Base64)</label>
										<Input
											id="ssh-rsa-q"
											bind:value={sshRsaQ}
											type="password"
											class="font-mono text-xs"
											disabled={busy}
										/>
									</div>
								</div>
							{:else}
								<div class="flex flex-col gap-1.5">
									<label for="ssh-priv-seed" class="text-xs font-medium">
										{sshAlg === 'ed25519'
											? '32-byte Ed25519 Private Seed (64 hex or Base64)'
											: '32-byte P-256 Scalar (64 hex or Base64)'}
									</label>
									<Input
										id="ssh-priv-seed"
										bind:value={sshPrivateSeedOrScalar}
										type="password"
										class="font-mono text-xs"
										autocomplete="off"
										disabled={busy}
									/>
								</div>
							{/if}
						{/if}
					{:else}
						<div class="flex flex-col gap-1.5">
							<div class="flex items-center justify-between gap-2">
								<label for="key-raw-material" class="text-xs font-medium">Key Material</label>
								<label class="flex items-center gap-1.5 text-xs text-muted-foreground">
									<input type="checkbox" bind:checked={keyRawIsBase64} disabled={busy} />
									Input is Base64
								</label>
							</div>
							<textarea
								id="key-raw-material"
								bind:value={keyRawText}
								rows={4}
								autocomplete="off"
								spellcheck={false}
								placeholder="Paste key material (PEM, Age key, or Base64 bytes)…"
								disabled={busy}
								class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
							></textarea>
						</div>
					{/if}
				</div>
			{:else if kind === 'login'}
				<div class="flex flex-col gap-3 rounded-lg border border-border p-3">
					<div class="grid gap-3 sm:grid-cols-2">
						<div class="flex flex-col gap-1.5">
							<label for="login-username" class="text-xs font-medium">Username</label>
							<Input
								id="login-username"
								bind:value={loginUsername}
								required
								autocomplete="off"
								placeholder="ops@example.com"
								disabled={busy}
							/>
						</div>

						<div class="flex flex-col gap-1.5">
							<label for="login-password" class="text-xs font-medium">Password</label>
							<Input
								id="login-password"
								bind:value={loginPassword}
								type="password"
								autocomplete="new-password"
								placeholder="Password"
								disabled={busy}
							/>
						</div>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="login-urls" class="text-xs font-medium">URLs (one per line)</label>
						<textarea
							id="login-urls"
							bind:value={loginUrls}
							rows={2}
							placeholder="https://console.example.com"
							disabled={busy}
							class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 font-mono text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
						></textarea>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="login-notes" class="text-xs font-medium">Notes</label>
						<textarea
							id="login-notes"
							bind:value={loginNotes}
							rows={2}
							autocomplete="off"
							spellcheck={false}
							placeholder="Optional login notes…"
							disabled={busy}
							class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
						></textarea>
					</div>
				</div>
			{:else}
				<div class="flex flex-col gap-1.5 rounded-lg border border-border p-3">
					<label for="note-body" class="text-xs font-medium">Secure Note Body</label>
					<textarea
						id="note-body"
						bind:value={noteBody}
						rows={5}
						autocomplete="off"
						spellcheck={false}
						placeholder="Encrypted note content…"
						disabled={busy}
						class="w-full rounded-lg border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] p-2.5 text-sm focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none"
					></textarea>
				</div>
			{/if}

			<div class="flex flex-wrap items-center gap-3">
				<Button type="submit" disabled={busy}>
					{busy ? 'Saving…' : isEditing ? 'Save New Version' : 'Create Entry'}
				</Button>
				{#if errorMsg}
					<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
				{/if}
			</div>
		</form>
	</Card.Content>
</Card.Root>
