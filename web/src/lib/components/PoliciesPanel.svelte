<script lang="ts">
	const newline = '\n';
	import { onMount } from 'svelte';
	import { Plus } from '@lucide/svelte';
	import { tokenizeJson, validatePolicyJson, type PolicyEditorContext } from '#lib/policy-schema';
	import {
		ACCESS_CAPABILITIES,
		bindPolicy,
		createPolicy,
		evaluatePolicy,
		listPolicies,
		listVaults,
		listBackends,
		listPolicyBindings,
		revokePolicy,
		unbindPolicy,
		updatePolicy,
		describeVaultError,
		type EvaluatePolicyRequestDto,
		type PolicyDto,
		type PolicyDocumentDto,
		type PolicyBindingDto
	} from '#lib/vault-api';
	import { policyTemplate } from '#lib/workflow';
	import WorkflowForm from './WorkflowForm.svelte';
	let rows = $state<PolicyDto[]>([]);
	let selected = $state<PolicyDto | null>(null);
	let bindings = $state<PolicyBindingDto[]>([]);
	let error = $state('');
	let bindingKind = $state('user');
	let documentText = $state(JSON.stringify(policyTemplate(), null, 2));
	let editorContext = $state<PolicyEditorContext>({});
	let EditorComponent = $state<typeof import('./PolicyJsonEditor.svelte').default | null>(null);
	let editing = $state(false);
	let loading = $state(false);
	let busy = $state(false);
	let revokeId = $state('');
	let preview = $derived(tokenizeJson(documentText));
	function tokenClass(kind: string) {
		return kind === 'punctuation'
			? 'syn-punct'
			: kind === 'invalid'
				? 'syn-error'
				: kind === 'null'
					? 'syn-boolean'
					: `syn-${kind}`;
	}
	async function openEditor() {
		loading = true;
		try {
			EditorComponent = (await import('./PolicyJsonEditor.svelte')).default;
			editing = true;
		} catch {
			error = 'Could not load the editor. Try again.';
		} finally {
			loading = false;
		}
	}
	function newPolicy() {
		selected = null;
		bindings = [];
		documentText = JSON.stringify(policyTemplate(), null, 2);
		editing = false;
	}
	async function save(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		const data = new FormData(event.currentTarget as HTMLFormElement);
		const rawDoc = data.get('document');
		const rawDocument = typeof rawDoc === 'string' ? rawDoc : documentText;
		let document: unknown;
		const priority = Number(data.get('priority'));
		try {
			document = JSON.parse(rawDocument);
			if (!Number.isSafeInteger(priority)) throw new Error();
		} catch {
			error = 'Check the numbers and JSON fields.';
			return;
		}
		const validation = validatePolicyJson(rawDocument);
		if (!validation.valid) {
			const first = validation.diagnostics.find((d) => d.severity === 'error');
			error = first
				? `${first.message} (${first.path}, line ${first.line}).`
				: 'Check the policy document.';
			return;
		}
		busy = true;
		error = '';
		try {
			const row = selected
				? await updatePolicy(selected.id, {
						name: (data.get('name') as string) ?? '',
						description: data.get('description') ? (data.get('description') as string) : undefined,
						priority,
						document: document as PolicyDocumentDto,
						row_version: selected.row_version
					})
				: await createPolicy({
						name: (data.get('name') as string) ?? '',
						description: data.get('description') ? (data.get('description') as string) : undefined,
						priority,
						document: document as PolicyDocumentDto,
						bind_caller: data.has('bind_caller')
					});
			await refresh();
			await choose(row);
		} catch (e) {
			error = describeVaultError(e);
		} finally {
			busy = false;
		}
	}
	async function refresh() {
		try {
			rows = await listPolicies();
			error = '';
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function choose(row: PolicyDto) {
		selected = row;
		documentText = JSON.stringify(row.document, null, 2);
		editing = false;
		try {
			bindings = await listPolicyBindings(row.id);
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function remove(row: PolicyDto) {
		revokeId = '';
		try {
			await revokePolicy(row.id);
			selected = null;
			bindings = [];
			await refresh();
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	async function unbind(binding: PolicyBindingDto) {
		if (!selected || !confirm('Remove this policy binding?')) return;
		try {
			await unbindPolicy(selected.id, binding.id);
			await choose(selected);
		} catch (e) {
			error = describeVaultError(e);
		}
	}
	onMount(() => {
		void refresh();
		void listVaults()
			.then((vaults) => {
				editorContext = { ...editorContext, vaults };
			})
			.catch(() => {});
		void listBackends()
			.then((backends) => {
				editorContext = { ...editorContext, backends };
			})
			.catch(() => {});
	});
</script>

<section class="workflow workflow-wide" aria-label="Access policies">
	<header class="mb-5 flex flex-wrap items-start justify-between gap-4">
		<div>
			<h2>Access policies</h2>
			<p>Named rules enforced across native vaults and proxied remote stores.</p>
		</div>
		<button
			class="inline-flex items-center gap-1.5 whitespace-nowrap"
			type="button"
			onclick={newPolicy}
		>
			<Plus size={16} aria-hidden="true" /> New policy
		</button>
	</header>
	{#if error}<p role="alert">{error}</p>{/if}
	<div class="grid gap-5 lg:grid-cols-[280px_1fr]">
		<aside
			aria-label="Policy list"
			class="border border-[var(--vael-border-default)] bg-[var(--vael-bg-surface)] p-3"
		>
			<h3>Policies</h3>
			<ul>
				{#each rows as row (row.id)}<li
						class="my-2 rounded-lg border p-2 {selected?.id === row.id
							? 'border-[var(--vael-accent-solid)] bg-[var(--vael-accent-tint)]'
							: 'border-[var(--vael-border-default)]'}"
					>
						<button
							type="button"
							aria-pressed={selected?.id === row.id}
							class="w-full text-left"
							onclick={() => void choose(row)}
						>
							{row.name}
						</button>
						<p class="tabular-nums">
							{row.status} · priority {row.priority} · version {row.row_version}
						</p>
						<div class="flex flex-wrap items-center justify-end gap-1">
							{#if revokeId === row.id}<span>Revoke {row.name}?</span>
								<button type="button" onclick={() => void remove(row)}>Confirm revoke</button>
								<button type="button" onclick={() => (revokeId = '')}>Cancel</button>{:else}<button
									type="button"
									disabled={row.status !== 'active'}
									onclick={() => (revokeId = row.id)}
								>
									Revoke
								</button>{/if}
						</div>
					</li>{:else}<li>No policies yet.</li>{/each}
			</ul>
		</aside>
		<div class="min-w-0">
			{#key `${selected?.id ?? 'new'}:${selected?.row_version ?? 0}`}
				<form class="workflow-form" onsubmit={save}>
					<h3>{selected ? 'Save policy' : 'Create policy'}</h3>
					<fieldset class="workflow-fields" disabled={busy}>
						<label>
							<span>Name</span><input name="name" required value={selected?.name ?? ''} />
						</label>
						<label>
							<span>Description (optional)</span><input
								name="description"
								value={selected?.description ?? ''}
							/>
						</label>
						<label>
							<span>Priority</span><input
								name="priority"
								type="number"
								required
								value={selected?.priority ?? 0}
							/>
						</label>
						{#if !selected}<label>
								<span>Bind to my identity</span><input name="bind_caller" type="checkbox" checked />
							</label>{/if}
						<div class="col-span-full">
							<div class="mb-2 flex items-center justify-between gap-3">
								<span>Policy document</span>
								{#if editing && EditorComponent}
									<button type="button" onclick={() => (editing = false)}>Done editing JSON</button>
								{/if}
							</div>
							{#if editing && EditorComponent}
								<EditorComponent
									name="document"
									bind:value={documentText}
									context={editorContext}
									disabled={busy}
								/>
							{:else}
								<div class="workflow-actions">
									{#if !selected}<button
											type="button"
											onclick={() =>
												(documentText = JSON.stringify(policyTemplate(false), null, 2))}
										>
											Template: vaults
										</button><button
											type="button"
											onclick={() => (documentText = JSON.stringify(policyTemplate(true), null, 2))}
										>
											Template: remote backend
										</button>{/if}<button
										type="button"
										disabled={loading}
										onclick={() => void openEditor()}
									>
										Edit JSON (Schema + IntelliSense)
									</button>{#if loading}<span role="status">Loading editor…</span>{/if}
								</div>
								<pre
									class="code-editor max-h-80 overflow-auto border border-[var(--vael-border-default)] p-3 font-mono text-xs leading-6 whitespace-pre"
									aria-label="Policy JSON preview">{#each preview as line, i (i)}{#each line as token (token.start)}<span
												class={tokenClass(token.kind)}>{token.text}</span
											>{/each}{#if i < preview.length - 1}{newline}{/if}{/each}</pre>
								<input type="hidden" name="document" value={documentText} />
							{/if}
						</div>
					</fieldset>
					<div class="workflow-actions">
						<button disabled={busy}>
							{busy ? 'Working…' : selected ? 'Save policy' : 'Create policy'}
						</button>
					</div>
				</form>
			{/key}
			{#if selected}
				<h3>Bindings for {selected.name}</h3>
				<ul>
					{#each bindings as binding (binding.id)}<li>
							{binding.principal_kind}: {binding.principal_id ?? binding.external_name}
							{binding.revoked_at ? '(revoked)' : ''}
							<button disabled={!!binding.revoked_at} onclick={() => void unbind(binding)}>
								Unbind
							</button>
						</li>{/each}
				</ul>
				<label>
					Principal kind <select bind:value={bindingKind}>
						<option value="user">User UUID</option><option value="group">Group UUID</option><option
							value="external"
						>
							Vaelspire / IdP group name
						</option><option value="service_account">Service account UUID</option><option
							value="agent_token"
						>
							Agent token UUID
						</option>
					</select>
				</label>
				{#key `${selected.id}:${bindingKind}`}
					<WorkflowForm
						title="Add binding"
						fields={[
							{
								name: bindingKind === 'external' ? 'external_name' : 'principal_id',
								label: bindingKind === 'external' ? 'External group name' : 'Principal UUID'
							}
						]}
						submit={async (body: Record<string, unknown>) => {
							if (!selected) return;
							await bindPolicy(selected.id, {
								principal_kind: bindingKind === 'external' ? 'group' : bindingKind,
								principal_id: typeof body.principal_id === 'string' ? body.principal_id : null,
								external_name: typeof body.external_name === 'string' ? body.external_name : null
							});
							await choose(selected);
						}}
					/>
				{/key}
			{/if}
			<WorkflowForm
				title="Evaluate policy"
				fields={[
					{ name: 'target', label: 'Target', value: 'slug:vault1' },
					{ name: 'entry_id', label: 'Entry ID', optional: true },
					{ name: 'path', label: 'Path', optional: true },
					{
						name: 'kind',
						label: 'Kind',
						options: ['secret', 'cert', 'key', 'login', 'note', 'passkey', 'pki', 'jit', '*']
					},
					{
						name: 'capability',
						label: 'Capability',
						options: [...ACCESS_CAPABILITIES]
					},
					{
						name: 'principal',
						label: 'Principal JSON (omit to simulate my identity)',
						type: 'json',
						value: '',
						optional: true
					}
				]}
				submit={(body) => evaluatePolicy(body as EvaluatePolicyRequestDto)}
			/>
		</div>
	</div>
</section>
