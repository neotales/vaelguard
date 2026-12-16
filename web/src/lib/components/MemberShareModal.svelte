<script lang="ts">
	/**
	 * Expiring member share link creation.
	 *
	 * Available only for server-sealed items on family/business instances
	 * (the caller renders a plain note otherwise). The one-time token is held
	 * in a SecretBuffer, shown once as a `#share=` fragment URL, and wiped on
	 * close, Escape, or component destroy.
	 */
	import { onDestroy, onMount } from 'svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { buildShareFragmentUrl } from '#lib/hierarchy';
	import { copySecretToClipboard, wipeBuffers } from '#lib/secret-buffer';
	import {
		createMemberShare,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listMembers,
		listVaultMembers,
		type CreatedMemberShare,
		type MemberDto,
		type MembershipDto,
		type ShareDomain
	} from '#lib/vault-api';

	type Props = {
		vaultId: string;
		domain: ShareDomain;
		itemId: string;
		itemLabel: string;
		pinnedRowVersion: number;
		/** Secret projection choices (`value`, `notes`, field keys). Ignored for cert/key domains. */
		projectionOptions?: string[];
		mePrincipalId?: string | null;
		onclose: () => void;
		onannounce?: (message: string) => void;
		onlocked?: () => void;
		onunauthorized?: () => void;
	};

	let {
		vaultId,
		domain,
		itemId,
		itemLabel,
		pinnedRowVersion,
		projectionOptions = [],
		mePrincipalId = null,
		onclose,
		onannounce = () => {},
		onlocked = () => {},
		onunauthorized = () => {}
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';

	let members = $state<MemberDto[]>([]);
	let emailByUserId = $state<Record<string, string>>({});
	let triggerElement: HTMLElement | null = null;
	let recipientId = $state('');
	let selectedProjection = $state<string[]>([]);
	let ttlInput = $state('24');
	let limitViews = $state(false);
	let maxViewsInput = $state('10');
	let busy = $state(false);
	let errorMsg = $state<string | null>(null);
	let created = $state<CreatedMemberShare | null>(null);
	let copied = $state(false);
	let dialogEl = $state<HTMLElement | null>(null);

	const shareUrl = $derived(
		created
			? buildShareFragmentUrl(
					window.location.origin,
					window.location.pathname,
					created.token.toUtf8()
				)
			: null
	);

	function wipeCreated() {
		if (created) wipeBuffers([created.token]);
		created = null;
		copied = false;
	}

	function close() {
		wipeCreated();
		const trigger = triggerElement;
		onclose();
		trigger?.focus();
	}

	function fail(error: unknown) {
		if (isUnauthorizedError(error)) {
			wipeCreated();
			onunauthorized();
			return;
		}
		if (isLockedError(error)) {
			wipeCreated();
			onlocked();
			return;
		}
		errorMsg = describeVaultError(error);
	}

	async function loadMembers() {
		try {
			const authMembers = await listMembers().catch((): MembershipDto[] => []);
			const emails: Record<string, string> = {};
			for (const row of authMembers) emails[row.user_id] = row.email;
			emailByUserId = emails;
			const rows = await listVaultMembers();
			members = rows.filter(
				(member) => member.state === 'active' && member.principal_id !== mePrincipalId
			);
			if (recipientId === '' && members.length === 1) recipientId = members[0].principal_id;
		} catch (error) {
			fail(error);
		}
	}

	function toggleProjection(entry: string) {
		selectedProjection = selectedProjection.includes(entry)
			? selectedProjection.filter((value) => value !== entry)
			: [...selectedProjection, entry];
	}

	function projectionForRequest(): string[] {
		if (domain === 'cert') return ['leaf'];
		if (domain === 'key') return ['public_blob'];
		return selectedProjection.length > 0 ? [...selectedProjection] : ['value'];
	}

	async function handleCreate(event: SubmitEvent) {
		event.preventDefault();
		if (busy || created) return;
		errorMsg = null;
		if (recipientId === '') {
			errorMsg = 'Choose a recipient member.';
			return;
		}
		const ttlHours = Number(ttlInput);
		const maxViews = Number(maxViewsInput);
		if (!Number.isInteger(ttlHours) || ttlHours < 1 || ttlHours > 168) {
			errorMsg = 'Link lifetime must be between 1 and 168 hours.';
			return;
		}
		if (limitViews && (!Number.isInteger(maxViews) || maxViews < 1 || maxViews > 1000)) {
			errorMsg = 'Maximum views must be between 1 and 1000.';
			return;
		}
		busy = true;
		try {
			created = await createMemberShare({
				recipient_principal_id: recipientId,
				vault_id: vaultId,
				domain,
				item_id: itemId,
				pinned_row_version: pinnedRowVersion,
				projection: projectionForRequest(),
				ttl_secs: ttlHours * 3600,
				max_views: limitViews ? maxViews : undefined
			});
			onannounce('Member link created.');
		} catch (error) {
			fail(error);
		} finally {
			busy = false;
		}
	}

	async function handleCopy() {
		if (!shareUrl) return;
		copied = await copySecretToClipboard(shareUrl);
		if (!copied) errorMsg = 'Clipboard write was blocked or unavailable.';
	}

	function onKeydown(event: KeyboardEvent) {
		if (event.key === 'Escape') {
			event.preventDefault();
			close();
			return;
		}
		if (event.key === 'Tab' && dialogEl) {
			const focusables = Array.from(
				dialogEl.querySelectorAll<HTMLElement>(
					'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
				)
			).filter((element) => element.offsetParent !== null || element === document.activeElement);
			if (focusables.length === 0) return;
			const first = focusables[0];
			const last = focusables[focusables.length - 1];
			if (event.shiftKey && document.activeElement === first) {
				event.preventDefault();
				last.focus();
			} else if (!event.shiftKey && document.activeElement === last) {
				event.preventDefault();
				first.focus();
			}
		}
	}

	onMount(() => {
		triggerElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		void loadMembers();
		window.addEventListener('keydown', onKeydown);
		dialogEl?.querySelector<HTMLElement>('select, input, button')?.focus();
		return () => window.removeEventListener('keydown', onKeydown);
	});

	onDestroy(() => {
		wipeCreated();
	});
</script>

<div
	class="fixed inset-0 z-50 flex items-end justify-center bg-[var(--vael-bg-scrim)] p-0 sm:items-center sm:p-4"
	role="presentation"
	onclick={(event) => {
		if (event.target === event.currentTarget) close();
	}}
>
	<div
		bind:this={dialogEl}
		role="dialog"
		aria-modal="true"
		aria-labelledby="member-share-title"
		class="flex max-h-[92vh] w-full max-w-lg flex-col gap-4 overflow-y-auto rounded-t-lg border border-border bg-card p-5 text-foreground shadow-none sm:rounded-lg"
	>
		<div class="flex items-start justify-between gap-3">
			<div>
				<h2 id="member-share-title" class="text-base font-semibold">Create member link</h2>
				<p class="mt-1 text-sm text-muted-foreground">
					Share “{itemLabel}” with one member. The link stops working if the item changes.
				</p>
			</div>
			<Button type="button" size="sm" variant="ghost" disabled={busy} onclick={close}>Close</Button>
		</div>

		{#if created && shareUrl}
			<div class="flex flex-col gap-3">
				<p class="text-sm">
					Send this link to the recipient. It is shown once and cannot be recovered after you close
					this dialog.
				</p>
				<p class="rounded-md border border-border bg-background p-3 font-mono text-xs break-all">
					{shareUrl}
				</p>
				<p class="text-xs text-muted-foreground">
					Expires {created.expires_at}
					{#if created.max_views !== null}
						· up to {created.max_views} views
					{/if}
				</p>
				{#if copied}
					<p class="text-sm text-muted-foreground" role="status">Link copied.</p>
				{/if}
				<div class="flex flex-wrap gap-2">
					<Button type="button" onclick={() => void handleCopy()}>Copy link</Button>
					<Button type="button" variant="outline" onclick={close}>Done</Button>
				</div>
			</div>
		{:else}
			<form class="flex flex-col gap-4" onsubmit={handleCreate}>
				<div class="flex flex-col gap-1.5">
					<label for="share-recipient" class="text-xs font-medium">Recipient</label>
					<select
						id="share-recipient"
						class={selectClass}
						bind:value={recipientId}
						disabled={busy || members.length === 0}
						required
					>
						<option value="">
							{members.length === 0 ? 'No other active members' : 'Choose a member'}
						</option>
						{#each members as member (member.principal_id)}
							{@const email = emailByUserId[member.principal_id]}
							<option value={member.principal_id}>
								{email
									? `${email} (${member.principal_id.slice(0, 8)}) · ${member.role}`
									: `${member.principal_id.slice(0, 8)} · ${member.role}`}
							</option>
						{/each}
					</select>
					{#if members.length === 0}
						<p class="text-xs text-muted-foreground">
							Only active members of this instance can receive a link.
						</p>
					{/if}
				</div>

				<fieldset class="flex flex-col gap-1.5">
					<legend class="text-xs font-medium">Include in the link</legend>
					{#if domain === 'cert'}
						<p class="text-sm text-muted-foreground">Certificate</p>
					{:else if domain === 'key'}
						<p class="text-sm text-muted-foreground">Public key</p>
					{:else}
						<div class="flex flex-col gap-1">
							{#each projectionOptions as option (option)}
								<label class="flex items-center gap-2 text-sm">
									<input
										type="checkbox"
										checked={selectedProjection.includes(option)}
										disabled={busy}
										onchange={() => toggleProjection(option)}
									/>
									<code>{option}</code>
								</label>
							{/each}
						</div>
						<p class="text-xs text-muted-foreground">
							If nothing is selected, only the primary value is shared.
						</p>
					{/if}
				</fieldset>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="flex flex-col gap-1.5">
						<label for="share-ttl" class="text-xs font-medium">Lifetime (hours)</label>
						<Input
							id="share-ttl"
							type="number"
							min={1}
							max={168}
							bind:value={ttlInput}
							disabled={busy}
						/>
					</div>
					<div class="flex flex-col gap-1.5">
						<span class="text-xs font-medium" id="share-views-label">Maximum views</span>
						<label class="flex h-8 items-center gap-2 text-sm">
							<input type="checkbox" bind:checked={limitViews} disabled={busy} />
							Limit views
						</label>
					</div>
				</div>
				{#if limitViews}
					<div class="flex flex-col gap-1.5">
						<label for="share-max-views" class="text-xs font-medium">Views (1 to 1000)</label>
						<Input
							id="share-max-views"
							type="number"
							min={1}
							max={1000}
							bind:value={maxViewsInput}
							disabled={busy}
						/>
					</div>
				{/if}

				{#if errorMsg}
					<p class="text-sm text-destructive" role="alert">{errorMsg}</p>
				{/if}

				<div class="flex flex-wrap gap-2">
					<Button type="submit" disabled={busy || members.length === 0 || recipientId === ''}>
						{busy ? 'Creating…' : 'Create link'}
					</Button>
					<Button type="button" variant="outline" disabled={busy} onclick={close}>Cancel</Button>
				</div>
			</form>
		{/if}
	</div>
</div>
