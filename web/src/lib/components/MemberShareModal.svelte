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
	import { Checkbox } from '#lib/components/ui/checkbox/index.js';
	import * as Dialog from '#lib/components/ui/dialog/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { Label } from '#lib/components/ui/label/index.js';
	import * as Select from '#lib/components/ui/select/index.js';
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

	const compId = $props.id();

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
	let active = true;

	const shareUrl = $derived(
		created
			? buildShareFragmentUrl(
					window.location.origin,
					window.location.pathname,
					created.token.toUtf8()
				)
			: null
	);
	const recipientLabel = $derived.by(() => {
		const member = members.find((row) => row.principal_id === recipientId);
		if (member) return memberLabel(member);
		return members.length === 0 ? 'No other active members' : 'Choose a member';
	});

	function memberLabel(member: MemberDto): string {
		const email = emailByUserId[member.principal_id];
		return email
			? `${email} (${member.principal_id.slice(0, 8)}) · ${member.role}`
			: `${member.principal_id.slice(0, 8)} · ${member.role}`;
	}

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
			const result = await createMemberShare({
				recipient_principal_id: recipientId,
				vault_id: vaultId,
				domain,
				item_id: itemId,
				pinned_row_version: pinnedRowVersion,
				projection: projectionForRequest(),
				ttl_secs: ttlHours * 3600,
				max_views: limitViews ? maxViews : undefined
			});
			if (!active) {
				wipeBuffers([result.token]);
				return;
			}
			created = result;
			onannounce('Member link created.');
		} catch (error) {
			if (active) fail(error);
		} finally {
			if (active) busy = false;
		}
	}

	async function handleCopy() {
		if (!shareUrl) return;
		copied = await copySecretToClipboard(shareUrl);
		if (!copied) errorMsg = 'Clipboard write was blocked or unavailable.';
	}

	onMount(() => {
		triggerElement = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		void loadMembers();
	});

	onDestroy(() => {
		active = false;
		wipeCreated();
	});
</script>

<Dialog.Root
	open={true}
	onOpenChange={(open: boolean) => {
		if (!open) close();
	}}
>
	<Dialog.Content class="sm:max-w-lg">
		<Dialog.Header>
			<Dialog.Title>Create member link</Dialog.Title>
			<Dialog.Description>
				Share “{itemLabel}” with one member. The link stops working if the item changes.
			</Dialog.Description>
		</Dialog.Header>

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
				<Dialog.Footer>
					<Button type="button" variant="outline" onclick={close}>Done</Button>
					<Button type="button" onclick={() => void handleCopy()}>Copy link</Button>
				</Dialog.Footer>
			</div>
		{:else}
			<form class="flex flex-col gap-4" onsubmit={handleCreate}>
				<div class="flex flex-col gap-1.5">
					<Label for="share-recipient" class="text-xs">Recipient</Label>
					<Select.Root
						type="single"
						value={recipientId}
						onValueChange={(value: string) => (recipientId = value)}
						disabled={busy || members.length === 0}
					>
						<Select.Trigger id="share-recipient" class="w-full">
							<span class="truncate">{recipientLabel}</span>
						</Select.Trigger>
						<Select.Content>
							{#each members as member (member.principal_id)}
								<Select.Item value={member.principal_id} label={memberLabel(member)}>
									{memberLabel(member)}
								</Select.Item>
							{/each}
						</Select.Content>
					</Select.Root>
				</div>

				<fieldset class="flex flex-col gap-1.5">
					<legend class="text-xs font-medium">Include in the link</legend>
					{#if domain === 'cert'}
						<p class="text-sm text-muted-foreground">Certificate</p>
					{:else if domain === 'key'}
						<p class="text-sm text-muted-foreground">Public key</p>
					{:else}
						<div class="flex flex-col gap-1.5">
							{#each projectionOptions as option, index (option)}
								<div class="flex items-center gap-2">
									<Checkbox
										id="{compId}-projection-{index}"
										checked={selectedProjection.includes(option)}
										onCheckedChange={() => toggleProjection(option)}
										disabled={busy}
									/>
									<Label for="{compId}-projection-{index}" class="text-sm font-normal">
										<code>{option}</code>
									</Label>
								</div>
							{/each}
						</div>
						<p class="text-xs text-muted-foreground">
							If nothing is selected, only the primary value is shared.
						</p>
					{/if}
				</fieldset>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div class="flex flex-col gap-1.5">
						<Label for="share-ttl" class="text-xs">Lifetime (hours)</Label>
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
						<div class="flex h-8 items-center gap-2">
							<Checkbox
								id="share-limit-views"
								checked={limitViews}
								onCheckedChange={(checked: boolean) => (limitViews = checked)}
								disabled={busy}
							/>
							<Label for="share-limit-views" class="text-sm font-normal">Limit views</Label>
						</div>
					</div>
				</div>
				{#if limitViews}
					<div class="flex flex-col gap-1.5">
						<Label for="share-max-views" class="text-xs">Views (1 to 1000)</Label>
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

				<Dialog.Footer>
					<Button type="button" variant="outline" disabled={busy} onclick={close}>Cancel</Button>
					<Button type="submit" disabled={busy || members.length === 0 || recipientId === ''}>
						{busy ? 'Creating…' : 'Create link'}
					</Button>
				</Dialog.Footer>
			</form>
		{/if}
	</Dialog.Content>
</Dialog.Root>
