<script lang="ts">
	/**
	 * Signed-in account view: the current principal, vault members, and
	 * member groups for this instance. On a user instance there is only the
	 * account section.
	 */
	import { onMount, untrack } from 'svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { humanize } from '#lib/hierarchy';
	import {
		createVaultMemberGroup,
		describeVaultError,
		getMe,
		isUnauthorizedError,
		listVaultMemberGroups,
		listVaultMembers,
		type InstanceFlavor,
		type MeResponseDto
	} from '#lib/vault-api';
	import NameCard from './name-card.svelte';

	type Props = {
		me?: MeResponseDto | null;
		flavor?: InstanceFlavor | null;
		onunauthorized: () => void;
	};

	let { me = null, flavor = null, onunauthorized }: Props = $props();

	let profile = $state<MeResponseDto | null>(untrack(() => me));
	let memberLines = $state<Array<{ id: string; label: string }>>([]);
	let loading = $state(true);
	let failure = $state<string | null>(null);

	const isUserFlavor = $derived(flavor === 'user' || profile?.flavor === 'user');

	function fail(error: unknown) {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return;
		}
		failure = describeVaultError(error);
	}

	async function refresh() {
		loading = true;
		failure = null;
		try {
			if (!profile) profile = await getMe();
			if (!isUserFlavor) {
				const members = await listVaultMembers();
				memberLines = members.map((member) => ({
					id: member.principal_id,
					label: `${member.principal_id.slice(0, 8)} · ${humanize(member.role)} · ${humanize(member.state)}`
				}));
			}
		} catch (error) {
			fail(error);
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		void refresh();
	});
</script>

<div class="flex flex-col gap-6">
	<Card.Root>
		<Card.Header>
			<Card.Title>Account</Card.Title>
			<Card.Description>Your principal for this instance.</Card.Description>
			<Card.Action>
				<Button variant="outline" size="sm" disabled={loading} onclick={() => void refresh()}>
					Refresh
				</Button>
			</Card.Action>
		</Card.Header>
		<Card.Content class="flex flex-col gap-2">
			{#if loading}
				<p class="text-sm text-muted-foreground">Loading…</p>
			{:else if profile}
				<dl class="grid gap-2 text-sm sm:grid-cols-2">
					<div>
						<dt class="text-xs text-muted-foreground">Principal</dt>
						<dd class="font-mono text-xs break-all">
							{profile.principal_id ?? profile.user_id ?? '—'}
						</dd>
					</div>
					<div>
						<dt class="text-xs text-muted-foreground">Role</dt>
						<dd>{profile.role ? humanize(profile.role) : profile.is_admin ? 'Admin' : 'Member'}</dd>
					</div>
					{#if profile.email}
						<div>
							<dt class="text-xs text-muted-foreground">Email</dt>
							<dd>{profile.email}</dd>
						</div>
					{/if}
				</dl>
			{/if}
			{#if failure !== null}
				<p class="text-sm text-destructive" role="alert">{failure}</p>
			{/if}
		</Card.Content>
	</Card.Root>

	{#if isUserFlavor}
		<p class="text-sm text-muted-foreground">
			This instance has one user. Member sharing is available on family and business instances.
		</p>
	{:else}
		<Card.Root>
			<Card.Header>
				<Card.Title>Vault members</Card.Title>
				<Card.Description>Members of this instance and their roles.</Card.Description>
			</Card.Header>
			<Card.Content>
				{#if loading}
					<p class="text-sm text-muted-foreground">Loading…</p>
				{:else if memberLines.length === 0}
					<p class="text-sm text-muted-foreground">No members yet.</p>
				{:else}
					<ul class="flex flex-col divide-y">
						{#each memberLines as member (member.id)}
							<li
								class="flex flex-col gap-1 py-2 sm:flex-row sm:items-baseline sm:justify-between sm:gap-4"
							>
								<span class="text-sm font-medium">{member.label}</span>
								<code class="text-xs break-all text-muted-foreground">{member.id}</code>
							</li>
						{/each}
					</ul>
				{/if}
			</Card.Content>
		</Card.Root>

		<NameCard
			title="Member groups"
			noun="member group"
			description="Groups used to share vaults with several members at once."
			list={async () =>
				(await listVaultMemberGroups()).map((group) => ({ id: group.id, name: group.name }))}
			create={async (groupName: string) => (await createVaultMemberGroup(groupName)).id}
			{onunauthorized}
		/>
	{/if}
</div>
