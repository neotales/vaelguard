<script lang="ts">
	/**
	 * Members, member groups, and vault grants for the single instance.
	 *
	 * Family and business instances share one member engine. On a user
	 * instance this panel is a short note: there is only one person.
	 */
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import { humanize } from '#lib/hierarchy';
	import {
		addVaultMemberGroupMember,
		createGrant,
		createVaultMember,
		createVaultMemberGroup,
		deleteVaultMember,
		deleteVaultMemberGroup,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listGrants,
		listMembers,
		listVaultMemberGroups,
		listVaultMembers,
		removeVaultMemberGroupMember,
		revokeGrant,
		updateVaultMember,
		updateVaultMemberGroup,
		VAULT_CAPABILITIES,
		type GrantEffect,
		type GrantPrincipalKind,
		type GrantScopeKind,
		type GrantDto,
		type InstanceFlavor,
		type MemberDto,
		type MemberGroupDto,
		type MemberRole,
		type MemberState,
		type MeResponseDto,
		type VaultCapability,
		type VaultDto
	} from '#lib/vault-api';

	type Props = {
		me: MeResponseDto;
		vaults: VaultDto[];
		selectedVaultId: string | null;
		locked: boolean;
		flavor?: InstanceFlavor | null;
		onannounce: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let {
		me,
		vaults,
		selectedVaultId,
		locked,
		flavor = null,
		onannounce,
		onlocked,
		onunauthorized
	}: Props = $props();

	const selectClass =
		'h-8 w-full rounded-md border border-input bg-[var(--vael-bg-input)] px-2 text-sm [border-width:var(--vael-border-width,1px)] focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none';
	const MEMBER_ROLES: MemberRole[] = ['owner', 'admin', 'member'];
	const MEMBER_STATES: MemberState[] = ['active', 'suspended', 'revoked'];

	let members = $state<MemberDto[]>([]);
	let memberGroups = $state<MemberGroupDto[]>([]);
	let emailByUserId = $state<Record<string, string>>({});
	let loadingMembers = $state(false);
	let busy = $state(false);
	let memberError = $state<string | null>(null);
	let includeRevoked = $state(false);
	let confirmDeleteMemberId = $state<string | null>(null);
	let confirmDeleteGroupId = $state<string | null>(null);

	// Add-member form
	let newPrincipalId = $state('');
	let newRole = $state<MemberRole>('member');

	// Group forms
	let newGroupName = $state('');
	let renameGroupId = $state<string | null>(null);
	let renameGroupName = $state('');
	let groupMemberPrincipal = $state<Record<string, string>>({});

	// Grants state
	let grantVaultId = $state<string>('');
	let grants = $state<GrantDto[]>([]);
	let loadingGrants = $state(false);
	let grantError = $state<string | null>(null);
	let confirmRevokeGrantId = $state<string | null>(null);
	let scopeKind = $state<GrantScopeKind>('vault');
	let scopeTargetId = $state('');
	let principalKind = $state<GrantPrincipalKind>('user');
	let principalId = $state('');
	let grantEffect = $state<GrantEffect>('allow');
	let permissions = $state<VaultCapability[]>(['read_metadata']);
	let grantExpiresAt = $state('');

	const isUserFlavor = $derived(flavor === 'user');

	function fail(error: unknown, setError: (message: string) => void): boolean {
		if (isUnauthorizedError(error)) {
			onunauthorized();
			return true;
		}
		if (isLockedError(error)) {
			onlocked();
			return true;
		}
		setError(describeVaultError(error));
		return false;
	}

	function memberLabel(principalIdValue: string): string {
		const email = emailByUserId[principalIdValue];
		return email ? `${email} (${principalIdValue.slice(0, 8)})` : principalIdValue;
	}

	async function loadMembers() {
		if (isUserFlavor) return;
		loadingMembers = true;
		memberError = null;
		try {
			const [memberRows, groupRows] = await Promise.all([
				listVaultMembers(includeRevoked),
				listVaultMemberGroups()
			]);
			members = memberRows;
			memberGroups = groupRows;
			try {
				const authMembers = await listMembers();
				const map: Record<string, string> = {};
				for (const row of authMembers) map[row.user_id] = row.email;
				emailByUserId = map;
			} catch {
				// Labels fall back to principal ids.
			}
			if (principalId === '' && memberRows.length > 0) {
				principalId = memberRows[0].principal_id;
			}
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			loadingMembers = false;
		}
	}

	async function loadGrants() {
		if (locked || grantVaultId === '') {
			grants = [];
			return;
		}
		loadingGrants = true;
		grantError = null;
		try {
			grants = await listGrants(grantVaultId);
		} catch (error) {
			fail(error, (message) => (grantError = message));
		} finally {
			loadingGrants = false;
		}
	}

	$effect(() => {
		if (grantVaultId === '' && selectedVaultId) {
			grantVaultId = selectedVaultId;
		} else if (grantVaultId === '' && vaults.length > 0) {
			grantVaultId = vaults[0].id;
		}
	});

	$effect(() => {
		void isUserFlavor;
		void includeRevoked;
		void loadMembers();
	});

	$effect(() => {
		void grantVaultId;
		void locked;
		void loadGrants();
	});

	async function handleAddMember(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		const id = newPrincipalId.trim();
		if (id === '') {
			memberError = 'Principal ID is required.';
			return;
		}
		busy = true;
		memberError = null;
		try {
			await createVaultMember({ principal_id: id, role: newRole, state: 'active' });
			newPrincipalId = '';
			onannounce(`Added member ${memberLabel(id)}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleUpdateMember(member: MemberDto, role: MemberRole, state: MemberState) {
		if (busy) return;
		busy = true;
		memberError = null;
		try {
			await updateVaultMember(member.principal_id, {
				role,
				state,
				expected_row_version: member.row_version
			});
			onannounce(`Updated ${memberLabel(member.principal_id)}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleDeleteMember(member: MemberDto) {
		if (busy) return;
		busy = true;
		memberError = null;
		try {
			await deleteVaultMember(member.principal_id, member.row_version);
			confirmDeleteMemberId = null;
			onannounce(`Removed ${memberLabel(member.principal_id)}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleCreateGroup(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		const groupName = newGroupName.trim();
		if (groupName === '') {
			memberError = 'Group name is required.';
			return;
		}
		busy = true;
		memberError = null;
		try {
			await createVaultMemberGroup(groupName);
			newGroupName = '';
			onannounce(`Created group ${groupName}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleRenameGroup(group: MemberGroupDto) {
		if (busy) return;
		if (renameGroupName.trim() === '') {
			memberError = 'Group name is required.';
			return;
		}
		busy = true;
		memberError = null;
		try {
			await updateVaultMemberGroup(group.id, {
				name: renameGroupName.trim(),
				expected_row_version: group.row_version
			});
			renameGroupId = null;
			onannounce(`Renamed group to ${renameGroupName.trim()}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleDeleteGroup(group: MemberGroupDto) {
		if (busy) return;
		busy = true;
		memberError = null;
		try {
			await deleteVaultMemberGroup(group.id, group.row_version);
			confirmDeleteGroupId = null;
			onannounce(`Deleted group ${group.name}.`);
			await loadMembers();
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	async function handleGroupMembership(group: MemberGroupDto, add: boolean) {
		if (busy) return;
		const id = (groupMemberPrincipal[group.id] ?? '').trim();
		if (id === '') {
			memberError = 'Enter a principal ID to change group membership.';
			return;
		}
		busy = true;
		memberError = null;
		try {
			if (add) await addVaultMemberGroupMember(group.id, id);
			else await removeVaultMemberGroupMember(group.id, id);
			groupMemberPrincipal = { ...groupMemberPrincipal, [group.id]: '' };
			onannounce(
				add
					? `Added ${memberLabel(id)} to ${group.name}.`
					: `Removed ${memberLabel(id)} from ${group.name}.`
			);
		} catch (error) {
			fail(error, (message) => (memberError = message));
		} finally {
			busy = false;
		}
	}

	function togglePermission(cap: VaultCapability) {
		permissions = permissions.includes(cap)
			? permissions.filter((p) => p !== cap)
			: [...permissions, cap];
	}

	async function handleCreateGrant(event: SubmitEvent) {
		event.preventDefault();
		if (busy || grantVaultId === '') return;
		grantError = null;
		if (principalId.trim() === '') {
			grantError = 'Principal ID is required.';
			return;
		}
		if (scopeKind !== 'vault' && scopeTargetId.trim() === '') {
			grantError = `Provide a ${scopeKind === 'group' ? 'group' : 'secret'} UUID.`;
			return;
		}
		if (permissions.length === 0) {
			grantError = 'Select at least one capability.';
			return;
		}
		busy = true;
		try {
			await createGrant(grantVaultId, {
				grant_scope: scopeKind,
				group_id: scopeKind === 'group' ? scopeTargetId.trim() : undefined,
				secret_id: scopeKind === 'secret' ? scopeTargetId.trim() : undefined,
				principal_kind: principalKind,
				principal_id: principalId.trim(),
				effect: grantEffect,
				permissions,
				expires_at: grantExpiresAt.trim() === '' ? undefined : grantExpiresAt.trim()
			});
			scopeTargetId = '';
			onannounce(`Added ${grantEffect} grant.`);
			await loadGrants();
		} catch (error) {
			fail(error, (message) => (grantError = message));
		} finally {
			busy = false;
		}
	}

	async function handleRevokeGrant(grantId: string) {
		if (busy || grantVaultId === '') return;
		busy = true;
		grantError = null;
		try {
			await revokeGrant(grantVaultId, grantId);
			confirmRevokeGrantId = null;
			onannounce('Revoked vault grant.');
			await loadGrants();
		} catch (error) {
			fail(error, (message) => (grantError = message));
		} finally {
			busy = false;
		}
	}
</script>

{#if isUserFlavor}
	<section class="flex flex-col gap-2" aria-label="Members">
		<h2 class="text-base font-semibold">Members</h2>
		<p class="text-sm text-muted-foreground">
			This instance has one user. Member sharing is available on family and business instances.
		</p>
	</section>
{:else}
	<div class="flex flex-col gap-6">
		<section class="flex flex-col gap-3" aria-label="Members">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<h2 class="text-base font-semibold">Members</h2>
					<p class="text-xs text-muted-foreground">
						Signed in as {me.email ?? me.principal_id ?? me.user_id ?? 'member'}
						{#if me.role}· {humanize(me.role)}{/if}
					</p>
				</div>
				<div class="flex items-center gap-3">
					<label class="flex items-center gap-1.5 text-xs text-muted-foreground">
						<input type="checkbox" bind:checked={includeRevoked} disabled={busy} />
						Include revoked
					</label>
					<Button
						type="button"
						size="sm"
						variant="outline"
						disabled={loadingMembers || busy}
						onclick={() => void loadMembers()}
					>
						Refresh
					</Button>
				</div>
			</div>

			{#if memberError}
				<p class="text-sm text-destructive" role="alert">{memberError}</p>
			{/if}

			{#if loadingMembers}
				<p class="text-sm text-muted-foreground">Loading members…</p>
			{:else if members.length === 0}
				<p class="text-sm text-muted-foreground">No members yet.</p>
			{:else}
				<div class="overflow-x-auto">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr class="border-b border-border text-muted-foreground">
								<th class="py-2 pr-3 font-medium">Member</th>
								<th class="py-2 pr-3 font-medium">Role</th>
								<th class="py-2 pr-3 font-medium">State</th>
								<th class="py-2 text-right font-medium">Actions</th>
							</tr>
						</thead>
						<tbody class="divide-y divide-border">
							{#each members as member (member.principal_id)}
								<tr>
									<td class="py-2.5 pr-3">
										<div class="font-medium">{memberLabel(member.principal_id)}</div>
										{#if member.state !== 'active'}
											<span class="text-muted-foreground">{humanize(member.state)}</span>
										{/if}
									</td>
									<td class="py-2.5 pr-3">
										<label class="sr-only" for="role-{member.principal_id}">
											Role for {member.principal_id}
										</label>
										<select
											id="role-{member.principal_id}"
											class={selectClass}
											value={member.role}
											disabled={busy}
											onchange={(event) =>
												void handleUpdateMember(
													member,
													event.currentTarget.value as MemberRole,
													member.state
												)}
										>
											{#each MEMBER_ROLES as role (role)}
												<option value={role}>{humanize(role)}</option>
											{/each}
										</select>
									</td>
									<td class="py-2.5 pr-3">
										<label class="sr-only" for="state-{member.principal_id}">
											State for {member.principal_id}
										</label>
										<select
											id="state-{member.principal_id}"
											class={selectClass}
											value={member.state}
											disabled={busy}
											onchange={(event) =>
												void handleUpdateMember(
													member,
													member.role,
													event.currentTarget.value as MemberState
												)}
										>
											{#each MEMBER_STATES as state (state)}
												<option value={state}>{humanize(state)}</option>
											{/each}
										</select>
									</td>
									<td class="py-2.5 text-right">
										{#if confirmDeleteMemberId === member.principal_id}
											<div class="flex flex-wrap justify-end gap-1">
												<Button
													type="button"
													size="xs"
													variant="destructive"
													disabled={busy}
													onclick={() => void handleDeleteMember(member)}
												>
													Confirm remove
												</Button>
												<Button
													type="button"
													size="xs"
													variant="ghost"
													disabled={busy}
													onclick={() => (confirmDeleteMemberId = null)}
												>
													Cancel
												</Button>
											</div>
										{:else}
											<Button
												type="button"
												size="xs"
												variant="ghost"
												class="text-destructive"
												disabled={busy}
												onclick={() => (confirmDeleteMemberId = member.principal_id)}
											>
												Remove
											</Button>
										{/if}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}

			<form
				class="flex flex-col gap-2 border-t border-border pt-3 sm:flex-row sm:items-end"
				onsubmit={handleAddMember}
			>
				<div class="flex flex-1 flex-col gap-1">
					<label for="new-member-id" class="text-xs font-medium">Principal ID</label>
					<Input
						id="new-member-id"
						bind:value={newPrincipalId}
						class="font-mono text-xs"
						placeholder="User UUID"
						disabled={busy}
					/>
				</div>
				<div class="flex flex-col gap-1">
					<label for="new-member-role" class="text-xs font-medium">Role</label>
					<select id="new-member-role" class={selectClass} bind:value={newRole} disabled={busy}>
						{#each MEMBER_ROLES as role (role)}
							<option value={role}>{humanize(role)}</option>
						{/each}
					</select>
				</div>
				<Button type="submit" size="sm" disabled={busy}>Add member</Button>
			</form>
		</section>

		<section class="flex flex-col gap-3 border-t border-border pt-4" aria-label="Member groups">
			<h2 class="text-base font-semibold">Member groups</h2>
			{#if memberGroups.length === 0}
				<p class="text-sm text-muted-foreground">No member groups yet.</p>
			{:else}
				<ul class="flex flex-col divide-y divide-border">
					{#each memberGroups as group (group.id)}
						<li class="flex flex-col gap-2 py-2.5">
							<div class="flex flex-wrap items-center gap-2">
								{#if renameGroupId === group.id}
									<form
										class="flex flex-wrap items-center gap-2"
										onsubmit={(event) => {
											event.preventDefault();
											void handleRenameGroup(group);
										}}
									>
										<label class="sr-only" for="rename-group-{group.id}">Group name</label>
										<Input
											id="rename-group-{group.id}"
											bind:value={renameGroupName}
											disabled={busy}
										/>
										<Button type="submit" size="xs" disabled={busy}>Save name</Button>
										<Button
											type="button"
											size="xs"
											variant="ghost"
											disabled={busy}
											onclick={() => (renameGroupId = null)}
										>
											Cancel
										</Button>
									</form>
								{:else}
									<span class="text-sm font-medium">{group.name}</span>
									<Button
										type="button"
										size="xs"
										variant="ghost"
										disabled={busy}
										onclick={() => {
											renameGroupId = group.id;
											renameGroupName = group.name;
										}}
									>
										Rename
									</Button>
									{#if confirmDeleteGroupId === group.id}
										<Button
											type="button"
											size="xs"
											variant="destructive"
											disabled={busy}
											onclick={() => void handleDeleteGroup(group)}
										>
											Confirm delete
										</Button>
										<Button
											type="button"
											size="xs"
											variant="ghost"
											disabled={busy}
											onclick={() => (confirmDeleteGroupId = null)}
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
											onclick={() => (confirmDeleteGroupId = group.id)}
										>
											Delete
										</Button>
									{/if}
								{/if}
							</div>
							<div class="flex flex-wrap items-end gap-2">
								<div class="flex min-w-52 flex-1 flex-col gap-1">
									<label for="group-member-{group.id}" class="text-xs text-muted-foreground">
										Member principal ID
									</label>
									<Input
										id="group-member-{group.id}"
										class="font-mono text-xs"
										value={groupMemberPrincipal[group.id] ?? ''}
										disabled={busy}
										oninput={(event: Event & { currentTarget: HTMLInputElement }) =>
											(groupMemberPrincipal = {
												...groupMemberPrincipal,
												[group.id]: event.currentTarget.value
											})}
									/>
								</div>
								<Button
									type="button"
									size="sm"
									variant="outline"
									disabled={busy}
									onclick={() => void handleGroupMembership(group, true)}
								>
									Add to group
								</Button>
								<Button
									type="button"
									size="sm"
									variant="ghost"
									disabled={busy}
									onclick={() => void handleGroupMembership(group, false)}
								>
									Remove from group
								</Button>
							</div>
						</li>
					{/each}
				</ul>
			{/if}
			<form
				class="flex flex-wrap items-end gap-2 border-t border-border pt-3"
				onsubmit={handleCreateGroup}
			>
				<div class="flex min-w-52 flex-1 flex-col gap-1">
					<label for="new-group-name-access" class="text-xs font-medium">New group name</label>
					<Input
						id="new-group-name-access"
						bind:value={newGroupName}
						placeholder="Family archive"
						disabled={busy}
					/>
				</div>
				<Button type="submit" size="sm" disabled={busy}>Create group</Button>
			</form>
		</section>

		<section class="flex flex-col gap-3 border-t border-border pt-4" aria-label="Vault grants">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<h2 class="text-base font-semibold">Vault grants</h2>
				{#if vaults.length > 0}
					<div class="flex items-center gap-2">
						<label for="grant-vault-select" class="text-xs font-medium">Vault</label>
						<select
							id="grant-vault-select"
							bind:value={grantVaultId}
							class={selectClass}
							disabled={busy}
						>
							{#each vaults as v (v.id)}
								<option value={v.id}>{v.name} ({v.slug})</option>
							{/each}
						</select>
					</div>
				{/if}
			</div>
			<p class="text-sm text-muted-foreground">
				Allow and deny rules per vault. A deny always overrides an allow.
			</p>

			{#if locked}
				<p class="text-sm text-muted-foreground">
					Unlock the server to view or manage vault grants.
				</p>
			{:else if vaults.length === 0}
				<p class="text-sm text-muted-foreground">Create a vault first to manage its grants.</p>
			{:else}
				{#if grantError}
					<p class="text-sm text-destructive" role="alert">{grantError}</p>
				{/if}

				<form class="flex flex-col gap-3 border-t border-border pt-3" onsubmit={handleCreateGrant}>
					<div class="grid gap-3 sm:grid-cols-3">
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-scope" class="text-xs font-medium">Scope</label>
							<select id="grant-scope" class={selectClass} bind:value={scopeKind} disabled={busy}>
								<option value="vault">Vault</option>
								<option value="group">Group</option>
								<option value="secret">Secret</option>
							</select>
						</div>
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-principal-kind" class="text-xs font-medium">Principal kind</label>
							<select
								id="grant-principal-kind"
								class={selectClass}
								bind:value={principalKind}
								disabled={busy}
								onchange={() => {
									principalId = principalKind === 'user' ? (members[0]?.principal_id ?? '') : '';
								}}
							>
								<option value="user">User</option>
								<option value="group">Group</option>
								<option value="service_account">Service account</option>
							</select>
						</div>
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-effect" class="text-xs font-medium">Effect</label>
							<select
								id="grant-effect"
								class={selectClass}
								bind:value={grantEffect}
								disabled={busy}
							>
								<option value="allow">Allow</option>
								<option value="deny">Deny</option>
							</select>
						</div>
					</div>

					<div class="grid gap-3 sm:grid-cols-2">
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-principal-id" class="text-xs font-medium">Principal</label>
							{#if principalKind === 'user' && members.length > 0}
								<select
									id="grant-principal-id"
									class={selectClass}
									bind:value={principalId}
									disabled={busy}
								>
									{#each members as member (member.principal_id)}
										<option value={member.principal_id}>{memberLabel(member.principal_id)}</option>
									{/each}
								</select>
							{:else}
								<Input
									id="grant-principal-id"
									bind:value={principalId}
									class="font-mono text-xs"
									placeholder="Principal UUID"
									disabled={busy}
								/>
							{/if}
						</div>
						{#if scopeKind !== 'vault'}
							<div class="flex flex-col gap-1">
								<label for="grant-scope-id" class="text-xs font-medium">
									{scopeKind === 'group' ? 'Group UUID' : 'Secret UUID'}
								</label>
								<Input
									id="grant-scope-id"
									bind:value={scopeTargetId}
									class="font-mono text-xs"
									placeholder="UUIDv7"
									disabled={busy}
								/>
							</div>
						{/if}
					</div>

					<div class="flex max-w-sm flex-col gap-1">
						<label for="grant-expires" class="text-xs font-medium">Expires at (optional)</label>
						<Input
							id="grant-expires"
							bind:value={grantExpiresAt}
							class="font-mono text-xs"
							placeholder="RFC3339 timestamp"
							disabled={busy}
						/>
					</div>

					<fieldset class="flex flex-col gap-1.5">
						<legend class="text-xs font-medium">Capabilities</legend>
						<div class="flex flex-wrap gap-1.5">
							{#each VAULT_CAPABILITIES as cap (cap)}
								<label
									class="flex cursor-pointer items-center gap-1.5 rounded-md border border-border px-2 py-1 text-[11px] hover:bg-muted/40"
								>
									<input
										type="checkbox"
										checked={permissions.includes(cap)}
										disabled={busy}
										onchange={() => togglePermission(cap)}
									/>
									<code class="font-mono">{cap}</code>
								</label>
							{/each}
						</div>
					</fieldset>

					<div>
						<Button type="submit" size="sm" disabled={busy}>Add grant</Button>
					</div>
				</form>

				{#if loadingGrants}
					<p class="text-sm text-muted-foreground">Loading grants…</p>
				{:else if grants.length === 0}
					<p class="text-sm text-muted-foreground">No grants configured on this vault.</p>
				{:else}
					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr class="border-b border-border text-muted-foreground">
									<th class="py-2 pr-3 font-medium">Principal</th>
									<th class="py-2 pr-3 font-medium">Scope</th>
									<th class="py-2 pr-3 font-medium">Effect</th>
									<th class="py-2 pr-3 font-medium">Capabilities</th>
									<th class="py-2 pr-3 font-medium">Expires</th>
									<th class="py-2 text-right font-medium">Action</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each grants as g (g.id)}
									<tr>
										<td class="py-2 pr-3">
											<span class="text-muted-foreground">{humanize(g.principal_kind)}</span>
											<div class="mt-0.5 font-mono text-[11px]">
												{g.principal_kind === 'user' ? memberLabel(g.principal_id) : g.principal_id}
											</div>
										</td>
										<td class="py-2 pr-3 font-mono text-[11px]">
											{humanize(g.grant_scope)}
											{#if g.group_id}
												({g.group_id.slice(0, 8)})
											{:else if g.secret_id}
												({g.secret_id.slice(0, 8)})
											{/if}
										</td>
										<td class="py-2 pr-3">
											{#if g.effect === 'deny'}
												<Badge variant="destructive">Deny</Badge>
											{:else}
												<span>Allow</span>
											{/if}
										</td>
										<td class="py-2 pr-3">
											<div class="flex flex-wrap gap-1">
												{#each g.permissions as p (p)}
													<span
														class="rounded border border-border px-1.5 py-0.5 font-mono text-[10px]"
													>
														{p}
													</span>
												{/each}
											</div>
										</td>
										<td class="py-2 pr-3 font-mono text-[11px] text-muted-foreground">
											{g.expires_at ?? '—'}
											{#if g.revoked_at}
												<span class="text-destructive">revoked</span>
											{/if}
										</td>
										<td class="py-2 text-right">
											{#if !g.revoked_at}
												{#if confirmRevokeGrantId === g.id}
													<div class="flex flex-wrap justify-end gap-1">
														<Button
															type="button"
															size="xs"
															variant="destructive"
															disabled={busy}
															onclick={() => void handleRevokeGrant(g.id)}
														>
															Confirm revoke
														</Button>
														<Button
															type="button"
															size="xs"
															variant="ghost"
															disabled={busy}
															onclick={() => (confirmRevokeGrantId = null)}
														>
															Cancel
														</Button>
													</div>
												{:else}
													<Button
														type="button"
														size="xs"
														variant="destructive"
														disabled={busy}
														onclick={() => (confirmRevokeGrantId = g.id)}
													>
														Revoke
													</Button>
												{/if}
											{/if}
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}
			{/if}
		</section>
	</div>
{/if}
