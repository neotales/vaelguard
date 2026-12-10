<script lang="ts">
	/**
	 * Access & Roles panel:
	 * - Tenant members table with role badges + assign/revoke controls (admin/owner)
	 * - Admin user creation (`POST /sign-up`)
	 * - Per-vault `vault_grant` ACL list, add, and revoke controls
	 */
	import { ApiError, createMembership, describe, signUp } from '#lib/api';
	import { Badge } from '#lib/components/ui/badge/index.js';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import {
		assignMemberRole,
		createGrant,
		deleteGrant,
		describeVaultError,
		isLockedError,
		isUnauthorizedError,
		listGrants,
		listMembers,
		listRoles,
		removeMemberRole,
		VAULT_CAPABILITIES,
		type GrantEffect,
		type GrantPrincipalKind,
		type GrantScopeKind,
		type GrantDto,
		type MemberDto,
		type MeResponseDto,
		type RoleDto,
		type VaultCapability,
		type VaultDto
	} from '#lib/vault-api';

	type Props = {
		me: MeResponseDto;
		vaults: VaultDto[];
		selectedVaultId: string | null;
		locked: boolean;
		onannounce: (message: string) => void;
		onlocked: () => void;
		onunauthorized: () => void;
	};

	let { me, vaults, selectedVaultId, locked, onannounce, onlocked, onunauthorized }: Props =
		$props();

	let members = $state<MemberDto[]>([]);
	let roles = $state<RoleDto[]>([]);
	let loadingMembers = $state(false);
	let memberError = $state<string | null>(null);
	let busy = $state(false);

	// Create user form (admin)
	let newEmail = $state('');
	let newPassword = $state('');

	// Grants state
	let grantVaultId = $state<string>('');
	let grants = $state<GrantDto[]>([]);
	let loadingGrants = $state(false);
	let grantError = $state<string | null>(null);
	let confirmRevokeGrantId = $state<string | null>(null);
	let confirmRemoveRole = $state<{ userId: string; role: string } | null>(null);

	// New grant form
	let scopeKind = $state<GrantScopeKind>('vault');
	let scopeTargetId = $state('');
	let principalKind = $state<GrantPrincipalKind>('user');
	let principalId = $state('');
	let grantEffect = $state<GrantEffect>('allow');
	let permissions = $state<VaultCapability[]>(['vault:read_meta']);

	const isOwner = $derived(me.roles.includes('owner'));
	const roleChoices = $derived(
		roles.length > 0 ? roles.map((r) => r.name) : ['owner', 'admin', 'member']
	);

	$effect(() => {
		if (grantVaultId === '' && selectedVaultId) {
			grantVaultId = selectedVaultId;
		} else if (grantVaultId === '' && vaults.length > 0) {
			grantVaultId = vaults[0].id;
		}
	});

	async function loadRbac() {
		if (!me.is_admin) return;
		loadingMembers = true;
		memberError = null;
		try {
			const [m, r] = await Promise.all([listMembers(), listRoles()]);
			members = m;
			roles = r;
			if (principalId === '' && m.length > 0) {
				principalId = m[0].user_id;
			}
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			memberError = describeVaultError(error);
		} finally {
			loadingMembers = false;
		}
	}

	async function loadVaultGrants() {
		if (locked || grantVaultId === '') {
			grants = [];
			return;
		}
		loadingGrants = true;
		grantError = null;
		try {
			grants = await listGrants(grantVaultId);
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			grantError = describeVaultError(error);
		} finally {
			loadingGrants = false;
		}
	}

	$effect(() => {
		void loadRbac();
	});

	$effect(() => {
		const _vid = grantVaultId;
		const _locked = locked;
		void _vid;
		void _locked;
		void loadVaultGrants();
	});

	async function handleAssignRole(userId: string, roleName: string) {
		if (busy) return;
		busy = true;
		memberError = null;
		try {
			await assignMemberRole(userId, roleName);
			onannounce(`Assigned role "${roleName}".`);
			await loadRbac();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			memberError = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleRemoveRole(userId: string, roleName: string) {
		if (busy) return;
		busy = true;
		memberError = null;
		try {
			await removeMemberRole(userId, roleName);
			confirmRemoveRole = null;
			onannounce(`Removed role "${roleName}".`);
			await loadRbac();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			memberError = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleCreateUser(event: SubmitEvent) {
		event.preventDefault();
		if (busy) return;
		const email = newEmail.trim();
		const password = newPassword;
		if (email === '' || password === '') {
			memberError = 'Email and password are required to create a user.';
			return;
		}
		busy = true;
		memberError = null;
		try {
			const created = await signUp(email, password);
			await createMembership(created.id, 'active');
			newEmail = '';
			onannounce(`Created active member ${created.email}.`);
			await loadRbac();
		} catch (error) {
			if (error instanceof ApiError && error.status === 401) {
				onunauthorized();
				return;
			}
			memberError = describe(error);
		} finally {
			newPassword = '';
			busy = false;
		}
	}

	function togglePermission(cap: VaultCapability) {
		if (permissions.includes(cap)) {
			permissions = permissions.filter((p) => p !== cap);
		} else {
			permissions = [...permissions, cap];
		}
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
			grantError = `Provide a ${scopeKind} UUID.`;
			return;
		}
		if (permissions.length === 0) {
			grantError = 'Select at least one capability.';
			return;
		}

		busy = true;
		try {
			await createGrant(grantVaultId, {
				scope_kind: scopeKind,
				folder_id: scopeKind === 'folder' ? scopeTargetId.trim() : undefined,
				secret_id: scopeKind === 'item' ? scopeTargetId.trim() : undefined,
				principal_kind: principalKind,
				principal_id: principalId.trim(),
				effect: grantEffect,
				permissions
			});
			scopeTargetId = '';
			onannounce(`Added ${grantEffect} grant.`);
			await loadVaultGrants();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			grantError = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	async function handleRevokeGrant(grantId: string) {
		if (busy || grantVaultId === '') return;
		busy = true;
		grantError = null;
		try {
			await deleteGrant(grantVaultId, grantId);
			confirmRevokeGrantId = null;
			onannounce('Revoked vault grant.');
			await loadVaultGrants();
		} catch (error) {
			if (isUnauthorizedError(error)) {
				onunauthorized();
				return;
			}
			if (isLockedError(error)) {
				onlocked();
				return;
			}
			grantError = describeVaultError(error);
		} finally {
			busy = false;
		}
	}

	function resolveMemberLabel(id: string): string {
		const m = members.find((entry) => entry.user_id === id);
		return m ? `${m.email} (${id.slice(0, 8)})` : id;
	}
</script>

<div class="flex flex-col gap-6">
	<Card.Root>
		<Card.Header>
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div>
					<Card.Title class="text-base">Tenant Members &amp; Roles</Card.Title>
					<Card.Description>
						{#if me.is_admin}
							Assign or revoke tenant roles (<code>owner</code>, <code>admin</code>,
							<code>member</code>). Only owners can manage the <code>owner</code> role.
						{:else}
							Tenant member listing requires the <code>admin</code> or <code>owner</code> role.
						{/if}
					</Card.Description>
				</div>
				{#if me.is_admin}
					<Button
						size="sm"
						variant="outline"
						disabled={loadingMembers || busy}
						onclick={() => void loadRbac()}
					>
						Refresh
					</Button>
				{/if}
			</div>
		</Card.Header>

		<Card.Content class="flex flex-col gap-4">
			{#if !me.is_admin}
				<p class="text-sm text-muted-foreground">
					Your roles:
					{#each me.roles as role (role)}
						<Badge variant="outline" class="ml-1">{role}</Badge>
					{/each}
				</p>
			{:else}
				{#if memberError}
					<p class="text-sm text-destructive" role="alert">{memberError}</p>
				{/if}

				{#if loadingMembers}
					<p class="text-sm text-muted-foreground">Loading members…</p>
				{:else if members.length === 0}
					<p class="text-sm text-muted-foreground">No active members found.</p>
				{:else}
					<div class="overflow-x-auto">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr class="border-b border-border text-muted-foreground">
									<th class="py-2 pr-3 font-medium">Member</th>
									<th class="py-2 pr-3 font-medium">Status</th>
									<th class="py-2 pr-3 font-medium">Roles</th>
									<th class="py-2 text-right font-medium">Manage Roles</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each members as member (member.user_id)}
									<tr>
										<td class="py-2.5 pr-3">
											<div class="font-medium">{member.email}</div>
											<code class="text-[11px] text-muted-foreground">{member.user_id}</code>
										</td>
										<td class="py-2.5 pr-3">
											<Badge variant="outline">{member.status}</Badge>
										</td>
										<td class="py-2.5 pr-3">
											<div class="flex flex-wrap items-center gap-1.5">
												{#each member.roles as r (r)}
													{@const confirmingRole =
														confirmRemoveRole?.userId === member.user_id &&
														confirmRemoveRole?.role === r}
													<div
														class="inline-flex items-center gap-0.5 rounded-full border border-border px-1 py-0.5"
													>
														<Badge variant={r === 'owner' ? 'default' : 'secondary'}>
															{r}
														</Badge>
														{#if r !== 'owner' || isOwner}
															{#if confirmingRole}
																<Button
																	size="xs"
																	variant="destructive"
																	disabled={busy}
																	onclick={() => void handleRemoveRole(member.user_id, r)}
																>
																	Confirm
																</Button>
																<Button
																	size="xs"
																	variant="ghost"
																	disabled={busy}
																	onclick={() => {
																		confirmRemoveRole = null;
																	}}
																>
																	Cancel
																</Button>
															{:else}
																<button
																	type="button"
																	class="inline-flex min-h-6 min-w-6 items-center justify-center rounded-full text-xs opacity-75 hover:bg-muted hover:opacity-100 focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
																	aria-label={`Remove ${r} from ${member.email}`}
																	disabled={busy}
																	onclick={() => {
																		confirmRemoveRole = { userId: member.user_id, role: r };
																	}}
																>
																	×
																</button>
															{/if}
														{/if}
													</div>
												{/each}
											</div>
										</td>
										<td class="py-2.5 text-right">
											<div class="flex flex-wrap justify-end gap-1">
												{#each roleChoices as choice (choice)}
													{#if !member.roles.includes(choice)}
														<Button
															size="xs"
															variant="outline"
															disabled={busy || (choice === 'owner' && !isOwner)}
															onclick={() => void handleAssignRole(member.user_id, choice)}
														>
															+{choice}
														</Button>
													{/if}
												{/each}
											</div>
										</td>
									</tr>
								{/each}
							</tbody>
						</table>
					</div>
				{/if}

				<form
					class="flex flex-col gap-2 rounded-lg border border-border bg-muted/20 p-3 sm:flex-row sm:items-end"
					onsubmit={handleCreateUser}
				>
					<div class="flex flex-1 flex-col gap-1">
						<label for="new-member-email" class="text-xs font-medium">New user email</label>
						<Input
							id="new-member-email"
							bind:value={newEmail}
							type="email"
							placeholder="member@example.com"
							disabled={busy}
						/>
					</div>
					<div class="flex flex-1 flex-col gap-1">
						<label for="new-member-pass" class="text-xs font-medium">Temporary password</label>
						<Input
							id="new-member-pass"
							bind:value={newPassword}
							type="password"
							autocomplete="new-password"
							placeholder="Password"
							disabled={busy}
						/>
					</div>
					<Button type="submit" size="sm" disabled={busy}>Create User</Button>
				</form>
			{/if}
		</Card.Content>
	</Card.Root>

	<Card.Root>
		<Card.Header>
			<div class="flex flex-wrap items-center justify-between gap-2">
				<div class="min-w-0">
					<Card.Title class="text-base">Vault Grants (ACL)</Card.Title>
					<Card.Description>
						Per-vault <code>allow</code> and <code>deny</code> capability grants (<code>deny</code>
						always overrides <code>allow</code>).
					</Card.Description>
				</div>

				{#if vaults.length > 0}
					<div class="flex min-w-0 flex-wrap items-center gap-2">
						<label for="grant-vault-select" class="text-xs font-medium">Vault</label>
						<select
							id="grant-vault-select"
							bind:value={grantVaultId}
							class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2.5 text-xs focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:outline-none sm:w-auto"
						>
							{#each vaults as v (v.id)}
								<option value={v.id}>{v.name} ({v.slug})</option>
							{/each}
						</select>
					</div>
				{/if}
			</div>
		</Card.Header>

		<Card.Content class="flex flex-col gap-4">
			{#if locked}
				<p class="text-sm text-muted-foreground">
					Unlock the server to view or manage vault grants.
				</p>
			{:else if vaults.length === 0}
				<p class="text-sm text-muted-foreground">Create a vault first to manage its ACL grants.</p>
			{:else}
				{#if grantError}
					<p class="text-sm text-destructive" role="alert">{grantError}</p>
				{/if}

				<form
					class="flex flex-col gap-3 rounded-lg border border-border bg-muted/20 p-3"
					onsubmit={handleCreateGrant}
				>
					<div class="grid gap-3 sm:grid-cols-3">
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-scope" class="text-xs font-medium">Scope</label>
							<select
								id="grant-scope"
								bind:value={scopeKind}
								disabled={busy}
								class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs"
							>
								<option value="vault">vault</option>
								<option value="folder">folder</option>
								<option value="item">item</option>
							</select>
						</div>

						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-principal-kind" class="text-xs font-medium">Principal Kind</label>
							<select
								id="grant-principal-kind"
								bind:value={principalKind}
								disabled={busy}
								onchange={() => {
									principalId = principalKind === 'user' ? (members[0]?.user_id ?? '') : '';
								}}
								class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs"
							>
								<option value="user">user</option>
								<option value="group">group</option>
								<option value="service_account">service_account</option>
							</select>
						</div>

						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-effect" class="text-xs font-medium">Effect</label>
							<select
								id="grant-effect"
								bind:value={grantEffect}
								disabled={busy}
								class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs"
							>
								<option value="allow">allow</option>
								<option value="deny">deny</option>
							</select>
						</div>
					</div>

					<div class="grid gap-3 sm:grid-cols-2">
						<div class="flex min-w-0 flex-col gap-1">
							<label for="grant-principal-id" class="text-xs font-medium">Principal</label>
							{#if principalKind === 'user' && members.length > 0}
								<select
									id="grant-principal-id"
									bind:value={principalId}
									disabled={busy}
									class="h-8 w-full max-w-full min-w-0 rounded-lg border border-input bg-background px-2 text-xs"
								>
									{#each members as m (m.user_id)}
										<option value={m.user_id}>{m.email} ({m.user_id.slice(0, 8)})</option>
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
									{scopeKind === 'folder' ? 'Folder UUID' : 'Secret UUID'}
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
									<code>{cap}</code>
								</label>
							{/each}
						</div>
					</fieldset>

					<div>
						<Button type="submit" size="sm" disabled={busy}>Add Grant</Button>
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
									<th class="py-2 pr-3 font-medium">Status</th>
									<th class="py-2 text-right font-medium">Action</th>
								</tr>
							</thead>
							<tbody class="divide-y divide-border">
								{#each grants as g (g.id)}
									<tr>
										<td class="py-2 pr-3">
											<Badge variant="outline">{g.principal_kind}</Badge>
											<div class="mt-0.5 font-mono text-[11px]">
												{g.principal_kind === 'user'
													? resolveMemberLabel(g.principal_id)
													: g.principal_id}
											</div>
										</td>
										<td class="py-2 pr-3 font-mono text-[11px]">
											{g.scope_kind}
											{#if g.folder_id}
												({g.folder_id.slice(0, 8)})
											{:else if g.secret_id}
												({g.secret_id.slice(0, 8)})
											{/if}
										</td>
										<td class="py-2 pr-3">
											<Badge variant={g.effect === 'deny' ? 'destructive' : 'default'}>
												{g.effect}
											</Badge>
										</td>
										<td class="py-2 pr-3">
											<div class="flex flex-wrap gap-1">
												{#each g.permissions as p (p)}
													<Badge variant="secondary" class="font-mono text-[10px]">{p}</Badge>
												{/each}
											</div>
										</td>
										<td class="py-2 pr-3">
											{#if g.revoked_at}
												<Badge variant="outline">Revoked</Badge>
											{:else}
												<Badge variant="outline">Active</Badge>
											{/if}
										</td>
										<td class="py-2 text-right">
											{#if !g.revoked_at}
												{#if confirmRevokeGrantId === g.id}
													<div class="flex flex-wrap justify-end gap-1">
														<Button
															size="xs"
															variant="destructive"
															disabled={busy}
															onclick={() => void handleRevokeGrant(g.id)}
														>
															Confirm
														</Button>
														<Button
															size="xs"
															variant="ghost"
															disabled={busy}
															onclick={() => {
																confirmRevokeGrantId = null;
															}}
														>
															Cancel
														</Button>
													</div>
												{:else}
													<Button
														size="xs"
														variant="destructive"
														disabled={busy}
														onclick={() => {
															confirmRevokeGrantId = g.id;
														}}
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
		</Card.Content>
	</Card.Root>
</div>
