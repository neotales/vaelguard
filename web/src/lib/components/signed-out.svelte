<script lang="ts">
	/**
	 * The signed-out view: sign in.
	 *
	 * The password lives in component state only. It is never written
	 * to storage, never logged, and is cleared once the request settles.
	 */
	import { ApiError, authMode, describe, signIn, type AuthMode } from '#lib/api';
	import { onMount } from 'svelte';
	import { Button } from '#lib/components/ui/button/index.js';
	import * as Card from '#lib/components/ui/card/index.js';
	import { Input } from '#lib/components/ui/input/index.js';
	import DragonsGateMark from './DragonsGateMark.svelte';

	type Props = { onauthenticated: (email: string) => void };

	let { onauthenticated }: Props = $props();

	let email = $state('');
	let password = $state('');
	let busy = $state(false);
	let failure = $state<string | null>(null);
	let mode = $state<AuthMode>('standalone');

	$effect(() => {
		void authMode().then((discovered) => (mode = discovered));
	});

	onMount(() => {
		const code = new URLSearchParams(location.search).get('auth_error');
		if (code === 'vaelspire_denied') failure = 'Vaelspire sign-in was cancelled.';
		if (code === 'vaelspire_failed')
			failure = 'Vaelspire sign-in could not be completed. Please try again.';
		if (code !== null) history.replaceState(null, '', location.pathname);
	});

	function fail(message: string) {
		failure = message;
	}

	async function submit() {
		if (busy) return;
		const address = email.trim();
		const candidate = password;
		if (address === '' || candidate === '') {
			fail('Email and password are required.');
			return;
		}

		busy = true;
		try {
			await signIn(address, candidate);
			email = '';
			failure = null;
			onauthenticated(address);
		} catch (error) {
			if (error instanceof ApiError && error.status === 401) {
				fail('Those credentials were not accepted.');
			} else {
				fail(describe(error));
			}
		} finally {
			password = '';
			busy = false;
		}
	}

	function signInSubmit(event: SubmitEvent) {
		event.preventDefault();
		void submit();
	}
</script>

<div class="mx-auto flex w-full max-w-sm flex-col gap-6 px-4 py-8">
	<Card.Root>
		<Card.Header>
			<DragonsGateMark class="size-8 text-primary" />
			<Card.Title class="text-lg">Sign in to Vaelguard</Card.Title>
			<Card.Description>Access vaults, certificates, and ephemeral credentials.</Card.Description>
		</Card.Header>
		<Card.Content>
			{#if mode === 'vaelspire' || mode === 'hybrid'}
				<Button
					type="button"
					variant={mode === 'vaelspire' ? 'default' : 'outline'}
					class="mb-3 w-full"
					onclick={() => location.assign('/api/v1/auth/vaelspire')}
				>
					Sign in with Vaelspire
				</Button>
			{/if}
			{#if mode === 'hybrid'}
				<div class="my-4 flex items-center gap-3 text-xs text-muted-foreground">
					<span class="h-px flex-1 bg-border"></span>or sign in with password<span
						class="h-px flex-1 bg-border"
					></span>
				</div>
			{/if}
			{#if mode !== 'vaelspire'}
				<form class="flex flex-col gap-3" onsubmit={signInSubmit}>
					<div class="flex flex-col gap-1.5">
						<label for="signin-email" class="text-xs font-medium">Email</label>
						<Input
							id="signin-email"
							bind:value={email}
							type="email"
							placeholder="admin@example.com"
							autocomplete="username"
							disabled={busy}
						/>
					</div>

					<div class="flex flex-col gap-1.5">
						<label for="signin-password" class="text-xs font-medium">Password</label>
						<Input
							id="signin-password"
							bind:value={password}
							type="password"
							placeholder="Password"
							autocomplete="current-password"
							disabled={busy}
						/>
					</div>

					<div class="flex items-center justify-between gap-2 pt-1">
						<Button type="submit" class="w-full" disabled={busy}>
							{busy ? 'Signing in…' : 'Sign in'}
						</Button>
					</div>
				</form>
			{/if}
			{#if failure !== null}
				<p class="text-sm text-destructive" role="alert">{failure}</p>
			{/if}
		</Card.Content>
	</Card.Root>
</div>
