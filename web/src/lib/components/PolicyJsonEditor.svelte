<script lang="ts">
	const newline = '\n';
	import { tick } from 'svelte';
	import { AlertCircle, CheckCircle2 } from '@lucide/svelte';
	import {
		createRuleSnippet,
		formatPolicyJson,
		getPolicyCompletions,
		tokenizeJson,
		validatePolicyJson,
		type PolicyCompletionItem,
		type PolicyEditorContext
	} from '#lib/policy-schema';
	let {
		value = $bindable(),
		name = 'document',
		disabled = false,
		context = {},
		onchange
	}: {
		value: string;
		name?: string;
		disabled?: boolean;
		context?: PolicyEditorContext;
		onchange?: (next: string) => void;
	} = $props();
	let textarea: HTMLTextAreaElement;
	let pre: HTMLPreElement;
	let gutter: HTMLDivElement;
	let cursor = $state(0);
	let open = $state(false);
	let active = $state(0);
	let indent = $state(false);
	let message = $state('');
	const id = $props.id();
	let validation = $derived(validatePolicyJson(value));
	let lines = $derived(tokenizeJson(value));
	let completion = $derived(getPolicyCompletions(value, cursor, context));
	let position = $derived.by(() => {
		const before = value.slice(0, cursor);
		return { line: before.split('\n').length, column: cursor - before.lastIndexOf('\n') };
	});
	let errors = $derived(validation.diagnostics.filter((d) => d.severity === 'error').length);
	let warnings = $derived(validation.diagnostics.length - errors);
	function syncScroll() {
		if (!textarea || !pre || !gutter) return;
		pre.scrollTop = textarea.scrollTop;
		pre.scrollLeft = textarea.scrollLeft;
		gutter.scrollTop = textarea.scrollTop;
	}
	$effect(() => {
		const current = value;
		void tick().then(() => {
			if (value === current) syncScroll();
		});
	});
	function update(next: string) {
		value = next;
		onchange?.(next);
	}
	async function select(start: number, end = start) {
		await tick();
		textarea.focus();
		textarea.setSelectionRange(start, end);
		cursor = start;
		const line = value.slice(0, start).split('\n').length - 1;
		const top = 12 + line * 24;
		if (top < textarea.scrollTop + 24) textarea.scrollTop = Math.max(0, top - 48);
		else if (top + 24 > textarea.scrollTop + textarea.clientHeight - 24)
			textarea.scrollTop = top + 72 - textarea.clientHeight;
		await tick();
		syncScroll();
	}
	function syncCursor() {
		cursor = textarea.selectionStart;
		if (active >= completion.items.length) active = 0;
		const top = 12 + (value.slice(0, cursor).split('\n').length - 1) * 24;
		if (top < textarea.scrollTop) textarea.scrollTop = Math.max(0, top - 48);
		else if (top + 24 > textarea.scrollTop + textarea.clientHeight)
			textarea.scrollTop = top + 72 - textarea.clientHeight;
		syncScroll();
	}
	function accept(item: PolicyCompletionItem) {
		const start = completion.replaceStart;
		update(value.slice(0, start) + item.insertText + value.slice(completion.replaceEnd));
		open = false;
		void select(start + item.insertText.length);
	}
	function format() {
		const result = formatPolicyJson(value);
		if (result.ok) {
			update(result.text);
			message = 'Formatted.';
			void select(Math.min(cursor, result.text.length));
		} else message = `Cannot format: ${result.error}`;
	}
	function insertRule() {
		try {
			const parsed: unknown = JSON.parse(value);
			if (
				!parsed ||
				typeof parsed !== 'object' ||
				!('rules' in parsed) ||
				!Array.isArray(parsed.rules)
			)
				throw new Error();
			parsed.rules.push(createRuleSnippet());
			update(JSON.stringify(parsed, null, 2));
			message = 'Rule inserted.';
			void select(Math.min(cursor, value.length));
		} catch {
			message = 'Insert a rule after fixing the JSON and adding a rules array.';
		}
	}
	function keydown(event: KeyboardEvent) {
		if (event.ctrlKey && event.code === 'Space') {
			event.preventDefault();
			syncCursor();
			active = 0;
			open = true;
		} else if (event.altKey && event.shiftKey && event.key.toLowerCase() === 'f') {
			event.preventDefault();
			format();
		} else if (open && event.key === 'Escape') {
			event.preventDefault();
			open = false;
		} else if (
			open &&
			completion.items.length &&
			(event.key === 'ArrowDown' || event.key === 'ArrowUp')
		) {
			event.preventDefault();
			active =
				(active + (event.key === 'ArrowDown' ? 1 : -1) + completion.items.length) %
				completion.items.length;
			void tick().then(() =>
				document.getElementById(`${id}-opt-${active}`)?.scrollIntoView({ block: 'nearest' })
			);
		} else if (open && completion.items.length && event.key === 'Enter') {
			event.preventDefault();
			accept(completion.items[Math.min(active, completion.items.length - 1)]);
		} else if (indent && event.key === 'Tab' && !event.shiftKey) {
			event.preventDefault();
			const start = textarea.selectionStart;
			update(value.slice(0, start) + '  ' + value.slice(textarea.selectionEnd));
			void select(start + 2);
		}
	}
	function tokenClass(kind: string) {
		return kind === 'punctuation'
			? 'syn-punct'
			: kind === 'invalid'
				? 'syn-error'
				: kind === 'null'
					? 'syn-boolean'
					: `syn-${kind}`;
	}
</script>

<div class="border border-[var(--vael-border-default)] bg-[var(--vael-bg-surface)]">
	<div class="flex flex-wrap items-center gap-2 border-b border-[var(--vael-border-default)] p-2">
		<span
			id={`${id}-status`}
			class="flex items-center gap-1 {errors
				? 'text-[var(--vael-status-danger)]'
				: 'text-[var(--vael-status-success)]'}"
			role="status"
		>
			{#if errors}<AlertCircle size={16} aria-hidden="true" />{errors}
				{errors === 1 ? 'error' : 'errors'}{:else}<CheckCircle2 size={16} aria-hidden="true" />Valid
				schema{/if}{#if warnings}, {warnings} {warnings === 1 ? 'warning' : 'warnings'}{/if}
		</span>
		<span class="tabular-nums">
			{validation.byteLength.toLocaleString()} / {validation.maxBytes.toLocaleString()} B
		</span>
		<button type="button" {disabled} onclick={format}>Format</button>
		<button type="button" {disabled} onclick={insertRule}>Insert rule</button>
		<button
			type="button"
			{disabled}
			aria-pressed={open}
			onclick={() => {
				syncCursor();
				active = 0;
				open = !open;
				if (open) textarea?.focus();
			}}
		>
			Suggestions
		</button>
		<button type="button" aria-pressed={indent} onclick={() => (indent = !indent)}>
			Indent on Tab
		</button>
	</div>
	<div
		class="code-editor grid grid-cols-[3rem_1fr] border border-[var(--vael-border-strong)] bg-[var(--vael-bg-input)] focus-within:ring-2 focus-within:ring-[var(--vael-focus-ring)]"
	>
		<div
			bind:this={gutter}
			aria-hidden="true"
			class="h-80 overflow-hidden border-r border-[var(--vael-border-default)] bg-[var(--vael-bg-elevated)] py-3 text-right font-mono text-xs leading-6 text-[var(--vael-text-muted)] tabular-nums"
		>
			{#each lines.map((_, i) => i) as i (i)}<div
					class:bg-[var(--vael-status-danger-tint)]={validation.diagnostics.some(
						(d) => d.severity === 'error' && d.line === i + 1
					)}
					class="pr-2"
				>
					{i + 1}
				</div>{/each}
		</div>
		<div class="relative min-w-0">
			<pre
				bind:this={pre}
				aria-hidden="true"
				class="pointer-events-none absolute inset-0 m-0 h-80 overflow-hidden p-3 font-mono text-xs leading-6 whitespace-pre">{#each lines as line, i (i)}{#each line as token (token.start)}<span
							class={tokenClass(token.kind)}>{token.text}</span
						>{/each}{#if i < lines.length - 1}{newline}{/if}{/each}</pre>
			<!-- svelte-ignore a11y_role_supports_aria_props_implicit -->
			<textarea
				bind:this={textarea}
				{name}
				{disabled}
				aria-label="Policy document JSON"
				aria-describedby={`${id}-status ${id}-diagnostics`}
				aria-expanded={open && completion.items.length > 0}
				aria-controls={open && completion.items.length > 0 ? `${id}-suggestions` : undefined}
				aria-activedescendant={open && completion.items[active] ? `${id}-opt-${active}` : undefined}
				{value}
				spellcheck={false}
				autocomplete="off"
				wrap="off"
				class="relative block h-80 w-full resize-none overflow-auto !border-0 !bg-transparent !p-3 !font-mono !text-xs !leading-6 whitespace-pre !text-transparent caret-[var(--vael-accent-solid)] !outline-none focus-visible:!ring-0 focus-visible:!outline-none"
				oninput={(e) => {
					update(e.currentTarget.value);
					syncCursor();
					active = 0;
				}}
				onscroll={syncScroll}
				onkeyup={syncCursor}
				onclick={syncCursor}
				onselect={syncCursor}
				onkeydown={keydown}></textarea>
		</div>
	</div>
	<div class="border-t border-[var(--vael-border-default)] p-3 text-sm">
		<p class="tabular-nums">Ln {position.line}, Col {position.column} · {completion.path}</p>
		{#if completion.hover}<p>
				<strong>{completion.hover.title}</strong> ({completion.hover.schemaType}) — {completion
					.hover.description}
			</p>{/if}
		{#if message}<p role="status">{message}</p>{/if}
		{#if open}<div
				id={`${id}-suggestions`}
				role="listbox"
				aria-label="Policy suggestions"
				class="my-2 max-h-48 overflow-auto"
			>
				{#each completion.items as item, i (item.label)}<button
						type="button"
						role="option"
						id={`${id}-opt-${i}`}
						aria-selected={i === active}
						class="block w-full text-left"
						class:active-suggestion={i === active}
						onmousedown={(e) => e.preventDefault()}
						onclick={() => accept(item)}
					>
						<strong class="font-mono">{item.label}</strong> · {item.kind}{#if item.detail && item.detail !== item.documentation}
							— {item.detail}{/if}<span class="block">
							{item.documentation}
						</span>
					</button>{:else}<p>No suggestions at the cursor.</p>{/each}
			</div>{/if}
		<div id={`${id}-diagnostics`} role="region" aria-label="Policy schema diagnostics">
			{#each validation.diagnostics as diagnostic, i (i)}<p>
					<button type="button" onclick={() => void select(diagnostic.start, diagnostic.end)}>
						Ln {diagnostic.line}:Col {diagnostic.column}
					</button>
					{diagnostic.severity}: {diagnostic.message} ({diagnostic.path})
				</p>{/each}
		</div>
	</div>
</div>
