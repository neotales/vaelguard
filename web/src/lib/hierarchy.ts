import type { GroupDto, SecretSummaryDto } from './vault-api.ts';

/**
 * Mark 2 group tree, flat key projection, canonical address builder, strict
 * tag parsing, share fragment helpers, and field type hints.
 *
 * Groups replace the pre-Mark-2 folder concept: every group node is keyed by
 * its immutable `group_id`, ordered by `(sort_order, id)`, and carries the
 * canonical `full_prefix` path segment chain (for example `prod/api`).
 */

/** Closed Mark 2 field type hint set (`vault_secret_field.type_hint`). */
export type FieldTypeHint =
	| 'text'
	| 'secret'
	| 'password'
	| 'date'
	| 'number'
	| 'totp'
	| 'hotp'
	| 'url'
	| 'email'
	| 'multiline'
	| 'passkey'
	| 'recovery_codes'
	| 'ssh_public_key';

/** Type hints that must always use sealed storage (`storage = 'sealed'`). */
export const MANDATORY_SEALED_TYPE_HINTS = [
	'secret',
	'password',
	'totp',
	'hotp',
	'passkey',
	'recovery_codes'
] as const;

/** Whether `hint` requires sealed storage under the Mark 2 storage rule. */
export function isMandatorySealedTypeHint(hint: string): boolean {
	return (MANDATORY_SEALED_TYPE_HINTS as readonly string[]).includes(hint);
}

export type GroupTreeNode = {
	/** Immutable group UUID, or `null` for a synthetic node derived from a flat key. */
	group_id: string | null;
	/** Human display label (`name` on the group, or the slug segment for synthetic nodes). */
	name: string;
	/** Validated path segment for this single tree level. */
	slug: string;
	/** Canonical joined prefix at this node (alias of `full_prefix`). */
	path: string;
	/** Canonical joined prefix at this node. */
	full_prefix: string;
	sort_order: number;
	/** Secrets in this group and every descendant group. */
	count: number;
	children: GroupTreeNode[];
};

function compareGroups(a: GroupDto, b: GroupDto): number {
	if (a.sort_order !== b.sort_order) return a.sort_order - b.sort_order;
	return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

function compareNodes(a: GroupTreeNode, b: GroupTreeNode): number {
	if (a.sort_order !== b.sort_order) return a.sort_order - b.sort_order;
	const aKey = a.group_id ?? a.slug;
	const bKey = b.group_id ?? b.slug;
	return aKey < bKey ? -1 : aKey > bKey ? 1 : 0;
}

/**
 * Build the ordered group tree from `GroupDto[]` sorted by `(sort_order, id)`.
 *
 * Real groups are linked through `parent_id` (orphans surface at the root).
 * Secrets whose group is absent from `groups` (for example a flat projection
 * without a group fetch) still create synthetic path nodes from their
 * canonical `key`, so counts remain visible. Counts include descendants.
 * Expansion state is tracked by the caller by `group_id` (see {@link toggleGroup}).
 */
export function buildGroupTree(
	groups: GroupDto[],
	secrets: SecretSummaryDto[] = []
): GroupTreeNode[] {
	const sorted = [...groups].sort(compareGroups);
	const byId = new Map<string, GroupDto>();
	for (const group of sorted) byId.set(group.id, group);

	const nodes = new Map<string, GroupTreeNode>();
	for (const group of sorted) {
		nodes.set(group.id, {
			group_id: group.id,
			name: group.name,
			slug: group.slug,
			path: group.full_prefix,
			full_prefix: group.full_prefix,
			sort_order: group.sort_order,
			count: 0,
			children: []
		});
	}

	const roots: GroupTreeNode[] = [];
	for (const group of sorted) {
		const node = nodes.get(group.id) as GroupTreeNode;
		const parent = group.parent_id ? nodes.get(group.parent_id) : undefined;
		if (parent && parent !== node) parent.children.push(node);
		else roots.push(node);
	}

	const ensureSyntheticPath = (prefix: string): GroupTreeNode[] => {
		const chain: GroupTreeNode[] = [];
		let siblings = roots;
		let currentPrefix = '';
		for (const segment of prefix.split('/').filter(Boolean)) {
			currentPrefix = currentPrefix ? `${currentPrefix}/${segment}` : segment;
			let node = siblings.find((candidate) => candidate.full_prefix === currentPrefix);
			if (!node) {
				node = {
					group_id: null,
					name: segment,
					slug: segment,
					path: currentPrefix,
					full_prefix: currentPrefix,
					sort_order: 0,
					count: 0,
					children: []
				};
				siblings.push(node);
			}
			chain.push(node);
			siblings = node.children;
		}
		return chain;
	};

	const chainForGroup = (groupId: string): GroupTreeNode[] => {
		const chain: GroupTreeNode[] = [];
		const seen = new Set<string>();
		let current: GroupDto | undefined = byId.get(groupId);
		while (current && !seen.has(current.id)) {
			seen.add(current.id);
			const node = nodes.get(current.id);
			if (node) chain.unshift(node);
			current = current.parent_id ? byId.get(current.parent_id) : undefined;
		}
		return chain;
	};

	for (const secret of secrets) {
		if (secret.deleted_at) continue;
		let chain: GroupTreeNode[];
		if (secret.group_id && byId.has(secret.group_id)) {
			chain = chainForGroup(secret.group_id);
		} else {
			const segments = (secret.key ?? '').split('/').filter(Boolean);
			// The last segment is the leaf key; every earlier segment is a group prefix.
			chain = ensureSyntheticPath(segments.slice(0, -1).join('/'));
		}
		for (const node of chain) node.count++;
	}

	const sortNodes = (list: GroupTreeNode[]): void => {
		list.sort(compareNodes);
		for (const node of list) sortNodes(node.children);
	};
	sortNodes(roots);
	return roots;
}

/** Toggle one group's expansion entry in a `group_id` keyed expansion set (returns a new set). */
export function toggleGroup(expanded: ReadonlySet<string>, groupId: string): Set<string> {
	const next = new Set(expanded);
	if (next.has(groupId)) next.delete(groupId);
	else next.add(groupId);
	return next;
}

/** Flatten the visible tree rows in display order, honoring `group_id` expansion state. */
export function flattenVisibleGroups(
	nodes: GroupTreeNode[],
	expanded: ReadonlySet<string>
): Array<{ node: GroupTreeNode; depth: number }> {
	const out: Array<{ node: GroupTreeNode; depth: number }> = [];
	const visit = (list: GroupTreeNode[], depth: number): void => {
		for (const node of list) {
			out.push({ node, depth });
			if (node.group_id !== null && expanded.has(node.group_id)) visit(node.children, depth + 1);
		}
	};
	visit(nodes, 0);
	return out;
}

/** Canonical full key for one secret: group prefix plus leaf, or the leaf at the root. */
export function flatKeyForSecret(secret: SecretSummaryDto, groups: GroupDto[] = []): string {
	if (secret.group_id) {
		const group = groups.find((candidate) => candidate.id === secret.group_id);
		if (group)
			return group.full_prefix ? `${group.full_prefix}/${secret.leaf_key}` : secret.leaf_key;
	}
	return secret.key || secret.leaf_key;
}

export type FlatSecretRow = {
	secret_id: string;
	vault_id: string;
	group_id: string | null;
	leaf_key: string;
	full_prefix: string;
	key: string;
	secret_type: string;
	tags: string[];
	username: string | null;
	url_origin: string | null;
	disabled: boolean;
	deleted_at: string | null;
	row_version: number;
};

/** Project secrets onto flat key/value rows (Tree view and Flat view share one write path). */
export function projectFlatSecrets(
	secrets: SecretSummaryDto[],
	groups: GroupDto[] = []
): FlatSecretRow[] {
	return secrets.map((secret) => {
		const key = flatKeyForSecret(secret, groups);
		const slash = key.lastIndexOf('/');
		return {
			secret_id: secret.id,
			vault_id: secret.vault_id,
			group_id: secret.group_id,
			leaf_key: secret.leaf_key,
			full_prefix: slash >= 0 ? key.slice(0, slash) : '',
			key,
			secret_type: secret.secret_type,
			tags: secret.tags.map((tag) => `${tag.key}=${tag.value}`),
			username: secret.username,
			url_origin: secret.url_origin,
			disabled: secret.disabled,
			deleted_at: secret.deleted_at,
			row_version: secret.row_version
		};
	});
}

/** Split a canonical flat key at the last separator into group prefix and leaf segment. */
export function splitFlatKey(key: string): { full_prefix: string; leaf_key: string } {
	const trimmed = key.replace(/^\/+|\/+$/g, '');
	const slash = trimmed.lastIndexOf('/');
	if (slash < 0) return { full_prefix: '', leaf_key: trimmed };
	return { full_prefix: trimmed.slice(0, slash), leaf_key: trimmed.slice(slash + 1) };
}

/**
 * Group path autocomplete suggestions for the Flat Key/Value combobox:
 * unique group prefixes with a trailing separator, sorted, derived from the
 * group tree plus every secret key prefix.
 */
export function pathSuggestions(tree: GroupTreeNode[], items: SecretSummaryDto[] = []): string[] {
	const paths = new Set<string>();
	const visit = (nodes: GroupTreeNode[]): void => {
		for (const node of nodes) {
			paths.add(`${node.full_prefix}/`);
			visit(node.children);
		}
	};
	visit(tree);
	for (const item of items) {
		const parts = (item.key || item.leaf_key).split('/').filter(Boolean);
		for (let i = 1; i < parts.length; i++) paths.add(`${parts.slice(0, i).join('/')}/`);
	}
	return [...paths].sort();
}

/** Group prefix suggestions built directly from `GroupDto[]` (plus secret key prefixes). */
export function groupPathSuggestions(
	groups: GroupDto[],
	secrets: SecretSummaryDto[] = []
): string[] {
	return pathSuggestions(buildGroupTree(groups, secrets), secrets);
}

/** Derives a path without changing the case or spelling of existing group names. */
export function derivePath(group: string, title: string): string {
	const slug = title
		.trim()
		.toLowerCase()
		.normalize('NFKD')
		.replace(/[\u0300-\u036f]/g, '')
		.replace(/[^a-z0-9]+/g, '-')
		.replace(/^-+|-+$/g, '');
	return [group.replace(/^\/+|\/+$/g, ''), slug].filter(Boolean).join('/');
}

const utf8Bytes = (value: string): number => new TextEncoder().encode(value).length;
// Rust control checks cover Unicode C0 and C1 controls.
// eslint-disable-next-line no-control-regex
const controlChars = /[\u0000-\u001f\u007f-\u009f]/u;

/**
 * Strict Mark 2 tag grammar: `[a-z0-9][a-z0-9._-]{0,63}` key, first `=`
 * separator, and a `1..=128` NFC byte value without controls. Bare tags
 * without `=` are never valid. Surrounding whitespace on each side is
 * trimmed before validation (mirrors the server parser).
 */
export function parseTagPair(raw: string): { key: string; value: string; pair: string } | null {
	const index = raw.indexOf('=');
	if (index < 0) return null;
	const key = raw.slice(0, index).trim();
	const value = raw
		.slice(index + 1)
		.trim()
		.normalize('NFC');
	if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(key)) return null;
	if (value.length === 0 || utf8Bytes(value) > 128 || controlChars.test(value)) return null;
	if (value !== raw.slice(index + 1).trim()) return null;
	return { key, value, pair: `${key}=${value}` };
}

/** Parse one strict `key=value` tag, or `null` when malformed (including bare tags). */
export function parseTag(raw: string): { key: string; value: string; pair: string } | null {
	return parseTagPair(raw);
}

/** Whether `raw` is already in canonical `${key}=${value}` form (no surrounding spaces). */
export function isCanonicalTagPair(raw: string): boolean {
	const parsed = parseTagPair(raw);
	return parsed !== null && parsed.pair === raw;
}

/** Format one tag pair as its canonical `key=value` string. */
export function formatTag(key: string, value: string): string {
	return `${key}=${value}`;
}

/**
 * Parse a list of strict tags into canonical `key=value` strings, deduplicated
 * in first-seen order. Throws on the first malformed entry (no bare tags).
 */
export function parseTags(rawList: Iterable<string>): string[] {
	const seen = new Set<string>();
	const out: string[] = [];
	for (const raw of rawList) {
		const parsed = parseTagPair(raw);
		if (parsed === null) throw new Error('Invalid tag: expected strict key=value');
		if (!seen.has(parsed.pair)) {
			seen.add(parsed.pair);
			out.push(parsed.pair);
		}
	}
	return out;
}

/** Deduplicate canonical tag pairs, preserving first-seen order. */
export function dedupeTags(pairs: Iterable<string>): string[] {
	return [...new Set(pairs)];
}

const vaultSlugPattern = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;

function isUnreservedByte(byte: number): boolean {
	return (
		(byte >= 0x41 && byte <= 0x5a) || // A-Z
		(byte >= 0x61 && byte <= 0x7a) || // a-z
		(byte >= 0x30 && byte <= 0x39) || // 0-9
		byte === 0x2d || // -
		byte === 0x2e || // .
		byte === 0x5f || // _
		byte === 0x7e // ~
	);
}

/**
 * Encode one path segment in canonical Mark 2 wire syntax: unreserved RFC 3986
 * ASCII stays literal and every other UTF-8 byte becomes uppercase `%XX`.
 */
export function encodeVkSegment(segment: string): string {
	const normalized = segment.normalize('NFC');
	let out = '';
	for (const byte of new TextEncoder().encode(normalized)) {
		if (isUnreservedByte(byte)) out += String.fromCharCode(byte);
		else out += `%${byte.toString(16).toUpperCase().padStart(2, '0')}`;
	}
	return out;
}

/** Encode a full canonical key, keeping raw `/` separators literal between segments. */
export function encodeVkKey(key: string): string {
	return key
		.split('/')
		.map((segment) => encodeVkSegment(segment))
		.join('/');
}

/**
 * Build the live canonical `vk://<vault_slug>/<encoded_key>` preview string,
 * optionally with a `#<selector>` field or attachment suffix appended literally.
 * Throws when the vault slug or any key segment is empty, `.`/`..`, or missing.
 */
export function buildVkUri(vaultSlug: string, key: string, selector?: string | null): string {
	if (vaultSlug.length === 0 || vaultSlug.length > 64 || !vaultSlugPattern.test(vaultSlug)) {
		throw new Error('Invalid vault slug');
	}
	const segments = key.split('/');
	if (
		segments.length === 0 ||
		segments.some((segment) => segment === '' || segment === '.' || segment === '..')
	) {
		throw new Error('Invalid secret key');
	}
	const suffix = selector ? `#${selector}` : '';
	return `vk://${vaultSlug}/${segments.map((segment) => encodeVkSegment(segment)).join('/')}${suffix}`;
}

// Share tokens are opaque URL-safe strings (server-minted `vks_<43 chars>`);
export const shareTokenPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,511}$/;

/**
 * Parse a `#share=<token>` URL fragment into its token, or `null` when the
 * fragment is empty or malformed. Tokens are accepted only in this fragment
 * form — never from a query string — so they stay out of server access logs.
 */
export function parseShareFragment(hash: string): string | null {
	const raw = hash.startsWith('#') ? hash.slice(1) : hash;
	if (!raw.startsWith('share=')) return null;
	const token = raw.slice('share='.length).split('&')[0];
	if (!token || token.includes('#') || !shareTokenPattern.test(token)) return null;
	return token;
}

/**
 * Build an absolute share URL carrying the token only in the `#share=` fragment.
 * Throws on a malformed token or a pathname that already carries a query/fragment.
 */
export function buildShareFragmentUrl(origin: string, pathname: string, token: string): string {
	if (!shareTokenPattern.test(token)) throw new Error('Invalid share token');
	if (pathname.includes('?') || pathname.includes('#')) throw new Error('Invalid pathname');
	const cleanOrigin = origin.replace(/\/+$/, '');
	const cleanPath = pathname.startsWith('/') ? pathname : `/${pathname}`;
	return `${cleanOrigin}${cleanPath}#share=${token}`;
}

const knownLabels = new Map([
	['ed25519', 'Ed25519'],
	['ec_p256', 'EC P-256'],
	['ec-p256', 'EC P-256'],
	['ec_p384', 'EC P-384'],
	['ec-p384', 'EC P-384'],
	['ec_p521', 'EC P-521'],
	['ec-p521', 'EC P-521'],
	['rsa2048', 'RSA-2048'],
	['rsa-2048', 'RSA-2048'],
	['rsa3072', 'RSA-3072'],
	['rsa-3072', 'RSA-3072'],
	['rsa4096', 'RSA-4096'],
	['rsa-4096', 'RSA-4096'],
	['symmetric128', 'Symmetric-128'],
	['symmetric-128', 'Symmetric-128'],
	['symmetric192', 'Symmetric-192'],
	['symmetric-192', 'Symmetric-192'],
	['symmetric256', 'Symmetric-256'],
	['symmetric-256', 'Symmetric-256'],
	['x25519', 'X25519'],
	['ssh', 'SSH'],
	['ssh_public_key', 'SSH public key'],
	['tls', 'TLS'],
	['pgp', 'PGP'],
	['rsa', 'RSA'],
	['pki', 'PKI'],
	['jit', 'JIT'],
	['server_sealed', 'Server sealed'],
	['client_e2ee_double', 'Client E2EE double'],
	['openssh_cert', 'OpenSSH certificate']
]);

export function humanize(value: string): string {
	return (
		knownLabels.get(value) ??
		value.replaceAll('_', ' ').replace(/^./, (letter) => letter.toUpperCase())
	);
}
