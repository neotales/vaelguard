import type { FolderDto, SecretSummaryDto } from './vault-api.ts';

export type GroupTreeNode = {
	name: string;
	path: string;
	count: number;
	children: GroupTreeNode[];
};

/** Builds groups from folder names and entry paths. Counts include descendants. */
export function buildGroupTree(folders: FolderDto[], items: SecretSummaryDto[]): GroupTreeNode[] {
	const roots: GroupTreeNode[] = [];
	function ensure(path: string): GroupTreeNode[] {
		let children = roots;
		const nodes: GroupTreeNode[] = [];
		for (const name of path.split('/').filter(Boolean)) {
			const full = nodes.length ? `${nodes[nodes.length - 1].path}/${name}` : name;
			let node = children.find((candidate) => candidate.name === name);
			if (!node) {
				node = { name, path: full, count: 0, children: [] };
				children.push(node);
			}
			nodes.push(node);
			children = node.children;
		}
		return nodes;
	}
	const byId = new Map(folders.filter((folder) => !folder.deleted_at).map((f) => [f.id, f]));
	for (const folder of byId.values()) {
		const names: string[] = [];
		const seen = new Set<string>();
		let current: FolderDto | undefined = folder;
		while (current && !seen.has(current.id)) {
			seen.add(current.id);
			if (current.name) names.unshift(current.name);
			current = current.parent_id ? byId.get(current.parent_id) : undefined;
		}
		ensure(names.join('/'));
	}
	for (const item of items) {
		if (item.deleted_at) continue;
		for (const node of ensure(item.path.split('/').slice(0, -1).join('/'))) node.count++;
	}
	function sort(nodes: GroupTreeNode[]) {
		nodes.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
		for (const node of nodes) sort(node.children);
	}
	sort(roots);
	return roots;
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

/** Returns unique sorted group and entry path prefixes. */
export function pathSuggestions(groups: GroupTreeNode[], items: SecretSummaryDto[]): string[] {
	const paths = new Set<string>();
	function visit(nodes: GroupTreeNode[]) {
		for (const node of nodes) {
			paths.add(`${node.path}/`);
			visit(node.children);
		}
	}
	visit(groups);
	for (const item of items) {
		const parts = item.path.split('/');
		for (let i = 1; i <= parts.length; i++)
			paths.add(parts.slice(0, i).join('/') + (i < parts.length ? '/' : ''));
	}
	return [...paths].sort();
}

/** Splits only complete key/value tags at the first equals sign. */
export function parseTag(tag: string): { key: string; value: string } | { raw: string } {
	const index = tag.indexOf('=');
	if (index <= 0 || !tag.slice(index + 1).trim() || !tag.slice(0, index).trim())
		return { raw: tag };
	return { key: tag.slice(0, index).trim(), value: tag.slice(index + 1).trim() };
}

const knownLabels = new Map([
	['ed25519', 'Ed25519'],
	['ec_p256', 'EC P-256'],
	['ec_p384', 'EC P-384'],
	['ec_p521', 'EC P-521'],
	['rsa2048', 'RSA-2048'],
	['rsa4096', 'RSA-4096'],
	['x25519', 'X25519'],
	['ssh', 'SSH'],
	['tls', 'TLS'],
	['pgp', 'PGP'],
	['rsa', 'RSA'],
	['pki', 'PKI'],
	['jit', 'JIT']
]);

export function humanize(value: string): string {
	return (
		knownLabels.get(value) ??
		value.replaceAll('_', ' ').replace(/^./, (letter) => letter.toUpperCase())
	);
}
