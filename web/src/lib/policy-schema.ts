/** Access policy editor support. Offsets and columns are UTF-16 code units. */
import { parseTagPair } from './hierarchy.ts';

export const POLICY_MAX_DOCUMENT_BYTES = 16384;

/** Canonical Mark 2 resource kinds plus the `certificate` alias accepted on input. */
const kinds = [
	'secret',
	'cert',
	'certificate',
	'key',
	'login',
	'note',
	'passkey',
	'pki',
	'ssh_ca',
	'jit',
	'backend',
	'*'
];
const canonicalKinds = kinds.filter((kind) => kind !== 'certificate');
/** Canonical Mark 2 capabilities (legacy `read` / `reveal` aliases are not canonical). */
const capabilities = [
	'read_metadata',
	'reveal_field',
	'download_attachment',
	'write',
	'read_history',
	'ssh_sign',
	'manage_access_tags',
	'share',
	'delete',
	'use',
	'sign',
	'issue_cert',
	'revoke_cert',
	'jit_request',
	'jit_approve',
	'jit_revoke',
	'admin'
];
const secretTypes = [
	'login',
	'api_key',
	'ssh',
	'device',
	'wifi',
	'database',
	'credit_card',
	'bank_account',
	'ssn'
];
const canonicalFieldKeys = ['value', 'username', 'url', 'notes'];
const docs: Record<string, string> = {
	version: 'Policy document format version; currently 1.',
	rules: 'Rules in evaluation order.',
	effect: 'Whether matching requests are allowed or denied.',
	targets:
		'Vault, backend, PKI, JIT, SSH CA, slug, or vg URI targets. An empty array matches nothing.',
	entry_ids: 'Exact entry identifiers. An empty array imposes no constraint.',
	path_patterns:
		'Exact paths or suffix wildcards /* and /**. An empty array imposes no constraint.',
	kinds: 'Resource kinds. An empty array matches nothing; certificate is an alias for cert.',
	capabilities: 'Capabilities granted or denied by this rule.',
	secret_ids:
		'Immutable secret UUIDv7 identifiers. An empty array imposes no constraint; the all-zero root UUID is rejected.',
	secret_types:
		'Exact secret_type tokens such as login or ssh. An empty array imposes no constraint.',
	all_tags:
		'Strict canonical key=value tag pairs; every listed pair must be present. An empty array imposes no constraint.',
	field_keys:
		'Canonical field selectors (value, username, url, notes, a field key, or attachment:name). An empty array imposes no constraint.',
	field_ids:
		'Immutable custom field UUIDv7 identifiers. An empty array imposes no constraint; the all-zero root UUID is rejected.'
};
const arraySchema = (description: string, maxItems: number, items: object) => ({
	type: 'array',
	description,
	maxItems,
	uniqueItems: true,
	items
});
const properties = {
	effect: { type: 'string', description: docs.effect, enum: ['allow', 'deny'] },
	targets: arraySchema(docs.targets, 32, {
		type: 'string',
		description:
			'A wildcard, slug, backend, pki, jit or ssh-ca slug, vault UUIDv7, or canonical vg URI.'
	}),
	entry_ids: arraySchema(docs.entry_ids, 64, {
		type: 'string',
		minLength: 1,
		maxLength: 1024,
		description: 'Non-empty identifier, at most 1024 UTF-8 bytes, without control characters.'
	}),
	path_patterns: arraySchema(docs.path_patterns, 16, {
		type: 'string',
		description: 'Exact path, *, **, or a path ending in /* or /**.'
	}),
	kinds: arraySchema(docs.kinds, 32, { type: 'string', enum: kinds }),
	capabilities: arraySchema(docs.capabilities, 32, { type: 'string', enum: capabilities }),
	secret_ids: arraySchema(docs.secret_ids, 64, {
		type: 'string',
		pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
		description: 'Canonical UUIDv7 secret identifier (never the all-zero root UUID).'
	}),
	secret_types: arraySchema(docs.secret_types, 16, {
		type: 'string',
		pattern: '^[a-z][a-z0-9_]{0,63}$',
		description: 'Lowercase secret_type token.'
	}),
	all_tags: arraySchema(docs.all_tags, 32, {
		type: 'string',
		description: 'Canonical strict key=value tag pair (no spaces, no bare tags).'
	}),
	field_keys: arraySchema(docs.field_keys, 32, {
		type: 'string',
		description: 'Canonical field selector or attachment:<name> selector.'
	}),
	field_ids: arraySchema(docs.field_ids, 64, {
		type: 'string',
		pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
		description: 'Canonical UUIDv7 field identifier (never the all-zero root UUID).'
	})
};
const ruleKeys = Object.keys(properties);
export const POLICY_JSON_SCHEMA = {
	$schema: 'https://json-schema.org/draft/2020-12/schema',
	title: 'Vaelguard access policy',
	description: 'Versioned access policy document.',
	type: 'object',
	additionalProperties: false,
	required: ['version', 'rules'],
	properties: {
		version: { title: 'Version', description: docs.version, const: 1 },
		rules: {
			title: 'Rules',
			description: docs.rules,
			type: 'array',
			minItems: 1,
			maxItems: 32,
			items: { $ref: '#/$defs/PolicyRule' }
		}
	},
	$defs: {
		PolicyRule: {
			title: 'Policy rule',
			description: 'A conjunction of resource constraints and capabilities.',
			type: 'object',
			additionalProperties: false,
			required: ruleKeys,
			properties
		}
	}
};

export type JsonTokenKind =
	'key' | 'string' | 'number' | 'boolean' | 'null' | 'punctuation' | 'whitespace' | 'invalid';
export interface JsonToken {
	kind: JsonTokenKind;
	text: string;
	start: number;
	end: number;
}
export type JsonLineTokens = JsonToken[];
export interface PolicyDiagnostic {
	severity: 'error' | 'warning';
	message: string;
	path: string;
	line: number;
	column: number;
	start: number;
	end: number;
}
export interface PolicyValidationResult {
	valid: boolean;
	byteLength: number;
	maxBytes: number;
	diagnostics: PolicyDiagnostic[];
	parsed: unknown;
}
export interface PolicyEditorContext {
	vaults?: Array<{ id: string; slug: string; name?: string }>;
	backends?: Array<{ name: string; kind?: string }>;
	/** Additional live target strings offered verbatim (for example `pki:ca-1`). */
	targets?: string[];
	/** Live secrets whose ids can be offered for `secret_ids`. */
	secrets?: Array<{ id: string; secret_type?: string }>;
	/** Live canonical tag pairs offered for `all_tags`. */
	tags?: string[];
	/** Live canonical field selectors offered for `field_keys`. */
	fieldKeys?: string[];
	/** Live field UUIDs offered for `field_ids`. */
	fieldIds?: string[];
}
export interface PolicyCompletionItem {
	label: string;
	insertText: string;
	detail: string;
	documentation: string;
	kind: 'property' | 'value' | 'target' | 'snippet';
}
export interface PolicyCompletionResult {
	path: string;
	hover: { title: string; description: string; schemaType: string } | null;
	replaceStart: number;
	replaceEnd: number;
	items: PolicyCompletionItem[];
}

type Node = {
	start: number;
	end: number;
	value: unknown;
	members?: Map<string, { key: Node; value: Node }>;
	elements?: Node[];
};
class ParseFailure extends Error {
	offset: number;
	constructor(message: string, offset: number) {
		super(message);
		this.offset = offset;
	}
}
class Parser {
	source: string;
	pos = 0;
	duplicates: Array<{ key: Node; path: string }> = [];
	constructor(source: string) {
		this.source = source;
	}
	fail(message: string): never {
		throw new ParseFailure(message, this.pos);
	}
	space() {
		while (/[ \t\r\n]/.test(this.source[this.pos] ?? '\0')) this.pos++;
	}
	string(): Node {
		const start = this.pos++;
		while (this.pos < this.source.length) {
			const c = this.source[this.pos++];
			if (c === '"') {
				const raw = this.source.slice(start, this.pos);
				try {
					const value: unknown = JSON.parse(raw);
					if (typeof value !== 'string' || /[\uD800-\uDFFF]/u.test(value)) throw new Error();
					return { start, end: this.pos, value };
				} catch {
					throw new ParseFailure('Invalid JSON string', start);
				}
			}
			if (c === '\\') {
				if (this.pos >= this.source.length) this.fail('Unterminated escape');
				this.pos++;
			} else if (c.charCodeAt(0) < 32) {
				throw new ParseFailure('Unescaped control character', this.pos - 1);
			}
		}
		this.fail('Unterminated string');
	}
	value(path: string, depth = 0): Node {
		if (depth > 128) this.fail('JSON nesting is too deep');
		this.space();
		const start = this.pos;
		const c = this.source[this.pos];
		if (c === '"') return this.string();
		if (c === '{') {
			this.pos++;
			this.space();
			const members = new Map<string, { key: Node; value: Node }>();
			const value: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
			if (this.source[this.pos] !== '}')
				while (true) {
					this.space();
					if (this.source[this.pos] !== '"') this.fail('Expected property name');
					const key = this.string();
					const name = key.value as string;
					const childPath = `${path}.${name}`;
					this.space();
					if (this.source[this.pos] !== ':') this.fail('Expected colon');
					this.pos++;
					const child = this.value(childPath, depth + 1);
					if (members.has(name)) this.duplicates.push({ key, path: childPath });
					members.set(name, { key, value: child });
					value[name] = child.value;
					this.space();
					if (this.source[this.pos] !== ',') break;
					this.pos++;
				}
			if (this.source[this.pos] !== '}') this.fail('Expected closing brace');
			this.pos++;
			return { start, end: this.pos, value, members };
		}
		if (c === '[') {
			this.pos++;
			this.space();
			const elements: Node[] = [];
			if (this.source[this.pos] !== ']')
				while (true) {
					elements.push(this.value(`${path}[${elements.length}]`, depth + 1));
					this.space();
					if (this.source[this.pos] !== ',') break;
					this.pos++;
				}
			if (this.source[this.pos] !== ']') this.fail('Expected closing bracket');
			this.pos++;
			return { start, end: this.pos, value: elements.map((element) => element.value), elements };
		}
		const match = /^(?:-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null)/.exec(
			this.source.slice(this.pos)
		);
		if (!match) this.fail('Expected JSON value');
		this.pos += match[0].length;
		const value: unknown = JSON.parse(match[0]);
		if (typeof value === 'number' && !Number.isFinite(value)) this.fail('Number out of range');
		return { start, end: this.pos, value };
	}
	parse(): Node {
		const node = this.value('$');
		this.space();
		if (this.pos !== this.source.length) this.fail('Unexpected trailing character');
		return node;
	}
}

const byteLength = (value: string) => new TextEncoder().encode(value).length;
// Rust's char::is_control covers Unicode C0 and C1 controls.
// eslint-disable-next-line no-control-regex
const control = /[\u0000-\u001f\u007f-\u009f]/u;
const slug = (value: string) =>
	value.length >= 1 && value.length <= 64 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(value);
const vaultPath = (value: string) =>
	value.length > 0 &&
	byteLength(value) <= 1024 &&
	!control.test(value) &&
	!/[?#]/.test(value) &&
	value.split('/').every((segment) => segment !== '' && segment !== '.' && segment !== '..');
const uuidV7Pattern = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const fieldKeyPattern = /^[a-z][a-z0-9_]{0,63}$/;
const attachmentKeyPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/;

function attachmentKeyValid(value: string): boolean {
	return (
		attachmentKeyPattern.test(value) && value !== '.' && value !== '..' && !value.endsWith('.')
	);
}
function fieldSelectorValid(value: string): boolean {
	if (value.startsWith('attachment:')) return attachmentKeyValid(value.slice('attachment:'.length));
	return fieldKeyPattern.test(value);
}
function selectorValid(value: string | undefined): boolean {
	return value === undefined || (value.length > 0 && fieldSelectorValid(value));
}
function isUnreservedByte(byte: number): boolean {
	return (
		(byte >= 0x41 && byte <= 0x5a) ||
		(byte >= 0x61 && byte <= 0x7a) ||
		(byte >= 0x30 && byte <= 0x39) ||
		byte === 0x2d ||
		byte === 0x2e ||
		byte === 0x5f ||
		byte === 0x7e
	);
}
/** Canonical wire segment check: literal unreserved bytes or uppercase `%XX` only. */
function vgSegmentValid(raw: string): boolean {
	if (raw.length === 0) return false;
	const bytes = new TextEncoder().encode(raw);
	for (let i = 0; i < bytes.length; i++) {
		const byte = bytes[i];
		if (byte === 0x25) {
			// `%`
			const hex = raw.slice(i + 1, i + 3);
			if (!/^[0-9A-F]{2}$/.test(hex)) return false;
			const decoded = Number.parseInt(hex, 16);
			if (isUnreservedByte(decoded)) return false;
			if ([0x2f, 0x25, 0x3f, 0x23, 0x5c].includes(decoded)) return false;
			i += 2;
		} else if (!isUnreservedByte(byte)) return false;
	}
	return true;
}
function vgUriValid(value: string): boolean {
	if (value.includes('?') || byteLength(value) > 3220 || control.test(value)) return false;
	const match = /^vg:\/\/([^/#]+)\/([^#]*)(?:#(.*))?$/su.exec(value);
	if (!match) return false;
	const authority = match[1].startsWith('~') ? match[1].slice(1) : match[1];
	if (!slug(authority)) return false;
	const keyPart = match[2];
	if (keyPart.length === 0) return false;
	const segments = keyPart.split('/');
	// At most 8 parent groups plus the leaf segment.
	if (segments.length > 9 || !segments.every((segment) => vgSegmentValid(segment))) return false;
	if (!selectorValid(match[3])) return false;
	// Decoded segments must not be traversal markers (percent forms decode to `.` / `..`).
	const decoded = segments.map((segment) => {
		try {
			return decodeURIComponent(segment);
		} catch {
			return '';
		}
	});
	return decoded.every(
		(segment) =>
			segment !== '' &&
			segment !== '.' &&
			segment !== '..' &&
			byteLength(segment) >= 1 &&
			byteLength(segment) <= 128 &&
			segment === segment.normalize('NFC') &&
			!control.test(segment) &&
			!/[?#\\%]/.test(segment) &&
			segment.trim() === segment
	);
}
function targetValid(value: string): boolean {
	if (value === '*') return true;
	if (value.startsWith('vault:')) return uuidV7Pattern.test(value.slice('vault:'.length));
	for (const prefix of ['slug:', 'backend:', 'pki:', 'jit:', 'ssh-ca:', 'ssh_ca:']) {
		if (value.startsWith(prefix)) return slug(value.slice(prefix.length));
	}
	return vgUriValid(value);
}
function allTagValid(value: string): boolean {
	const parsed = parseTagPair(value);
	return parsed !== null && parsed.pair === value;
}
function patternValid(value: string): boolean {
	if (!value || byteLength(value) > 1024 || control.test(value) || /[?[\]\\#]/.test(value))
		return false;
	if (value === '*' || value === '**') return true;
	const prefix = value.endsWith('/**')
		? value.slice(0, -3)
		: value.endsWith('/*')
			? value.slice(0, -2)
			: value;
	return !prefix.includes('*') && vaultPath(prefix);
}

/** Validate editor input; warnings do not invalidate a document. */
export function validatePolicyJson(source: string): PolicyValidationResult {
	const diagnostics: PolicyDiagnostic[] = [];
	const bytes = byteLength(source);
	const add = (
		severity: 'error' | 'warning',
		message: string,
		path: string,
		node: { start: number; end: number }
	) => {
		const before = source.slice(0, node.start);
		const line = before.split('\n').length;
		const column = node.start - before.lastIndexOf('\n');
		diagnostics.push({ severity, message, path, line, column, start: node.start, end: node.end });
	};
	if (bytes > POLICY_MAX_DOCUMENT_BYTES)
		add('error', 'Document exceeds 16384 UTF-8 bytes', '$', { start: 0, end: source.length });
	const parser = new Parser(source);
	let root: Node;
	try {
		root = parser.parse();
	} catch (error) {
		const failure = error instanceof ParseFailure ? error : new ParseFailure('Invalid JSON', 0);
		add('error', failure.message, '$', {
			start: failure.offset,
			end: Math.min(source.length, failure.offset + 1)
		});
		return {
			valid: false,
			byteLength: bytes,
			maxBytes: POLICY_MAX_DOCUMENT_BYTES,
			diagnostics,
			parsed: null
		};
	}
	for (const duplicate of parser.duplicates)
		add('error', 'Duplicate property', duplicate.path, duplicate.key);
	const object = (node: Node, path: string, keys: string[]) => {
		if (!node.members) {
			add('error', 'Expected object', path, node);
			return false;
		}
		for (const [key, member] of node.members)
			if (!keys.includes(key)) add('error', 'Unknown property', `${path}.${key}`, member.key);
		for (const key of keys)
			if (!node.members.has(key)) add('error', `Missing required property "${key}"`, path, node);
		return true;
	};
	if (object(root, '$', ['version', 'rules'])) {
		const version = root.members?.get('version')?.value;
		if (version && (version.value !== 1 || source.slice(version.start, version.end) !== '1'))
			add('error', 'Version must be the integer 1', '$.version', version);
		const rules = root.members?.get('rules')?.value;
		if (rules) {
			if (!rules.elements) add('error', 'Expected array', '$.rules', rules);
			else {
				if (rules.elements.length < 1 || rules.elements.length > 32)
					add('error', 'Rules must contain 1 to 32 items', '$.rules', rules);
				rules.elements.forEach((rule, index) => {
					const path = `$.rules[${index}]`;
					if (!object(rule, path, ruleKeys)) return;
					const effect = rule.members?.get('effect')?.value;
					if (effect && !['allow', 'deny'].includes(effect.value as string))
						add('error', 'Expected allow or deny', `${path}.effect`, effect);
					const ruleListKeys = [
						'targets',
						'entry_ids',
						'path_patterns',
						'kinds',
						'capabilities',
						'secret_ids',
						'secret_types',
						'all_tags',
						'field_keys',
						'field_ids'
					] as const;
					const maxItems: Record<string, number> = {
						targets: 32,
						entry_ids: 64,
						path_patterns: 16,
						kinds: 32,
						capabilities: 32,
						secret_ids: 64,
						secret_types: 16,
						all_tags: 32,
						field_keys: 32,
						field_ids: 64
					};
					for (const key of ruleListKeys) {
						const node = rule.members?.get(key)?.value;
						const fieldPath = `${path}.${key}`;
						if (!node) continue;
						if (!node.elements) {
							add('error', 'Expected array', fieldPath, node);
							continue;
						}
						const max = maxItems[key] ?? 32;
						if (node.elements.length > max)
							add('error', `At most ${max} items are allowed`, fieldPath, node);
						if (!node.elements.length && (key === 'targets' || key === 'kinds'))
							add('warning', 'Empty array matches nothing', fieldPath, node);
						const seen = new Set<string>();
						node.elements.forEach((item, i) => {
							const itemPath = `${fieldPath}[${i}]`;
							const value = item.value;
							if (typeof value !== 'string') {
								add('error', 'Expected string', itemPath, item);
								return;
							}
							const normalized = key === 'kinds' && value === 'certificate' ? 'cert' : value;
							if (seen.has(normalized)) add('error', 'Duplicate item', itemPath, item);
							else seen.add(normalized);
							const valid =
								key === 'targets'
									? targetValid(value)
									: key === 'entry_ids'
										? value.length > 0 && byteLength(value) <= 1024 && !control.test(value)
										: key === 'path_patterns'
											? patternValid(value)
											: key === 'kinds'
												? kinds.includes(value)
												: key === 'capabilities'
													? capabilities.includes(value)
													: key === 'secret_ids' || key === 'field_ids'
														? uuidV7Pattern.test(value)
														: key === 'secret_types'
															? fieldKeyPattern.test(value)
															: key === 'all_tags'
																? allTagValid(value)
																: fieldSelectorValid(value);
							if (!valid) add('error', `Invalid ${key} value`, itemPath, item);
						});
					}
				});
			}
		}
	}
	return {
		valid: !diagnostics.some((diagnostic) => diagnostic.severity === 'error'),
		byteLength: bytes,
		maxBytes: POLICY_MAX_DOCUMENT_BYTES,
		diagnostics,
		parsed: root.value
	};
}

/** Tokenize without producing HTML; token offsets address the original source. */
export function tokenizeJson(source: string): JsonLineTokens[] {
	const lines: JsonLineTokens[] = [[]];
	let i = 0;
	while (i < source.length) {
		if (source[i] === '\n') {
			lines.push([]);
			i++;
			continue;
		}
		const start = i;
		let kind: JsonTokenKind;
		if (source[i] === '"') {
			i++;
			let closed = false;
			while (i < source.length && source[i] !== '\n') {
				if (source[i] === '\\' && source[i + 1] !== '\n') {
					i += Math.min(2, source.length - i);
					continue;
				}
				if (source[i++] === '"') {
					closed = true;
					break;
				}
			}
			if (!closed) kind = 'invalid';
			else {
				try {
					JSON.parse(source.slice(start, i));
					kind = /^\s*:/.test(source.slice(i)) ? 'key' : 'string';
				} catch {
					kind = 'invalid';
				}
			}
		} else {
			const rest = source.slice(i);
			const m =
				/^[ \t\r]+/.exec(rest) ??
				/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(rest) ??
				/^(?:true|false|null)\b/.exec(rest) ??
				/^[{}[\],:]/.exec(rest);
			if (!m) {
				i++;
				kind = 'invalid';
			} else {
				i += m[0].length;
				kind = /^[ \t\r]/.test(m[0])
					? 'whitespace'
					: /^[{}[\],:]/.test(m[0])
						? 'punctuation'
						: m[0] === 'null'
							? 'null'
							: /^(true|false)$/.test(m[0])
								? 'boolean'
								: 'number';
			}
		}
		lines[lines.length - 1].push({ kind, text: source.slice(start, i), start, end: i });
	}
	return lines;
}

/** Pretty-print syntactically valid JSON; policy validation is separate. */
export function formatPolicyJson(
	source: string
): { ok: true; text: string } | { ok: false; error: string } {
	try {
		const value: unknown = JSON.parse(source);
		return { ok: true, text: JSON.stringify(value, null, 2) };
	} catch (error) {
		return { ok: false, error: error instanceof Error ? error.message : 'Invalid JSON' };
	}
}

/** Create an independent rule skeleton. Empty targets intentionally match nothing. */
export function createRuleSnippet(targets: string[] = []): Record<string, unknown> {
	return {
		effect: 'allow',
		targets: [...targets],
		entry_ids: [],
		path_patterns: [],
		kinds: ['*'],
		capabilities: [],
		secret_ids: [],
		secret_types: [],
		all_tags: [],
		field_keys: [],
		field_ids: []
	};
}

type EditorFrame = {
	kind: 'object' | 'array';
	path: string;
	key: string;
	state: 'key' | 'colon' | 'value' | 'comma';
	used: Set<string>;
	index: number;
};

/** Suggest properties and values at a UTF-16 cursor offset, including in incomplete JSON. */
export function getPolicyCompletions(
	source: string,
	cursorOffset: number,
	context: PolicyEditorContext = {}
): PolicyCompletionResult {
	const cursor = Math.max(0, Math.min(source.length, cursorOffset));
	const tokens = tokenizeJson(source)
		.flat()
		.filter((token) => token.kind !== 'whitespace');
	const stack: EditorFrame[] = [];
	let active: JsonToken | undefined;
	const valuePath = (frame: EditorFrame) =>
		frame.kind === 'array' ? `${frame.path}[${frame.index}]` : `${frame.path}.${frame.key}`;
	const consumed = (frame: EditorFrame) => {
		frame.state = 'comma';
		if (frame.kind === 'array') frame.index++;
	};
	for (const token of tokens) {
		if (token.start >= cursor) {
			if (
				token.start === cursor &&
				(token.kind === 'string' || token.kind === 'key' || token.kind === 'invalid') &&
				token.text.startsWith('"')
			)
				active = token;
			break;
		}
		if (token.end >= cursor && token.text.startsWith('"')) {
			active = token;
			break;
		}
		if (token.end > cursor) break;
		const frame = stack.at(-1);
		if (token.text === '{' || token.text === '[') {
			const path = frame ? valuePath(frame) : '$';
			if (frame) consumed(frame);
			stack.push({
				kind: token.text === '{' ? 'object' : 'array',
				path,
				key: '',
				state: token.text === '{' ? 'key' : 'value',
				used: new Set(),
				index: 0
			});
		} else if (token.text === '}' || token.text === ']') stack.pop();
		else if (frame && token.text === ':') frame.state = 'value';
		else if (frame && token.text === ',') frame.state = frame.kind === 'object' ? 'key' : 'value';
		else if (frame && token.text.startsWith('"')) {
			let value: string;
			try {
				value = JSON.parse(token.text) as string;
			} catch {
				continue;
			}
			if (frame.kind === 'object' && frame.state === 'key') {
				frame.key = value;
				frame.used.add(value);
				frame.state = 'colon';
			} else {
				if (frame.kind === 'array') frame.used.add(value);
				consumed(frame);
			}
		} else if (frame && frame.state === 'value') consumed(frame);
	}
	const frame = stack.at(-1);
	// Include siblings after the cursor when the whole document is parseable.
	if (frame) {
		try {
			const root = new Parser(source).parse();
			const find = (node: Node, path: string): Node | undefined => {
				if (path === frame.path) return node;
				for (const [name, member] of node.members ?? []) {
					const found = find(member.value, `${path}.${name}`);
					if (found) return found;
				}
				for (const [index, child] of (node.elements ?? []).entries()) {
					const found = find(child, `${path}[${index}]`);
					if (found) return found;
				}
				return undefined;
			};
			const current = find(root, '$');
			for (const [name, member] of current?.members ?? [])
				if (member.key.start !== active?.start) frame.used.add(name);
			for (const element of current?.elements ?? [])
				if (element.start !== active?.start && typeof element.value === 'string')
					frame.used.add(element.value);
		} catch {
			// Partial documents still use the prefix scan above.
		}
	}
	let path = frame?.path ?? '$';
	const property = frame?.kind === 'object' && (frame.state === 'key' || frame.state === 'colon');
	if (frame?.kind === 'object' && !property && frame.key) path = `${frame.path}.${frame.key}`;
	const field =
		frame?.kind === 'array'
			? (frame.path.split('.').at(-1) ?? '')
			: property
				? active
					? (() => {
							try {
								return JSON.parse(active.text) as string;
							} catch {
								return '';
							}
						})()
					: ''
				: (frame?.key ?? '');
	if (property && field) path = `${frame?.path}.${field}`;
	const doc = Object.hasOwn(docs, field) ? docs[field] : undefined;
	const hover = doc
		? {
				title: field,
				description: doc,
				schemaType: field === 'version' ? 'integer' : field === 'effect' ? 'string' : 'array'
			}
		: null;
	let replaceStart = cursor;
	let replaceEnd = cursor;
	let prefix = '';
	if (active) {
		replaceStart = active.start;
		replaceEnd = active.end;
		const partial = source.slice(active.start + 1, cursor);
		try {
			prefix = JSON.parse(`"${partial}"`) as string;
		} catch {
			prefix = partial;
		}
	}
	const items: PolicyCompletionItem[] = [];
	const add = (
		label: string,
		detail: string,
		kind: PolicyCompletionItem['kind'],
		documentation = detail
	) => {
		if (!label.startsWith(prefix)) return;
		items.push({
			label,
			insertText:
				JSON.stringify(label) +
				(kind === 'property' && !/^\s*:/.test(source.slice(replaceEnd)) ? ': ' : ''),
			detail,
			documentation,
			kind
		});
	};
	if (property && frame) {
		const choices =
			frame.path === '$'
				? ['version', 'rules']
				: /^\$\.rules\[\d+\]$/.test(frame.path)
					? ruleKeys
					: [];
		for (const key of choices) if (!frame.used.has(key)) add(key, docs[key], 'property');
	} else if (frame) {
		const key = frame.kind === 'array' ? frame.path.split('.').at(-1) : frame.key;
		const choices =
			key === 'effect'
				? ['allow', 'deny']
				: key === 'kinds'
					? canonicalKinds
					: key === 'capabilities'
						? capabilities
						: key === 'secret_types'
							? [
									...secretTypes,
									...(context.secrets ?? []).flatMap((secret) =>
										secret.secret_type ? [secret.secret_type] : []
									)
								]
							: key === 'all_tags'
								? (context.tags ?? [])
								: key === 'field_keys'
									? [...canonicalFieldKeys, ...(context.fieldKeys ?? [])]
									: key === 'secret_ids'
										? (context.secrets ?? []).map((secret) => secret.id)
										: key === 'field_ids'
											? (context.fieldIds ?? [])
											: key === 'targets'
												? [
														'*',
														...(context.vaults ?? []).flatMap((vault) => [
															`slug:${vault.slug}`,
															`vault:${vault.id}`
														]),
														...(context.backends ?? []).map((backend) => `backend:${backend.name}`),
														...(context.targets ?? [])
													]
												: [];
		const offered = new Set<string>();
		for (const choice of choices) {
			if (offered.has(choice)) continue;
			offered.add(choice);
			if (
				frame.kind === 'array' &&
				(frame.used.has(choice) || (choice === 'cert' && frame.used.has('certificate')))
			)
				continue;
			add(choice, docs[key ?? ''] ?? '', key === 'targets' ? 'target' : 'value');
		}
	}
	return { path, hover, replaceStart, replaceEnd, items };
}
