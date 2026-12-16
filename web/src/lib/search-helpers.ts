/**
 * Mark 2 global search query serialization for `GET /api/v1/search`.
 *
 * Wire parameters mirror the server parser exactly: `q`, `kind`, `vault`,
 * `backend`, `group`, `secret_type`, `url_origin`, `tag`, `status`,
 * `expiring_within_days`, `sort`, and `limit`. The convenience aliases
 * `vault_id`, `group_id`, `domain`, `folder`, and `include_deleted` are
 * accepted on input and mapped onto those canonical wire names, so no
 * unknown parameter ever reaches the strict server parser.
 */
export type SearchQueryDto = {
	q?: string;
	/** Server `kind` filter: `secret`, `cert`, `key`, `login`, `note`, `passkey`, `pki`, `jit`, or `*`. */
	kind?: string;
	/** Canonical wire alias for the domain filter (`secret` / `cert` / `key`); mapped to `kind`. */
	domain?: string;
	/** Vault UUID or slug. */
	vault?: string;
	/** Alias of `vault`. */
	vault_id?: string;
	/** Remote backend mount name. */
	backend?: string;
	/** Group UUID, canonical group prefix, or `root`. */
	group?: string;
	/** Alias of `group`. */
	group_id?: string;
	/** Legacy alias of `group` (server accepts `folder` as a `group` alias). */
	folder?: string;
	/** Exact template identifier, for example `login` or `ssh`. */
	secret_type?: string;
	/** Canonical URL origin filter, for example `https://example.com:8443`. */
	url_origin?: string;
	/** Tag filter per server rules: a bare tag key, or a strict `key=value` pair. */
	tag?: string;
	/** One of `live`, `disabled`, `trashed`, `expired`, or `revoked`. */
	status?: string;
	/** Alias: `include_deleted: true` maps to `status=trashed` when no status is set. */
	include_deleted?: boolean;
	expiring_within_days?: number;
	/** One of `path`, `updated`, `expiry`, or `kind`. */
	sort?: string;
	limit?: number;
};

export function buildSearchQuery(opts: SearchQueryDto): string {
	const params = new URLSearchParams();
	const set = (key: string, value: string | number | boolean | undefined): void => {
		if (value === undefined) return;
		const text = String(value).trim();
		if (text !== '') params.set(key, text);
	};
	set('q', opts.q);
	set('kind', opts.kind ?? opts.domain);
	set('vault', opts.vault ?? opts.vault_id);
	set('backend', opts.backend);
	set('group', opts.group ?? opts.group_id ?? opts.folder);
	set('secret_type', opts.secret_type);
	set('url_origin', opts.url_origin);
	set('tag', opts.tag);
	set('status', opts.status ?? (opts.include_deleted ? 'trashed' : undefined));
	set('expiring_within_days', opts.expiring_within_days);
	set('sort', opts.sort);
	set('limit', opts.limit);
	return params.toString();
}

export type PolicyRuleShape = {
	effect?: string;
	targets: string[];
	entry_ids?: string[];
	path_patterns?: string[];
	kinds?: string[];
	capabilities: string[];
	secret_ids?: string[];
	secret_types?: string[];
	all_tags?: string[];
	field_keys?: string[];
	field_ids?: string[];
	[key: string]: unknown;
};

/** Backwards-compatible name for {@link PolicyRuleShape}. */
export type PolicyDocumentShape = PolicyRuleShape;

export function policyDocument<T extends PolicyRuleShape>(input: T): T {
	return structuredClone(input);
}
