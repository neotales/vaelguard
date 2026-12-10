export type SearchQueryDto = {
	q?: string;
	kind?: string;
	vault?: string;
	backend?: string;
	folder?: string;
	tag?: string;
	status?: string;
	expiring_within_days?: number;
	sort?: string;
	limit?: number;
};

export function buildSearchQuery(opts: SearchQueryDto): string {
	const params = new URLSearchParams();
	for (const key of [
		'q',
		'kind',
		'vault',
		'backend',
		'folder',
		'tag',
		'status',
		'expiring_within_days',
		'sort',
		'limit'
	] as const) {
		const value = opts[key];
		if (value !== undefined && String(value).trim() !== '') params.set(key, String(value).trim());
	}
	return params.toString();
}

export type PolicyDocumentShape = {
	targets: string[];
	entry_ids?: string[];
	path_patterns?: string[];
	kinds?: string[];
	capabilities: string[];
	[key: string]: unknown;
};

export function policyDocument<T extends PolicyDocumentShape>(input: T): T {
	return structuredClone(input);
}
