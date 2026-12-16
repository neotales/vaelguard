import { SecretBuffer } from './secret-buffer.ts';

export type Field = {
	name: string;
	label: string;
	type?: 'text' | 'number' | 'checkbox' | 'json' | 'textarea' | 'secret' | 'file' | 'textfile';
	value?: unknown;
	options?: string[];
	optionLabels?: Record<string, string>;
	optional?: boolean;
	min?: number;
	max?: number;
	accept?: string;
};

export function text(value: unknown): string {
	return typeof value === 'string'
		? value
		: typeof value === 'number' || typeof value === 'boolean'
			? String(value)
			: '';
}

/** Confine remote item URLs before the browser can normalize path segments. */
export function remoteItemRoute(backend: string, path: string): string {
	if (
		!/^[a-z0-9][a-z0-9-]{0,63}$/.test(backend) ||
		backend.endsWith('-') ||
		new TextEncoder().encode(path).length > 256 ||
		!path ||
		path.includes('..') ||
		/[?#\\%]/u.test(path) ||
		Array.from(path).some(
			(char) => char.charCodeAt(0) < 32 || (char.charCodeAt(0) >= 127 && char.charCodeAt(0) <= 159)
		) ||
		path.split('/').some((part) => !part || part === '.')
	)
		throw new Error('Invalid remote item path');
	return `backends/${encodeURIComponent(backend)}/items/${path.split('/').map(encodeURIComponent).join('/')}`;
}

/** Form values never retain password strings; mutable buffers own sensitive input. */
export function readFields(
	fields: Field[],
	values: Record<string, unknown>
): Record<string, unknown> {
	const body: Record<string, unknown> = {};
	for (const field of fields) {
		const value = values[field.name];
		if (
			field.optional &&
			(value === '' || value === undefined || (value instanceof SecretBuffer && value.length === 0))
		)
			continue;
		if (value instanceof SecretBuffer) body[field.name] = value.toUtf8();
		else if (field.type === 'json') body[field.name] = JSON.parse(String(value));
		else if (field.type === 'number') {
			const number = Number(value);
			if (!Number.isSafeInteger(number)) throw new Error('Invalid number');
			body[field.name] = number;
		} else body[field.name] = value;
	}
	return body;
}

export function clearValues(values: Record<string, unknown>): void {
	for (const key of Object.keys(values)) {
		if (values[key] instanceof SecretBuffer) values[key].wipe();
		delete values[key];
	}
}

export function policyTemplate(remote = false) {
	const rule = (capabilities: string[], paths: string[]) => ({
		effect: 'allow',
		targets: remote ? ['backend:store-name'] : ['slug:vault1', 'slug:vault2', 'slug:vault3'],
		entry_ids: [],
		path_patterns: paths,
		kinds: ['*'],
		capabilities,
		secret_ids: [],
		secret_types: [],
		all_tags: [],
		field_keys: [],
		field_ids: []
	});
	return {
		version: 1,
		rules: [rule(['read_metadata'], ['x', 'y', 'z']), rule(['write'], ['a', 'b'])]
	};
}

export const jitKinds = [
	'postgres',
	'mysql',
	'mariadb',
	'mssql',
	'aws_sts',
	'gcp_iam',
	'azure_oidc',
	'ssh_vm'
];
export function jitTemplate(kind: string) {
	const configs: Record<string, unknown> = {
		postgres: { endpoint_id: 'prod', database: 'app', grant_roles: ['reader'] },
		aws_sts: {
			region: 'us-east-1',
			role_arn: 'arn:aws:iam::123456789012:role/reader',
			session_name: 'vaelguard',
			session_policy: null
		},
		gcp_iam: {
			service_account: 'reader@project.iam.gserviceaccount.com',
			scopes: ['https://www.googleapis.com/auth/cloud-platform.read-only'],
			bearer_env: 'GCP_BEARER'
		},
		azure_oidc: {
			authority_host: 'login.microsoftonline.com',
			tenant: '',
			client_id: '',
			scopes: ['https://management.azure.com/.default'],
			credential_env: 'AZURE_SECRET',
			federated: false
		},
		ssh_vm: {
			ca_id: 'prod',
			role_id: 'reader',
			principals: ['operator'],
			force_command: null,
			source_address: null
		}
	};
	return {
		max_ttl_secs: 3600,
		provider: { kind, config: structuredClone(configs[kind] ?? configs.postgres) }
	};
}

export function downloadBlob(blob: Blob, filename: string): void {
	const url = URL.createObjectURL(blob);
	const link = document.createElement('a');
	link.href = url;
	link.download = filename;
	link.click();
	setTimeout(() => URL.revokeObjectURL(url), 1000);
}
