export type Health =
	| { kind: 'down' }
	| { kind: 'mismatch' }
	| { kind: 'not-a-vault' }
	| { kind: 'vault'; locked: boolean };

/**
 * Parse the `/health` JSON response from `vaelsguard-server`.
 *
 * Accepts either `{ "status": "ok", "vault": false }` (bare health router) or
 * `{ "status": "ok", "vault": true, "locked": boolean }` (vault-enabled server).
 * Any other shape is treated as a contract mismatch.
 */
export function parseHealth(value: unknown): Exclude<Health, { kind: 'down' }> {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		return { kind: 'mismatch' };
	}

	const record = value as Record<string, unknown>;
	if (record.status !== 'ok') {
		return { kind: 'mismatch' };
	}

	if (record.vault === false && Object.keys(record).length === 2) {
		return { kind: 'not-a-vault' };
	}

	if (record.vault === true && typeof record.locked === 'boolean') {
		return { kind: 'vault', locked: record.locked };
	}

	return { kind: 'mismatch' };
}
