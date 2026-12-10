/** Mounted workflow forms share a wipe boundary; no secret lives in this registry. */
const cleaners = new Set<() => void>();

export function registerWorkflowWipe(clean: () => void): () => void {
	cleaners.add(clean);
	return () => {
		cleaners.delete(clean);
	};
}

export function wipeWorkflowSecrets(): void {
	for (const clean of cleaners) clean();
}
