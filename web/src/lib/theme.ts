export const VAEL_THEMES = [
	{ id: 'fantasy-vault', name: 'Fantasy Vault', luminance: 'dark' },
	{ id: 'parchment-vault', name: 'Parchment Vault', luminance: 'light' },
	{ id: 'obsidian-amethyst', name: 'Obsidian Amethyst', luminance: 'dark' },
	{ id: 'alabaster-amethyst', name: 'Alabaster Amethyst', luminance: 'light' },
	{ id: 'obsidian-forge', name: 'Obsidian Forge', luminance: 'dark' },
	{ id: 'shades-of-jade', name: 'Shades of Jade', luminance: 'dark' },
	{ id: 'obsidian-silver', name: 'Obsidian Silver', luminance: 'dark' },
	{ id: 'high-contrast-dark', name: 'High Contrast Dark', luminance: 'dark' },
	{ id: 'high-contrast-light', name: 'High Contrast Light', luminance: 'light' }
] as const;

export type ThemeId = (typeof VAEL_THEMES)[number]['id'];

export function getThemeLuminance(id: ThemeId): 'dark' | 'light' {
	return VAEL_THEMES.find((theme) => theme.id === id)?.luminance ?? 'dark';
}

export function getStoredTheme(): ThemeId {
	if (typeof window === 'undefined') return 'fantasy-vault';
	try {
		const stored = localStorage.getItem('vael-theme');
		const theme = VAEL_THEMES.find((entry) => entry.id === stored);
		if (theme) return theme.id;
	} catch {
		// Storage can be unavailable in private browsing.
	}
	return window.matchMedia('(prefers-color-scheme: light)').matches
		? 'parchment-vault'
		: 'fantasy-vault';
}

export function applyTheme(id: ThemeId): void {
	if (typeof document === 'undefined') return;
	const mode = getThemeLuminance(id);
	const root = document.documentElement;
	root.dataset.vaelTheme = id;
	root.dataset.theme = mode;
	root.classList.toggle('dark', mode === 'dark');
	try {
		localStorage.setItem('vael-theme', id);
	} catch {
		// The current document can still use the theme.
	}
}

export function bootTheme(): void {
	applyTheme(getStoredTheme());
}
