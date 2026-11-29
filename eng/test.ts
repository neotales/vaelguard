import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
	REPO_ROOT,
	formatDuration,
	hasOfflineFlag,
	parseFlags,
	printStepSummary,
	runStep
} from './lib.ts';
import type { StepResult } from './lib.ts';

const WORKSPACE_CRATES: readonly string[] = [
	'vaelsguard-core',
	'vaelsguard-seal',
	'vaelsguard-store-sqlite',
	'vaelsguard-client',
	'vaelsguard-daemon',
	'vaelsguard-server',
	'vaelsguard',
	'neotales-x-auth-core',
	'neotales-x-auth',
	'neotales-x-auth-store-sqlite',
	'neotales-x-auth-axum'
];

const RUSTDOC_CRATES: readonly string[] = [
	'vaelsguard-core',
	'vaelsguard-seal',
	'vaelsguard-store-sqlite',
	'vaelsguard-client',
	'vaelsguard-daemon',
	'vaelsguard-server',
	'vaelsguard'
];

function printHelp(): void {
	console.log(`Usage: node --experimental-strip-types eng/test.ts [options]

Options:
  --offline       Pass --offline to Cargo (also enabled by VAELSGUARD_OFFLINE=1)
  --with-docker   Run full cargo test --workspace --locked (includes Docker-backed tests)
  --skip-desktop  Skip Rune desktop clippy and tests
  -h, --help      Show this help message
`);
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
	const parsed = parseFlags(argv);
	if (parsed.flags.has('--help') || parsed.flags.has('-h')) {
		printHelp();
		return;
	}

	const offline = hasOfflineFlag(parsed);
	const withDocker = parsed.flags.has('--with-docker');
	const skipDesktop = parsed.flags.has('--skip-desktop');
	const offlineArgs: string[] = offline ? ['--offline'] : [];

	const webDir = path.join(REPO_ROOT, 'web');
	const results: StepResult[] = [];
	const totalStart = performance.now();

	// 1. Formatting checks
	results.push(await runStep('Formatting (workspace)', 'cargo', ['fmt', '--all', '--', '--check']));
	results.push(
		await runStep('Formatting (fuzz)', 'cargo', [
			'fmt',
			'--manifest-path',
			'fuzz/Cargo.toml',
			'--',
			'--check'
		])
	);
	results.push(
		await runStep('Formatting (desktop)', 'cargo', [
			'fmt',
			'--manifest-path',
			'desktop/Cargo.toml',
			'--',
			'--check'
		])
	);

	// 2. Web UI checks + static build
	results.push(await runStep('Web UI check', 'pnpm', ['check'], { cwd: webDir }));
	results.push(await runStep('Web UI lint', 'pnpm', ['lint'], { cwd: webDir }));
	results.push(
		await runStep('Web UI static build', 'pnpm', ['build'], {
			cwd: webDir,
			env: { VAELSGUARD_UI: 'static' }
		})
	);

	// 3. Workspace clippy
	results.push(
		await runStep('Clippy (workspace)', 'cargo', [
			'clippy',
			'--workspace',
			'--all-targets',
			'--locked',
			...offlineArgs,
			'--',
			'-D',
			'warnings'
		])
	);

	// 4. Rustdoc
	const docPackageArgs = RUSTDOC_CRATES.flatMap((crate) => ['-p', crate]);
	results.push(
		await runStep(
			'Rustdoc (--no-deps)',
			'cargo',
			['doc', '--no-deps', ...docPackageArgs, '--locked', ...offlineArgs],
			{ env: { RUSTDOCFLAGS: '-D warnings' } }
		)
	);
	if (!skipDesktop) {
		results.push(
			await runStep(
				'Rustdoc (desktop --no-deps)',
				'cargo',
				['doc', '--no-deps', '--manifest-path', 'desktop/Cargo.toml', '--locked', ...offlineArgs],
				{ env: { RUSTDOCFLAGS: '-D warnings' } }
			)
		);
	}

	// 5. Workspace tests
	if (withDocker) {
		results.push(
			await runStep('Tests (full workspace)', 'cargo', [
				'test',
				'--workspace',
				'--locked',
				...offlineArgs
			])
		);
	} else {
		const testPackageArgs = WORKSPACE_CRATES.flatMap((crate) => ['-p', crate]);
		results.push(
			await runStep('Tests (workspace)', 'cargo', [
				'test',
				...testPackageArgs,
				'--locked',
				...offlineArgs
			])
		);
	}

	// 6. Embedded UI server tests (requires web/build from step 2)
	results.push(
		await runStep('Tests (server embed-ui)', 'cargo', [
			'test',
			'-p',
			'vaelsguard-server',
			'--features',
			'embed-ui',
			'--locked',
			...offlineArgs
		])
	);

	// 7. Rune Desktop clippy & headless tests
	if (!skipDesktop) {
		results.push(
			await runStep('Clippy (desktop)', 'cargo', [
				'clippy',
				'--manifest-path',
				'desktop/Cargo.toml',
				'--all-targets',
				...offlineArgs,
				'--',
				'-D',
				'warnings'
			])
		);
		results.push(
			await runStep('Tests (desktop)', 'cargo', [
				'test',
				'--manifest-path',
				'desktop/Cargo.toml',
				...offlineArgs
			])
		);
	}

	printStepSummary('Verification Summary', results);
	console.log(`\nAll checks passed in ${formatDuration(performance.now() - totalStart)}.`);
}

const isMain =
	process.argv[1] !== undefined &&
	path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
	main().catch((err: unknown) => {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\nTest suite failed: ${msg}`);
		process.exit(1);
	});
}
