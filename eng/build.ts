import fs from 'node:fs';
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

function printHelp(): void {
	console.log(`Usage: node --experimental-strip-types eng/build.ts [options]

Options:
  --offline       Pass --offline to Cargo (also enabled by VAELSGUARD_OFFLINE=1)
  --release       Build Cargo targets with --release
  --skip-web      Skip building web/ static assets
  --skip-desktop  Skip building desktop/ Rune application
  -h, --help      Show this help message
`);
}

function formatArtifactStatus(relPath: string): string {
	const absPath = path.join(REPO_ROOT, relPath);
	if (!fs.existsSync(absPath)) {
		return `missing (${relPath})`;
	}
	const bytes = fs.statSync(absPath).size;
	const mib = (bytes / (1024 * 1024)).toFixed(2);
	return `${relPath} (${mib} MiB)`;
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
	const parsed = parseFlags(argv);
	if (parsed.flags.has('--help') || parsed.flags.has('-h')) {
		printHelp();
		return;
	}

	const offline = hasOfflineFlag(parsed);
	const release = parsed.flags.has('--release');
	const skipWeb = parsed.flags.has('--skip-web');
	const skipDesktop = parsed.flags.has('--skip-desktop');
	const profileDir = release ? 'release' : 'debug';

	const offlineArgs: string[] = offline ? ['--offline'] : [];
	const releaseArgs: string[] = release ? ['--release'] : [];

	const results: StepResult[] = [];
	const totalStart = performance.now();

	if (!skipWeb) {
		results.push(
			await runStep('Web UI static build', 'pnpm', ['build'], {
				cwd: path.join(REPO_ROOT, 'web'),
				env: { VAELSGUARD_UI: 'static' }
			})
		);
	}

	results.push(
		await runStep('Rust workspace build', 'cargo', [
			'build',
			'--workspace',
			'--locked',
			...offlineArgs,
			...releaseArgs
		])
	);

	const webIndexPath = path.join(REPO_ROOT, 'web', 'build', 'index.html');
	if (fs.existsSync(webIndexPath)) {
		results.push(
			await runStep('Embedded UI server build', 'cargo', [
				'build',
				'-p',
				'vaelsguard-server',
				'--features',
				'embed-ui',
				'--locked',
				...offlineArgs,
				...releaseArgs
			])
		);
	} else if (skipWeb) {
		console.log(
			'\n[note] Skipping vaelsguard-server --features embed-ui because web/build/index.html does not exist.'
		);
	} else {
		throw new Error('Expected web/build/index.html after static web build, but it is missing.');
	}

	if (!skipDesktop) {
		results.push(
			await runStep('Rune desktop build', 'cargo', [
				'build',
				'--manifest-path',
				'desktop/Cargo.toml',
				...offlineArgs,
				...releaseArgs
			])
		);
	}

	printStepSummary('Build Summary', results);

	console.log('\nCompiled Artifacts:');
	console.log(`  - server:  ${formatArtifactStatus(`target/${profileDir}/vaelsguard-server`)}`);
	console.log(`  - cli:     ${formatArtifactStatus(`target/${profileDir}/vaelsguard`)}`);
	if (!skipDesktop) {
		console.log(
			`  - desktop: ${formatArtifactStatus(`desktop/target/${profileDir}/vaelsguard-desktop`)}`
		);
	}
	console.log(`  - web ui:  ${formatArtifactStatus('web/build/index.html')}`);
	console.log(`\nTotal build time: ${formatDuration(performance.now() - totalStart)}`);
}

const isMain =
	process.argv[1] !== undefined &&
	path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
	main().catch((err: unknown) => {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\nBuild failed: ${msg}`);
		process.exit(1);
	});
}
