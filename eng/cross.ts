import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
	REPO_ROOT,
	formatDuration,
	hasOfflineFlag,
	printStepSummary,
	runCapture,
	runStep,
	tryFindBin
} from './lib.ts';
import type { StepResult } from './lib.ts';

type TargetId =
	| 'linux-amd64'
	| 'linux-arm64'
	| 'windows-amd64'
	| 'windows-arm64'
	| 'macos-amd64'
	| 'macos-arm64';

type ComponentId = 'cli' | 'gui' | 'server';
type BuildProfile = 'release' | 'debug';

interface TargetSpec {
	id: TargetId;
	triple: string;
	os: 'linux' | 'windows' | 'macos';
	binExt: '' | '.exe';
}

interface CrossCliOptions {
	help: boolean;
	checkTools: boolean;
	targets: TargetId[];
	only: ComponentId[];
	outDir: string | null;
	profile: BuildProfile;
	offline: boolean;
	windowsGnu: boolean;
}

interface BuilderPlan {
	label: string;
	cmd: 'cargo';
	prefixArgs: string[];
	env: Record<string, string | undefined>;
}

interface ToolInventory {
	hostTarget: TargetId | null;
	hostTriple: string | null;
	rustupBin: string | null;
	installedTargets: Set<string> | null;
	cargoXwin: string | null;
	cargoZigbuild: string | null;
	zig: string | null;
	aarch64LinuxGcc: string | null;
	aarch64LinuxAr: string | null;
	mingw64Gcc: string | null;
	mingw64Ar: string | null;
	osxClangX64: string | null;
	osxClangArm64: string | null;
	appleSdkRoot: string | null;
	appleSdkEnvVar: string | null;
}

const ALL_TARGET_IDS: readonly TargetId[] = [
	'linux-amd64',
	'linux-arm64',
	'windows-amd64',
	'windows-arm64',
	'macos-amd64',
	'macos-arm64'
];

const TARGET_SPECS: Record<TargetId, TargetSpec> = {
	'linux-amd64': {
		id: 'linux-amd64',
		triple: 'x86_64-unknown-linux-gnu',
		os: 'linux',
		binExt: ''
	},
	'linux-arm64': {
		id: 'linux-arm64',
		triple: 'aarch64-unknown-linux-gnu',
		os: 'linux',
		binExt: ''
	},
	'windows-amd64': {
		id: 'windows-amd64',
		triple: 'x86_64-pc-windows-msvc',
		os: 'windows',
		binExt: '.exe'
	},
	'windows-arm64': {
		id: 'windows-arm64',
		triple: 'aarch64-pc-windows-msvc',
		os: 'windows',
		binExt: '.exe'
	},
	'macos-amd64': {
		id: 'macos-amd64',
		triple: 'x86_64-apple-darwin',
		os: 'macos',
		binExt: ''
	},
	'macos-arm64': {
		id: 'macos-arm64',
		triple: 'aarch64-apple-darwin',
		os: 'macos',
		binExt: ''
	}
};

const VALID_COMPONENTS: readonly ComponentId[] = ['cli', 'gui', 'server'];
const STASH_PREFIX = '/mnt/stash';

function printHelp(): void {
	console.log(`Usage: node --experimental-strip-types eng/cross.ts [options]

Cross-compile Vaelsguard binaries into local target/<triple>/<profile>/ and
desktop/target/<triple>/<profile>/ (never inside /mnt/stash).

Options:
  --target <name>          Target platform (repeatable or comma-separated, or "all"):
                           linux-amd64, linux-arm64, windows-amd64, windows-arm64,
                           macos-amd64, macos-arm64 (default: current host)
  --only <cli,gui,server>  Components to build (default: cli,gui)
  --out-dir <path>         Copy final binaries to <out-dir>/<target>/ and write SHA256SUMS.txt
  --profile <release|debug>
                           Cargo build profile (default: release)
  --windows-gnu            Use x86_64-pc-windows-gnu instead of MSVC for windows-amd64
  --offline                Pass --offline to Cargo / cargo-xwin / cargo-zigbuild
                           (also enabled by VAELSGUARD_OFFLINE=1)
  --check-tools            Print installed rustup targets & cross-linkers for all 6 platforms
  -h, --help               Show this help message
`);
}

function resolveRealPathBestEffort(candidatePath: string): string {
	const resolved = path.resolve(candidatePath);
	try {
		return fs.realpathSync(resolved);
	} catch {
		let cur = resolved;
		const tail: string[] = [];
		while (true) {
			const parent = path.dirname(cur);
			if (parent === cur) {
				return resolved;
			}
			tail.push(path.basename(cur));
			cur = parent;
			try {
				const realParent = fs.realpathSync(cur);
				return path.join(realParent, ...tail.reverse());
			} catch {
				// Keep walking up until an existing ancestor is found.
			}
		}
	}
}

function isInsideStash(candidatePath: string): boolean {
	const resolved = path.resolve(candidatePath);
	const real = resolveRealPathBestEffort(resolved);
	return (
		resolved === STASH_PREFIX ||
		resolved.startsWith(`${STASH_PREFIX}${path.sep}`) ||
		real === STASH_PREFIX ||
		real.startsWith(`${STASH_PREFIX}${path.sep}`)
	);
}

function assertNotCompilingInStash(): void {
	if (isInsideStash(REPO_ROOT)) {
		throw new Error(
			`Refusing to compile inside ${STASH_PREFIX} (repo root: ${REPO_ROOT}). Use a local workspace.`
		);
	}
}

function detectHostTarget(): TargetId | null {
	const platform = process.platform;
	const arch = process.arch;
	if (platform === 'linux' && arch === 'x64') return 'linux-amd64';
	if (platform === 'linux' && arch === 'arm64') return 'linux-arm64';
	if (platform === 'win32' && arch === 'x64') return 'windows-amd64';
	if (platform === 'win32' && arch === 'arm64') return 'windows-arm64';
	if (platform === 'darwin' && arch === 'x64') return 'macos-amd64';
	if (platform === 'darwin' && arch === 'arm64') return 'macos-arm64';
	return null;
}

function splitCsv(raw: string): string[] {
	return raw
		.split(',')
		.map((part) => part.trim())
		.filter((part) => part.length > 0);
}

function parseCrossArgs(argv: readonly string[]): CrossCliOptions {
	let help = false;
	let checkTools = false;
	let outDir: string | null = null;
	let profile: BuildProfile = 'release';
	let offline = hasOfflineFlag();
	let windowsGnu = false;
	const rawTargets: string[] = [];
	const rawComponents: string[] = [];

	for (let i = 0; i < argv.length; i += 1) {
		const arg = argv[i];
		if (arg === '--') {
			continue;
		}
		if (arg === '-h' || arg === '--help') {
			help = true;
			continue;
		}
		if (arg === '--check-tools') {
			checkTools = true;
			continue;
		}
		if (arg === '--offline') {
			offline = true;
			continue;
		}
		if (arg === '--windows-gnu') {
			windowsGnu = true;
			continue;
		}

		const takeValue = (flagName: string): string => {
			const eqIdx = arg.indexOf('=');
			if (eqIdx !== -1) {
				const val = arg.slice(eqIdx + 1);
				if (val.length === 0) {
					throw new Error(`Option ${flagName} requires a non-empty value.`);
				}
				return val;
			}
			const next = argv[i + 1];
			if (next === undefined || next.startsWith('-')) {
				throw new Error(`Option ${flagName} requires a value.`);
			}
			i += 1;
			return next;
		};

		if (arg === '--target' || arg.startsWith('--target=')) {
			rawTargets.push(...splitCsv(takeValue('--target')));
		} else if (arg === '--only' || arg.startsWith('--only=')) {
			rawComponents.push(...splitCsv(takeValue('--only')));
		} else if (arg === '--out-dir' || arg.startsWith('--out-dir=')) {
			outDir = takeValue('--out-dir');
		} else if (arg === '--profile' || arg.startsWith('--profile=')) {
			const val = takeValue('--profile');
			if (val !== 'release' && val !== 'debug') {
				throw new Error(`Invalid --profile "${val}". Expected "release" or "debug".`);
			}
			profile = val;
		} else {
			throw new Error(`Unknown argument: ${arg}. Run with --help for usage.`);
		}
	}

	const targets: TargetId[] = [];
	if (rawTargets.length === 0) {
		const host = detectHostTarget();
		if (host !== null) {
			targets.push(host);
		} else if (!help && !checkTools) {
			throw new Error(
				`Unsupported host ${process.platform}/${process.arch}; pass --target explicitly.`
			);
		}
	} else {
		for (const item of rawTargets) {
			if (item === 'all') {
				for (const id of ALL_TARGET_IDS) {
					if (!targets.includes(id)) {
						targets.push(id);
					}
				}
				continue;
			}
			if (!ALL_TARGET_IDS.includes(item as TargetId)) {
				throw new Error(
					`Unknown target "${item}". Valid targets: ${ALL_TARGET_IDS.join(', ')}, all`
				);
			}
			const id = item as TargetId;
			if (!targets.includes(id)) {
				targets.push(id);
			}
		}
	}

	const only: ComponentId[] = [];
	if (rawComponents.length === 0) {
		only.push('cli', 'gui');
	} else {
		for (const item of rawComponents) {
			if (!VALID_COMPONENTS.includes(item as ComponentId)) {
				throw new Error(
					`Unknown component "${item}" in --only. Valid components: ${VALID_COMPONENTS.join(', ')}`
				);
			}
			const comp = item as ComponentId;
			if (!only.includes(comp)) {
				only.push(comp);
			}
		}
	}

	return {
		help,
		checkTools,
		targets,
		only,
		outDir,
		profile,
		offline,
		windowsGnu
	};
}

function findCargoSubcommand(name: string): string | null {
	const onPath = tryFindBin(name);
	if (onPath !== null) {
		return onPath;
	}
	const exeName = process.platform === 'win32' ? `${name}.exe` : name;
	const candidates: string[] = [];
	const rawCargoHome = process.env.CARGO_HOME?.trim();
	if (rawCargoHome) {
		candidates.push(path.join(rawCargoHome, 'bin', exeName));
	}
	candidates.push(path.join(os.homedir(), '.cargo', 'bin', exeName));
	for (const cargoBin of candidates) {
		try {
			const stat = fs.statSync(cargoBin);
			if (stat.isFile()) {
				return cargoBin;
			}
		} catch {
			// Not in this cargo bin directory.
		}
	}
	return null;
}

function findFirstBin(names: readonly string[]): string | null {
	for (const name of names) {
		const found = tryFindBin(name);
		if (found !== null) {
			return found;
		}
	}
	return null;
}

async function detectToolInventory(): Promise<ToolInventory> {
	const hostTarget = detectHostTarget();
	const hostTriple = hostTarget ? TARGET_SPECS[hostTarget].triple : null;
	const rustupBin = tryFindBin('rustup');

	let installedTargets: Set<string> | null = null;
	if (rustupBin !== null) {
		const res = await runCapture(rustupBin, ['target', 'list', '--installed'], {
			allowFailure: true
		});
		if (res.code === 0) {
			installedTargets = new Set(
				res.stdout
					.split(/\r?\n/)
					.map((line) => line.trim())
					.filter((line) => line.length > 0)
			);
		}
	}

	const rawSdkRoot = process.env.SDKROOT?.trim();
	const rawOsxSdk = process.env.OSX_SDK?.trim();
	let appleSdkRoot: string | null = null;
	let appleSdkEnvVar: string | null = null;
	if (rawSdkRoot && fs.existsSync(rawSdkRoot)) {
		appleSdkRoot = rawSdkRoot;
		appleSdkEnvVar = 'SDKROOT';
	} else if (rawOsxSdk && fs.existsSync(rawOsxSdk)) {
		appleSdkRoot = rawOsxSdk;
		appleSdkEnvVar = 'OSX_SDK';
	}

	return {
		hostTarget,
		hostTriple,
		rustupBin,
		installedTargets,
		cargoXwin: findCargoSubcommand('cargo-xwin'),
		cargoZigbuild: findCargoSubcommand('cargo-zigbuild'),
		zig: tryFindBin('zig'),
		aarch64LinuxGcc: tryFindBin('aarch64-linux-gnu-gcc'),
		aarch64LinuxAr: tryFindBin('aarch64-linux-gnu-ar'),
		mingw64Gcc: tryFindBin('x86_64-w64-mingw32-gcc'),
		mingw64Ar: tryFindBin('x86_64-w64-mingw32-ar'),
		osxClangX64: findFirstBin(['o64-clang', 'x86_64-apple-darwin23-clang', 'x86_64-apple-darwin-clang']),
		osxClangArm64: findFirstBin([
			'oa64-clang',
			'aarch64-apple-darwin23-clang',
			'aarch64-apple-darwin-clang'
		]),
		appleSdkRoot,
		appleSdkEnvVar
	};
}

function effectiveTriple(targetId: TargetId, windowsGnu: boolean): string {
	if (targetId === 'windows-amd64' && windowsGnu) {
		return 'x86_64-pc-windows-gnu';
	}
	if (targetId === 'windows-arm64' && windowsGnu) {
		throw new Error(
			'--windows-gnu only applies to windows-amd64 (x86_64-pc-windows-gnu); windows-arm64 uses aarch64-pc-windows-msvc.'
		);
	}
	return TARGET_SPECS[targetId].triple;
}

function buildCargoEnv(extra: Record<string, string | undefined>): Record<string, string | undefined> {
	const env: Record<string, string | undefined> = { ...extra };
	for (const key of ['CARGO_TARGET_DIR', 'CARGO_BUILD_TARGET_DIR'] as const) {
		const rawTargetDir = process.env[key];
		if (rawTargetDir && isInsideStash(rawTargetDir)) {
			console.log(
				`[note] Ignoring ${key}=${rawTargetDir} so builds stay in local target/.`
			);
			env[key] = undefined;
		}
	}
	return env;
}

function assertRustTargetInstalled(inv: ToolInventory, triple: string): void {
	if (inv.installedTargets !== null && !inv.installedTargets.has(triple)) {
		throw new Error(
			`Rust target "${triple}" is not installed.\nInstall it with:\n  rustup target add ${triple}`
		);
	}
}

interface TargetToolchainEvaluation {
	plan: BuilderPlan | null;
	linkerStatus: string;
	hints: string[];
	errorMessage: string | null;
}

function evaluateTargetToolchain(
	targetId: TargetId,
	triple: string,
	only: readonly ComponentId[],
	inv: ToolInventory
): TargetToolchainEvaluation {
	const isNative = inv.hostTriple !== null && triple === inv.hostTriple;
	if (isNative) {
		return {
			plan: {
				label: 'native cargo',
				cmd: 'cargo',
				prefixArgs: ['build'],
				env: buildCargoEnv({})
			},
			linkerStatus: 'ready (native cargo)',
			hints: [],
			errorMessage: null
		};
	}

	const spec = TARGET_SPECS[targetId];
	const hasZigbuild = inv.cargoZigbuild !== null && inv.zig !== null;

	// Windows targets
	if (spec.os === 'windows') {
		if (triple === 'x86_64-pc-windows-gnu') {
			if (process.platform === 'win32' || inv.mingw64Gcc !== null) {
				const env: Record<string, string | undefined> = {};
				if (inv.mingw64Gcc !== null) {
					env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER = inv.mingw64Gcc;
					env.CC_x86_64_pc_windows_gnu = inv.mingw64Gcc;
				}
				if (inv.mingw64Ar !== null) {
					env.AR_x86_64_pc_windows_gnu = inv.mingw64Ar;
				}
				return {
					plan: {
						label: 'cargo + mingw-w64',
						cmd: 'cargo',
						prefixArgs: ['build'],
						env: buildCargoEnv(env)
					},
					linkerStatus: 'ready (mingw-w64)',
					hints: [],
					errorMessage: null
				};
			}
			if (hasZigbuild) {
				return {
					plan: {
						label: 'cargo-zigbuild',
						cmd: 'cargo',
						prefixArgs: ['zigbuild'],
						env: buildCargoEnv({})
					},
					linkerStatus: 'ready (cargo-zigbuild)',
					hints: [],
					errorMessage: null
				};
			}
			return {
				plan: null,
				linkerStatus: 'missing (mingw-w64 or cargo-zigbuild + zig)',
				hints: ['sudo apt-get install -y gcc-mingw-w64-x86-64  # or cargo-zigbuild + zig'],
				errorMessage:
					`Cross-compiling ${targetId} (${triple}) requires MinGW-w64 or cargo-zigbuild + zig.\n` +
					`Install one of:\n` +
					`  sudo apt-get install -y gcc-mingw-w64-x86-64\n` +
					`  cargo install cargo-zigbuild --locked  # plus zig\n` +
					`And ensure target is installed:\n` +
					`  rustup target add ${triple}`
			};
		}

		if (process.platform === 'win32') {
			return {
				plan: {
					label: 'native MSVC cargo',
					cmd: 'cargo',
					prefixArgs: ['build'],
					env: buildCargoEnv({})
				},
				linkerStatus: 'ready (MSVC host)',
				hints: [],
				errorMessage: null
			};
		}
		if (inv.cargoXwin !== null) {
			return {
				plan: {
					label: 'cargo-xwin',
					cmd: 'cargo',
					prefixArgs: ['xwin', 'build'],
					env: buildCargoEnv({})
				},
				linkerStatus: 'ready (cargo-xwin)',
				hints: [],
				errorMessage: null
			};
		}
		return {
			plan: null,
			linkerStatus: 'missing (cargo-xwin)',
			hints: ['cargo install cargo-xwin --locked'],
			errorMessage:
				`Cross-compiling ${targetId} (${triple}) from ${process.platform} requires cargo-xwin.\n` +
				`Install with:\n` +
				`  cargo install cargo-xwin --locked\n` +
				`  rustup target add ${triple}\n` +
				`(For x86_64 GNU fallback instead of MSVC, pass --windows-gnu.)`
		};
	}

	// Linux targets
	if (spec.os === 'linux') {
		if (process.platform === 'linux' && targetId === 'linux-arm64') {
			if (hasZigbuild) {
				return {
					plan: {
						label: 'cargo-zigbuild',
						cmd: 'cargo',
						prefixArgs: ['zigbuild'],
						env: buildCargoEnv({})
					},
					linkerStatus: 'ready (cargo-zigbuild)',
					hints: [],
					errorMessage: null
				};
			}
			if (inv.aarch64LinuxGcc !== null) {
				const env: Record<string, string | undefined> = {
					CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER: 'aarch64-linux-gnu-gcc',
					CC_aarch64_unknown_linux_gnu: 'aarch64-linux-gnu-gcc'
				};
				if (inv.aarch64LinuxAr !== null) {
					env.AR_aarch64_unknown_linux_gnu = 'aarch64-linux-gnu-ar';
				}
				return {
					plan: {
						label: 'cargo + aarch64-linux-gnu-gcc',
						cmd: 'cargo',
						prefixArgs: ['build'],
						env: buildCargoEnv(env)
					},
					linkerStatus: 'ready (aarch64-linux-gnu-gcc)',
					hints: [],
					errorMessage: null
				};
			}
			return {
				plan: null,
				linkerStatus: 'missing (cargo-zigbuild + zig or aarch64-linux-gnu-gcc)',
				hints: ['cargo install cargo-zigbuild --locked (+ zig)  # or: sudo apt-get install -y gcc-aarch64-linux-gnu'],
				errorMessage:
					`Cross-compiling ${targetId} (${triple}) from Linux amd64 requires cargo-zigbuild + zig OR aarch64-linux-gnu-gcc.\n` +
					`Install one of:\n` +
					`  cargo install cargo-zigbuild --locked  # plus zig\n` +
					`  sudo apt-get install -y gcc-aarch64-linux-gnu\n` +
					`And ensure target is installed:\n` +
					`  rustup target add ${triple}`
			};
		}

		if (hasZigbuild) {
			return {
				plan: {
					label: 'cargo-zigbuild',
					cmd: 'cargo',
					prefixArgs: ['zigbuild'],
					env: buildCargoEnv({})
				},
				linkerStatus: 'ready (cargo-zigbuild)',
				hints: [],
				errorMessage: null
			};
		}
		return {
			plan: null,
			linkerStatus: 'missing (cargo-zigbuild + zig)',
			hints: ['cargo install cargo-zigbuild --locked (+ zig)'],
			errorMessage:
				`Cross-compiling ${targetId} (${triple}) from ${process.platform} requires cargo-zigbuild + zig.\n` +
				`Install with:\n` +
				`  cargo install cargo-zigbuild --locked  # plus zig\n` +
				`  rustup target add ${triple}`
		};
	}

	// macOS targets
	if (process.platform === 'darwin') {
		return {
			plan: {
				label: 'Xcode universal cargo',
				cmd: 'cargo',
				prefixArgs: ['build'],
				env: buildCargoEnv({})
			},
			linkerStatus: 'ready (Xcode universal SDK)',
			hints: [],
			errorMessage: null
		};
	}

	const wantsGui = only.includes('gui');
	const osxcrossClang = targetId === 'macos-arm64' ? inv.osxClangArm64 : inv.osxClangX64;

	if (inv.appleSdkRoot === null) {
		const guiNote = wantsGui
			? 'Building vaelsguard-desktop (GUI) requires a full macOS SDK for Metal, AppKit, QuartzCore, and CoreText frameworks.'
			: 'Even CLI-only builds link macOS Foundation/AppKit/Security frameworks (clipboard/keyring) and require a macOS SDK.';
		return {
			plan: null,
			linkerStatus: 'missing Apple SDK (SDKROOT / OSX_SDK)',
			hints: [
				'Set SDKROOT=/path/to/MacOSX.sdk (required for Metal/AppKit GUI & Apple frameworks) + osxcross or cargo-zigbuild'
			],
			errorMessage:
				`Cross-compiling ${targetId} (${triple}) from ${process.platform} requires an Apple macOS SDK (SDKROOT or OSX_SDK).\n` +
				`${guiNote}\n` +
				`Set SDKROOT=/path/to/MacOSX.sdk (or OSX_SDK=/path/to/MacOSX.sdk) with osxcross or cargo-zigbuild + zig,\n` +
				`and install the Rust target:\n` +
				`  rustup target add ${triple}\n` +
				`Alternatively, build macOS targets natively on macOS or via GitHub Actions (macos-15).`
		};
	}

	const sdkEnv: Record<string, string | undefined> = {
		SDKROOT: inv.appleSdkRoot
	};

	if (osxcrossClang !== null) {
		const tripleLower = triple.replaceAll('-', '_');
		const tripleUpper = tripleLower.toUpperCase();
		sdkEnv[`CARGO_TARGET_${tripleUpper}_LINKER`] = osxcrossClang;
		sdkEnv[`CC_${tripleLower}`] = osxcrossClang;
		return {
			plan: {
				label: `osxcross (${path.basename(osxcrossClang)})`,
				cmd: 'cargo',
				prefixArgs: ['build'],
				env: buildCargoEnv(sdkEnv)
			},
			linkerStatus: `ready (osxcross + ${inv.appleSdkEnvVar})`,
			hints: [],
			errorMessage: null
		};
	}

	if (hasZigbuild) {
		return {
			plan: {
				label: 'cargo-zigbuild + Apple SDK',
				cmd: 'cargo',
				prefixArgs: ['zigbuild'],
				env: buildCargoEnv(sdkEnv)
			},
			linkerStatus: `ready (cargo-zigbuild + ${inv.appleSdkEnvVar})`,
			hints: [],
			errorMessage: null
		};
	}

	return {
		plan: null,
		linkerStatus: 'missing linker (osxcross or cargo-zigbuild + zig)',
		hints: ['Install osxcross or cargo-zigbuild + zig alongside SDKROOT'],
		errorMessage:
			`Found Apple SDK (${inv.appleSdkEnvVar}=${inv.appleSdkRoot}) for ${targetId} (${triple}), ` +
			`but neither osxcross (${targetId === 'macos-arm64' ? 'oa64-clang' : 'o64-clang'}) nor cargo-zigbuild + zig was found on PATH.`
	};
}

function resolveBuilderPlan(
	targetId: TargetId,
	triple: string,
	only: readonly ComponentId[],
	inv: ToolInventory
): BuilderPlan {
	assertRustTargetInstalled(inv, triple);
	const evaluated = evaluateTargetToolchain(targetId, triple, only, inv);
	if (evaluated.plan === null) {
		throw new Error(evaluated.errorMessage ?? `No builder available for ${targetId} (${triple}).`);
	}
	return evaluated.plan;
}

function describePlatformToolStatus(
	targetId: TargetId,
	windowsGnu: boolean,
	inv: ToolInventory
): { targetStatus: string; linkerStatus: string; hint: string | null } {
	const triple = effectiveTriple(targetId, windowsGnu);
	const targetStatus =
		inv.installedTargets === null ? 'unknown' : inv.installedTargets.has(triple) ? 'installed' : 'missing';

	const evaluated = evaluateTargetToolchain(targetId, triple, ['cli', 'gui'], inv);
	const hints: string[] = [];
	if (targetStatus === 'missing') {
		hints.push(`rustup target add ${triple}`);
	}
	hints.push(...evaluated.hints);

	return {
		targetStatus,
		linkerStatus: evaluated.linkerStatus,
		hint: hints.length > 0 ? hints.join(' && ') : null
	};
}

async function printCheckTools(windowsGnu: boolean): Promise<void> {
	const inv = await detectToolInventory();
	console.log('Cross-Compilation Tool Check');
	console.log(`Host: ${process.platform}/${process.arch} (${inv.hostTriple ?? 'unsupported'})`);
	console.log(
		`Tools: rustup=${inv.rustupBin ? 'yes' : 'no'}, cargo-xwin=${inv.cargoXwin ? 'yes' : 'no'}, ` +
			`cargo-zigbuild=${inv.cargoZigbuild ? 'yes' : 'no'}, zig=${inv.zig ? 'yes' : 'no'}, ` +
			`aarch64-linux-gnu-gcc=${inv.aarch64LinuxGcc ? 'yes' : 'no'}, ` +
			`x86_64-w64-mingw32-gcc=${inv.mingw64Gcc ? 'yes' : 'no'}, ` +
			`SDKROOT/OSX_SDK=${inv.appleSdkRoot ?? 'unset'}`
	);
	console.log('');

	const idWidth = 14;
	const tripleWidth = 26;
	const rustWidth = 10;
	console.log(
		`${'Target'.padEnd(idWidth)}  ${'Rust Triple'.padEnd(tripleWidth)}  ${'Rustup'.padEnd(rustWidth)}  Linker / Builder`
	);
	console.log(
		`${'-'.repeat(idWidth)}  ${'-'.repeat(tripleWidth)}  ${'-'.repeat(rustWidth)}  ----------------`
	);

	const hintLines: string[] = [];
	for (const id of ALL_TARGET_IDS) {
		const triple = effectiveTriple(id, windowsGnu && id === 'windows-amd64');
		const info = describePlatformToolStatus(id, windowsGnu && id === 'windows-amd64', inv);
		console.log(
			`${id.padEnd(idWidth)}  ${triple.padEnd(tripleWidth)}  ${info.targetStatus.padEnd(rustWidth)}  ${info.linkerStatus}`
		);
		if (info.hint !== null) {
			hintLines.push(`  ${id}: ${info.hint}`);
		}
	}

	if (hintLines.length > 0) {
		console.log('\nInstall hints for missing targets/linkers:');
		for (const line of hintLines) {
			console.log(line);
		}
	} else {
		console.log('\nAll 6 target toolchains look ready.');
	}
}

function sha256File(filePath: string): string {
	const hash = crypto.createHash('sha256');
	hash.update(fs.readFileSync(filePath));
	return hash.digest('hex');
}

function copyAndChecksumArtifacts(
	targetId: TargetId,
	triple: string,
	profile: BuildProfile,
	only: readonly ComponentId[],
	outDir: string
): void {
	const spec = TARGET_SPECS[targetId];
	const targetOutDir = path.join(outDir, targetId);
	fs.mkdirSync(targetOutDir, { recursive: true });

	const artifacts: Array<{ src: string; name: string }> = [];
	if (only.includes('cli')) {
		const name = `vaelsguard${spec.binExt}`;
		artifacts.push({
			src: path.join(REPO_ROOT, 'target', triple, profile, name),
			name
		});
	}
	if (only.includes('server')) {
		const name = `vaelsguard-server${spec.binExt}`;
		artifacts.push({
			src: path.join(REPO_ROOT, 'target', triple, profile, name),
			name
		});
	}
	if (only.includes('gui')) {
		const name = `vaelsguard-desktop${spec.binExt}`;
		artifacts.push({
			src: path.join(REPO_ROOT, 'desktop', 'target', triple, profile, name),
			name
		});
	}

	const checksumEntries: string[] = [];
	const sorted = [...artifacts].sort((a, b) => a.name.localeCompare(b.name));
	for (const item of sorted) {
		if (!fs.existsSync(item.src)) {
			throw new Error(`Expected compiled binary missing: ${item.src}`);
		}
		const dest = path.join(targetOutDir, item.name);
		fs.copyFileSync(item.src, dest);
		const digest = sha256File(dest);
		checksumEntries.push(`${digest}  ${item.name}`);
	}

	const sumsPath = path.join(targetOutDir, 'SHA256SUMS.txt');
	fs.writeFileSync(sumsPath, `${checksumEntries.join('\n')}\n`, 'utf8');
	console.log(`    packaged -> ${path.relative(REPO_ROOT, targetOutDir) || targetOutDir} (SHA256SUMS.txt)`);
}

export async function main(argv: readonly string[] = process.argv.slice(2)): Promise<void> {
	const opts = parseCrossArgs(argv);
	if (opts.help) {
		printHelp();
		return;
	}

	if (opts.checkTools) {
		await printCheckTools(opts.windowsGnu);
		return;
	}

	assertNotCompilingInStash();

	const inv = await detectToolInventory();
	const plans = opts.targets.map((targetId) => {
		const triple = effectiveTriple(targetId, opts.windowsGnu);
		const plan = resolveBuilderPlan(targetId, triple, opts.only, inv);
		return { targetId, triple, plan };
	});

	const profileArgs: string[] = opts.profile === 'release' ? ['--release'] : [];
	const offlineArgs: string[] = opts.offline ? ['--offline'] : [];
	const results: StepResult[] = [];
	const totalStart = performance.now();

	const resolvedOutDir = opts.outDir !== null ? path.resolve(process.cwd(), opts.outDir) : null;

	for (const { targetId, triple, plan } of plans) {
		console.log(`\n=== Target ${targetId} (${triple}) via ${plan.label} ===`);

		const workspacePackages: string[] = [];
		if (opts.only.includes('cli')) {
			workspacePackages.push('-p', 'vaelsguard');
		}
		if (opts.only.includes('server')) {
			workspacePackages.push('-p', 'vaelsguard-server');
		}

		if (workspacePackages.length > 0) {
			const wsLabel = opts.only.filter((c) => c === 'cli' || c === 'server').join('+');
			results.push(
				await runStep(
					`${targetId} [${wsLabel}]`,
					plan.cmd,
					[
						...plan.prefixArgs,
						'--target',
						triple,
						...profileArgs,
						'--locked',
						...offlineArgs,
						...workspacePackages
					],
					{ env: plan.env }
				)
			);
		}

		if (opts.only.includes('gui')) {
			results.push(
				await runStep(
					`${targetId} [gui]`,
					plan.cmd,
					[
						...plan.prefixArgs,
						'--manifest-path',
						'desktop/Cargo.toml',
						'--target',
						triple,
						...profileArgs,
						'--locked',
						...offlineArgs
					],
					{ env: plan.env }
				)
			);
		}

		if (resolvedOutDir !== null) {
			copyAndChecksumArtifacts(targetId, triple, opts.profile, opts.only, resolvedOutDir);
		}
	}

	printStepSummary('Cross-Compile Summary', results);
	console.log(`\nCompleted ${opts.targets.length} target(s) in ${formatDuration(performance.now() - totalStart)}.`);
}

const isMain =
	process.argv[1] !== undefined &&
	path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isMain) {
	main().catch((err: unknown) => {
		const msg = err instanceof Error ? err.message : String(err);
		console.error(`\nCross-compile failed: ${msg}`);
		process.exit(1);
	});
}
