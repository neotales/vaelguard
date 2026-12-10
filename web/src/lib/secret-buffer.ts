/**
 * Ephemeral in-memory secret buffer and clipboard/auto-wipe utilities.
 *
 * Sensitive bytes are held in mutable `Uint8Array` instances so they can be
 * explicitly zeroed with `.wipe()` (`fill(0)`) on hide, navigation, sign-out,
 * or auto-wipe timeout. Secrets, API keys, and KEKs are NEVER written to
 * `localStorage` or `sessionStorage`.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: false });

/** Default auto-hide and wipe timeout for revealed secrets (30 seconds). */
export const DEFAULT_REVEAL_WIPE_MS = 30_000;

/**
 * Decode a standard base64 string into a fresh mutable `Uint8Array`.
 */
export function decodeBase64ToBytes(b64: string): Uint8Array {
	const cleaned = b64.trim();
	const binary = atob(cleaned);
	const out = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		out[i] = binary.charCodeAt(i);
	}
	return out;
}

/**
 * Encode bytes into standard base64 without overflowing the JS call stack.
 */
export function encodeBytesToBase64(bytes: Uint8Array): string {
	const chunkSize = 0x8000;
	let binary = '';
	for (let i = 0; i < bytes.length; i += chunkSize) {
		const chunk = bytes.subarray(i, i + chunkSize);
		binary += String.fromCharCode(...chunk);
	}
	return btoa(binary);
}

/**
 * Encode a UTF-8 string into standard base64.
 */
export function encodeUtf8ToBase64(text: string): string {
	return encodeBytesToBase64(textEncoder.encode(text));
}

/**
 * Convert a 64-character hex string into standard base64 bytes, or `null` if invalid.
 */
export function hexToBase64(hex: string): string | null {
	const clean = hex.trim().toLowerCase();
	if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
		return null;
	}
	const bytes = new Uint8Array(clean.length / 2);
	for (let i = 0; i < bytes.length; i++) {
		bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
	}
	const b64 = encodeBytesToBase64(bytes);
	bytes.fill(0);
	return b64;
}

/**
 * Mutable sensitive-byte container with explicit zeroization (`fill(0)`).
 */
export class SecretBuffer {
	#bytes: Uint8Array | null;
	#wiped = false;

	private constructor(bytes: Uint8Array) {
		this.#bytes = bytes;
	}

	/** Wrap a copy of `bytes` in a wipeable `SecretBuffer`. */
	static fromBytes(bytes: Uint8Array): SecretBuffer {
		return new SecretBuffer(new Uint8Array(bytes));
	}

	/** Encode a UTF-8 string into a mutable `SecretBuffer`. */
	static fromUtf8(text: string): SecretBuffer {
		return new SecretBuffer(textEncoder.encode(text));
	}

	/** Decode a base64 payload into a mutable `SecretBuffer`. */
	static fromBase64(b64: string): SecretBuffer {
		return new SecretBuffer(decodeBase64ToBytes(b64));
	}

	/** Whether `.wipe()` has already zeroed and released the underlying buffer. */
	get isWiped(): boolean {
		return this.#wiped;
	}

	/** Current byte length (`0` once wiped). */
	get length(): number {
		return this.#bytes?.length ?? 0;
	}

	/** Keep accidental stringification (including logs) from revealing contents. */
	toString(): string {
		return '[SecretBuffer]';
	}

	/** Borrow the underlying mutable bytes, throwing if already wiped. */
	asBytes(): Uint8Array {
		if (this.#wiped || this.#bytes === null) {
			throw new Error('SecretBuffer has been wiped.');
		}
		return this.#bytes;
	}

	/** Decode bytes as UTF-8 on demand. */
	toUtf8(): string {
		return textDecoder.decode(this.asBytes());
	}

	/** Encode bytes as standard base64 on demand. */
	toBase64(): string {
		return encodeBytesToBase64(this.asBytes());
	}

	/** Encode bytes as lowercase hex on demand. */
	toHex(): string {
		const bytes = this.asBytes();
		let hex = '';
		for (const byte of bytes) {
			hex += byte.toString(16).padStart(2, '0');
		}
		return hex;
	}

	/** Overwrite all bytes with `0` and release the buffer reference. */
	wipe(): void {
		if (this.#bytes !== null) {
			this.#bytes.fill(0);
			this.#bytes = null;
		}
		this.#wiped = true;
	}
}

/**
 * Wipe every non-null `SecretBuffer` in an iterable collection.
 */
export function wipeBuffers(buffers: Iterable<SecretBuffer | null | undefined>): void {
	for (const buf of buffers) {
		buf?.wipe();
	}
}

/**
 * Copy a secret value (`SecretBuffer` or string) to the system clipboard.
 */
export async function copySecretToClipboard(source: SecretBuffer | string): Promise<boolean> {
	if (typeof navigator === 'undefined' || !navigator.clipboard?.writeText) {
		return false;
	}
	try {
		const value = typeof source === 'string' ? source : source.toUtf8();
		await navigator.clipboard.writeText(value);
		return true;
	} catch {
		return false;
	}
}

export type AutoWipeController = {
	start: () => void;
	cancel: () => void;
};

/**
 * Manage a countdown + auto-wipe timer (defaults to 30 seconds).
 */
export function createAutoWipeTimer(
	durationMs: number,
	onTick: (remainingSeconds: number) => void,
	onExpire: () => void
): AutoWipeController {
	let expireTimeout: ReturnType<typeof setTimeout> | null = null;
	let tickInterval: ReturnType<typeof setInterval> | null = null;
	let deadline = 0;

	function cancel() {
		if (expireTimeout !== null) {
			clearTimeout(expireTimeout);
			expireTimeout = null;
		}
		if (tickInterval !== null) {
			clearInterval(tickInterval);
			tickInterval = null;
		}
	}

	function start() {
		cancel();
		deadline = Date.now() + durationMs;
		onTick(Math.ceil(durationMs / 1000));

		tickInterval = setInterval(() => {
			const remainingMs = Math.max(0, deadline - Date.now());
			onTick(Math.ceil(remainingMs / 1000));
		}, 1000);

		expireTimeout = setTimeout(() => {
			cancel();
			onTick(0);
			onExpire();
		}, durationMs);
	}

	return { start, cancel };
}

export type ParsedSshPublicKey = {
	alg: 'ed25519' | 'ecdsa_nist_p256' | 'rsa';
	algorithmLabel: string;
	pubBlobBase64: string;
	comment: string;
};

/**
 * Parse an OpenSSH public key line (`<type> <base64> [comment]`) into fields
 * compatible with `KeyFormatDto::SshParsed`.
 */
export function parseOpenSshPublicKeyLine(line: string): ParsedSshPublicKey | null {
	const trimmed = line.trim();
	if (trimmed === '') return null;
	const parts = trimmed.split(/\s+/);
	if (parts.length < 2) return null;

	const keyType = parts[0];
	const pubBlobBase64 = parts[1];
	const comment = parts.slice(2).join(' ');

	let alg: ParsedSshPublicKey['alg'];
	if (keyType === 'ssh-ed25519') {
		alg = 'ed25519';
	} else if (keyType === 'ecdsa-sha2-nistp256') {
		alg = 'ecdsa_nist_p256';
	} else if (keyType === 'ssh-rsa') {
		alg = 'rsa';
	} else {
		return null;
	}

	try {
		const decoded = decodeBase64ToBytes(pubBlobBase64);
		if (decoded.length === 0) return null;
		return {
			alg,
			algorithmLabel: keyType,
			pubBlobBase64,
			comment
		};
	} catch {
		return null;
	}
}
