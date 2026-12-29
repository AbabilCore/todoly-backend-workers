import { bytesToHex, hexToBytes, timingSafeEqualBytes, utf8ToBytes } from "./crypto";

const PBKDF2_ITERATIONS = 100_000; // Maximum iteration count supported by Cloudflare Workers Web Crypto.
const SALT_LENGTH = 16;
const HASH_LENGTH = 32;
const HASH_PREFIX = "pbkdf2-sha256";

// Precomputed PBKDF2-HMAC-SHA256 hash with the same parameters. Used for unknown
// or disabled users so failed logins take roughly the same time either way.
const DUMMY_PASSWORD_HASH =
	"$pbkdf2-sha256$i=100000$5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a$5d1580b5ede345b8fd8c5a20f98d9e230a5e4ed2e06282617cbe2a439c2234a0";

function encodeHash(salt: Uint8Array, hash: Uint8Array, iterations: number): string {
	return `$${HASH_PREFIX}$i=${iterations}$${bytesToHex(salt)}$${bytesToHex(hash)}`;
}

interface ParsedHash {
	salt: Uint8Array;
	hash: Uint8Array;
	iterations: number;
}

function parseHash(encoded: string): ParsedHash | null {
	const parts = encoded.split("$");
	// Leading empty element because of the $ prefix.
	if (parts.length !== 5 || parts[0] !== "" || parts[1] !== HASH_PREFIX) {
		return null;
	}
	const iterationsPart = parts[2];
	const saltHex = parts[3];
	const hashHex = parts[4];
	const iterMatch = /^i=(\d+)$/.exec(iterationsPart);
	if (!iterMatch) {
		return null;
	}
	const iterations = Number(iterMatch[1]);
	if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > PBKDF2_ITERATIONS) {
		return null;
	}
	if (!/^[0-9a-f]+$/.test(saltHex) || !/^[0-9a-f]+$/.test(hashHex)) {
		return null;
	}
	if (saltHex.length < 16 || hashHex.length < 32 || saltHex.length % 2 || hashHex.length % 2) {
		return null;
	}
	try {
		const salt = hexToBytes(saltHex);
		const hash = hexToBytes(hashHex);
		return { salt, hash, iterations };
	} catch {
		return null;
	}
}

async function derive(
	password: string,
	salt: Uint8Array,
	iterations: number,
	hashBytes: number,
): Promise<Uint8Array> {
	const passwordKey = await crypto.subtle.importKey(
		"raw",
		new Uint8Array(utf8ToBytes(password)),
		"PBKDF2",
		false,
		["deriveBits"],
	);
	const bits = await crypto.subtle.deriveBits(
		{
			name: "PBKDF2",
			hash: "SHA-256",
			salt: new Uint8Array(salt),
			iterations,
		},
		passwordKey,
		hashBytes * 8,
	);
	return new Uint8Array(bits);
}

export async function hashPassword(password: string): Promise<string> {
	const salt = new Uint8Array(SALT_LENGTH);
	crypto.getRandomValues(salt);
	const hash = await derive(password, salt, PBKDF2_ITERATIONS, HASH_LENGTH);
	return encodeHash(salt, hash, PBKDF2_ITERATIONS);
}

export async function verifyPassword(password: string, encodedHash: string): Promise<boolean> {
	const parsed = parseHash(encodedHash);
	if (!parsed) {
		return false;
	}
	try {
		const derived = await derive(password, parsed.salt, parsed.iterations, parsed.hash.length);
		return timingSafeEqualBytes(derived, parsed.hash);
	} catch {
		return false;
	}
}

// Always returns false, but performs the same PBKDF2 work as a real verify.
export async function verifyDummyPassword(password: string): Promise<false> {
	await verifyPassword(password, DUMMY_PASSWORD_HASH);
	return false;
}
