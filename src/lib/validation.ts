export const HEX32_RE = /^[0-9a-f]{32}$/;
export const USERNAME_RE = /^[a-z0-9._-]{1,64}$/;

export const MAX_BODY_BYTES = 5 * 1024 * 1024;
export const MAX_CHANGES = 500;
export const MAX_PAYLOAD_BYTES = 1_500_000;
export const MAX_PULL_LIMIT = 1000;
export const DEFAULT_PULL_LIMIT = 500;

export type EntityType = "ListGroup" | "List" | "Task";
export type Operation = "upsert" | "delete";

export type JsonPrimitive = string | number | boolean | null;
export type JsonValue = JsonPrimitive | JsonObject | Array<JsonValue>;
export interface JsonObject {
	[key: string]: JsonValue;
}

export function isPlainObject(value: unknown): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isValidHex32(value: unknown): value is string {
	return typeof value === "string" && HEX32_RE.test(value);
}

export function normalizeUsername(value: unknown): string | null {
	if (typeof value !== "string") {
		return null;
	}
	const normalized = value.toLowerCase();
	return USERNAME_RE.test(normalized) ? normalized : null;
}

export function isValidPasswordString(value: unknown): value is string {
	return typeof value === "string" && value.length >= 8 && value.length <= 256;
}

interface ParsedTimestampParts {
	year: number;
	month: number;
	day: number;
	hour: number;
	minute: number;
	second: number;
	fraction: string;
}

function daysInMonth(year: number, month: number): number {
	if (month === 2) {
		const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
		return leap ? 29 : 28;
	}
	if (month === 4 || month === 6 || month === 9 || month === 11) {
		return 30;
	}
	return 31;
}

function validCalendarParts(parts: ParsedTimestampParts): boolean {
	if (parts.month < 1 || parts.month > 12) {
		return false;
	}
	if (parts.day < 1 || parts.day > daysInMonth(parts.year, parts.month)) {
		return false;
	}
	if (parts.hour > 23 || parts.minute > 59 || parts.second > 59) {
		return false;
	}
	return true;
}

// UTC instants: ISO-8601 with Z (or numeric UTC offset), up to 7 fractional
// digits. Returns a fixed-width canonical UTC string suitable for lexical
// chronological comparison, or null if invalid/outside the allowed years.
export function normalizeUtcTimestamp(value: unknown): string | null {
	if (typeof value !== "string") {
		return null;
	}
	const match =
		/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,7}))?(Z|[+-]\d{2}:\d{2})$/.exec(
			value,
		);
	if (!match) {
		return null;
	}

	const year = Number(match[1]);
	const month = Number(match[2]);
	const day = Number(match[3]);
	const hour = Number(match[4]);
	const minute = Number(match[5]);
	const second = Number(match[6]);
	const fraction = (match[7] ?? "").padEnd(7, "0");
	const zone = match[8];

	if (year < 2000 || year > 2100) {
		return null;
	}
	if (!validCalendarParts({ year, month, day, hour, minute, second, fraction })) {
		return null;
	}

	let offsetMinutes = 0;
	if (zone !== "Z") {
		const sign = zone[0] === "+" ? 1 : -1;
		const offsetHour = Number(zone.slice(1, 3));
		const offsetMinute = Number(zone.slice(4, 6));
		if (offsetHour > 23 || offsetMinute > 59) {
			return null;
		}
		offsetMinutes = sign * (offsetHour * 60 + offsetMinute);
	}

	const baseMs = Date.UTC(year, month - 1, day, hour, minute, second) - offsetMinutes * 60_000;
	if (!Number.isFinite(baseMs)) {
		return null;
	}
	const normalized = new Date(baseMs);
	if (Number.isNaN(normalized.getTime())) {
		return null;
	}

	const outYear = normalized.getUTCFullYear();
	if (outYear < 2000 || outYear > 2100) {
		return null;
	}
	return formatUtcTimestamp(normalized, fraction);
}

function formatUtcTimestamp(date: Date, fraction7: string): string {
	const y = String(date.getUTCFullYear()).padStart(4, "0");
	const mo = String(date.getUTCMonth() + 1).padStart(2, "0");
	const d = String(date.getUTCDate()).padStart(2, "0");
	const h = String(date.getUTCHours()).padStart(2, "0");
	const mi = String(date.getUTCMinutes()).padStart(2, "0");
	const s = String(date.getUTCSeconds()).padStart(2, "0");
	return `${y}-${mo}-${d}T${h}:${mi}:${s}.${fraction7}Z`;
}

export function nowUtcCanonical(date: Date = new Date()): string {
	const iso = date.toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
	const [whole, fracWithZ] = iso.split(".");
	const frac3 = fracWithZ.slice(0, 3);
	return `${whole}.${frac3}0000Z`;
}

export function nowUtcSeconds(date: Date = new Date()): string {
	return date.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function utcSecondsToIso(seconds: number): string {
	return new Date(seconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}
