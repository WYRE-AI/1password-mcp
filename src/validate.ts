import { ArgumentError } from './types.js';

const MAX_SEGMENT = 256;

/**
 * Returns one URL path segment, percent-encoded. Rejects anything that could
 * change which endpoint is hit: non-strings, empty, `.`, `..`, `/` or `\`,
 * percent-encoded separators or dots, and control characters. The URL is
 * also checked against the expected origin and path after it is built
 * (client.ts).
 */
export function pathSegment(value: unknown, key: string): string {
  if (typeof value !== 'string') throw new ArgumentError(`"${key}" is required and must be a string ID.`);
  const s = value.trim();
  if (
    s.length === 0 ||
    s.length > MAX_SEGMENT ||
    s === '.' ||
    s === '..' ||
    /[/\\]/.test(s) ||
    /%(2f|5c|2e)/i.test(s) ||
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u001f\u007f]/.test(s)
  ) {
    throw new ArgumentError(`Invalid "${key}": must be a single ID (1-${MAX_SEGMENT} characters) without ".", "..", "/", or "\\".`);
  }
  return encodeURIComponent(s);
}

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/i;

/** An RFC 3339 date-time with an explicit offset, e.g. 2026-11-01T00:00:00Z. */
export function rfc3339(value: unknown, key: string): string {
  if (typeof value !== 'string' || !RFC3339.test(value.trim())) {
    throw new ArgumentError(`"${key}" must be an RFC 3339 timestamp with a time zone, e.g. 2026-11-01T00:00:00Z.`);
  }
  return value.trim();
}
