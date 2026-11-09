/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * 1Password responses legitimately carry `cursor`, `next_page_token`, and
 * many `*_uuid` fields the caller needs, so key-name redaction is limited to
 * exact credential names. The credentials in use are caught by exact match,
 * and bearer/basic headers and JWT-shaped strings (the Events token format)
 * by shape.
 */

export const REDACTED = '[REDACTED]';

/** Normalized (lower-case, no `_`/`-`) key names whose string values are credentials. */
const SENSITIVE_KEYS = new Set([
  'authorization',
  'accesstoken',
  'bearertoken',
  'clientsecret',
  'password',
  'secret',
  'apikey',
  'eventstoken',
  'xonepasswordeventstoken',
  'xonepasswordclientsecret',
]);

function isSensitiveKey(key: string): boolean {
  return SENSITIVE_KEYS.has(key.toLowerCase().replace(/[_-]/g, ''));
}

/** Recursively replaces string values under credential-named keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveKey(key) && typeof v === 'string' && v.length > 0 ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped strings (the Events token format): three consecutive
 * dot-separated segments of [A-Za-z0-9_-], each at least 8 characters, the
 * first counted from an "eyJ". No word boundary is needed, so a token glued
 * to other text still matches; the text before its "eyJ" is kept.
 *
 * A token glued straight onto the previous one starts inside that one's
 * signature segment, so after a match the walk resumes at the match's last
 * segment, not after it, and an overlapping match just extends the redaction.
 *
 * One forward pass, O(n): each maximal run of [A-Za-z0-9_.-] is scanned once
 * to record its segment bounds, then its segments are walked by index (each
 * searched for "eyJ" at most once, only within itself). The regex this
 * replaces, eyJ[...]{8,}\.[...]{8,}\.[...]{8,}, retried from every "eyJ" of a
 * long run and was quadratic on text such as "eyJ" repeated.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    const starts: number[] = [];
    const ends: number[] = [];
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);
    for (let k = 0; k + 2 < starts.length; ) {
      const at = findEyJ(text, starts[k], ends[k]);
      if (at >= 0 && ends[k] - at >= 11 && ends[k + 1] - starts[k + 1] >= 8 && ends[k + 2] - starts[k + 2] >= 8) {
        if (at >= copied) out.push(text.slice(copied, at), REDACTED);
        copied = ends[k + 2];
        k += 2;
      } else {
        k++;
      }
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

// Linear: each has one unbounded run over a class disjoint from what follows it.
const TEXT_PATTERNS: RegExp[] = [/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, /\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}/g];

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return redactJwts(out);
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with limit/max_page_size or a shorter time range.]`;
}

/** Fields the caller needs to page on: Events API `cursor`/`has_more`, Users API `next_page_token`. */
const PAGING_KEYS = ['cursor', 'has_more', 'next_page_token'];

/** The same object with its paging fields first, so a text cut at the end can never drop them. */
function pagingFirst(value: unknown): unknown {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  const record = value as Record<string, unknown>;
  const front = PAGING_KEYS.filter((k) => k in record).map((k) => [k, record[k]]);
  return { ...Object.fromEntries(front), ...record };
}

/**
 * Serializes, redacts, then truncates. The single exit path for tool output.
 * Length is measured on the redacted text; output that is cut is
 * re-serialized with the paging fields first, so the caller can still page.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  const redact = (text: string) => redactText(text, knownSecrets);
  if (typeof value === 'string') return truncate(redact(value), maxChars);
  const redacted = redactValue(value);
  const text = redact(JSON.stringify(redacted) ?? 'null');
  if (text.length <= maxChars) return text;
  return truncate(redact(JSON.stringify(pagingFirst(redacted))), maxChars);
}
