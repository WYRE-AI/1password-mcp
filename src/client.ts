/**
 * The only path to 1Password. Hosts are compile-time constants picked by
 * region (regions.ts), never tenant-supplied, so there is no base-URL,
 * host-allowlist, or DNS-pinning layer; what remains is the request contract:
 * - fixed headers, redirect: "manual" and every 3xx is an error;
 * - the URL is built from an already-encoded path and checked to stay on a
 *   known 1Password origin at exactly that path;
 * - response bodies are bounded while streaming;
 * - vendor errors keep HTTP status, error code, message, and request id.
 *
 * Events API: GET introspect, plus three POST feeds that only read (the
 * body is a query cursor). Users API: a client_credentials token is minted
 * per call and refused unless its scope is exactly users.view, then one GET.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { eventsAuth, usersAuth } from './auth.js';
import { ENV, isGatewayMode, maxUpstreamBytes, requestTimeoutMs } from './config.js';
import { redactText } from './redact.js';
import { ALLOWED_ORIGINS } from './regions.js';
import { ArgumentError, CredentialError, OnePasswordApiError, type OnePasswordCredentials } from './types.js';
import { VERSION } from './version.js';

const USER_AGENT = `1password-mcp/${VERSION}`;
const USERS_READ_SCOPE = 'users.view';

const credentialStore = new AsyncLocalStorage<OnePasswordCredentials>();
const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with per-request credentials (gateway mode: from the X-OnePassword-* headers). */
export function runWithCredentials<T>(creds: OnePasswordCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** Secrets of the per-request (gateway) credentials in scope. Used by the logger to redact them exactly. */
export function scopedSecrets(): string[] {
  const c = credentialStore.getStore();
  return secretsOf(c);
}

/** Secrets of the env-mode credentials. Used by the logger to redact them exactly. */
export function envSecrets(): string[] {
  return [process.env[ENV.eventsToken], process.env[ENV.clientSecret]].map((s) => s?.trim()).filter((s): s is string => !!s);
}

export function secretsOf(c: OnePasswordCredentials | undefined): string[] {
  return [c?.eventsToken, c?.clientSecret].map((s) => s?.trim()).filter((s): s is string => !!s);
}

/** Per-request credentials if in scope; otherwise ONEPASSWORD_*, except in gateway mode, which never reads env. */
export function resolveCredentials(): OnePasswordCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError(
      'No 1Password credentials on this request. Gateway mode requires the X-OnePassword-Region header plus X-OnePassword-Events-Token and/or the X-OnePassword-Client-Id, X-OnePassword-Client-Secret and X-OnePassword-Account-Id headers.',
    );
  }
  return credentialsFrom(process.env);
}

/** Reads ONEPASSWORD_* from an environment; blank values count as absent. */
export function credentialsFrom(env: NodeJS.ProcessEnv): OnePasswordCredentials {
  const read = (name: string) => env[name]?.trim() || undefined;
  const creds: OnePasswordCredentials = { region: read(ENV.region) ?? '' };
  const optional = { eventsToken: ENV.eventsToken, clientId: ENV.clientId, clientSecret: ENV.clientSecret, accountId: ENV.accountId } as const;
  for (const [field, name] of Object.entries(optional)) {
    const value = read(name);
    if (value) creds[field as keyof typeof optional] = value;
  }
  return creds;
}

/** Runs fn with the MCP request's cancellation signal, so upstream calls abort when the client cancels or disconnects. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

export type QueryValue = string | number;

/** Builds a URL on a known 1Password origin and refuses it unless it lands on exactly `path`. */
export function buildUrl(origin: string, path: string, query: Record<string, QueryValue | undefined> = {}): URL {
  if (!ALLOWED_ORIGINS.has(origin)) throw new ArgumentError('Refusing to call a host outside the 1Password API.');
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined) params.append(key, String(value));
  }
  const qs = params.toString();
  const url = new URL(`${path}${qs ? `?${qs}` : ''}`, origin);
  if (url.origin !== origin || url.pathname !== path) {
    throw new ArgumentError('Refusing to call a path outside the 1Password API.');
  }
  return url;
}

type Api = 'Events' | 'Users';

interface UpstreamRequest {
  api: Api;
  url: URL;
  method: 'GET' | 'POST';
  headers: Record<string, string>;
  body?: string;
  /** Exact values to redact from any error text built from the vendor response. */
  secrets: readonly string[];
}

async function send(req: UpstreamRequest): Promise<unknown> {
  const what = `${req.method} ${req.url.pathname}`;
  let res: Response;
  try {
    res = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body, redirect: 'manual', signal: requestSignal() });
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new OnePasswordApiError(
      aborted ? `The 1Password ${req.api} API request timed out or was cancelled.` : `Could not reach the 1Password ${req.api} API (network error).`,
    );
  }

  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    await res.body?.cancel().catch(() => undefined);
    throw new OnePasswordApiError(`1Password ${req.api} API answered ${what} with a redirect (HTTP ${res.status}); refusing to follow it.`, res.status);
  }
  if (!res.ok) throw await vendorError(res, req.api, req.secrets);

  const text = await readBoundedText(res, maxUpstreamBytes());
  if (!text) return null;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new OnePasswordApiError(`1Password ${req.api} API returned a non-JSON body for ${what}.`, res.status);
  }
}

/** Events API call. POST bodies are query cursors; nothing here changes account state. */
export async function eventsCall(creds: OnePasswordCredentials, method: 'GET' | 'POST', path: string, body?: Record<string, unknown>): Promise<unknown> {
  const { hosts, token } = eventsAuth(creds);
  const headers: Record<string, string> = { authorization: `Bearer ${token}`, accept: 'application/json', 'user-agent': USER_AGENT };
  if (body !== undefined) headers['content-type'] = 'application/json';
  return send({
    api: 'Events',
    url: buildUrl(hosts.events, path),
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    secrets: [token],
  });
}

/**
 * Users API GET of `/v1/accounts/{account}{suffix}`. `suffix` must already be
 * validated and encoded. The account always comes from the credential.
 */
export async function usersGet(creds: OnePasswordCredentials, suffix: string, query: Record<string, QueryValue | undefined> = {}): Promise<unknown> {
  const auth = usersAuth(creds);
  const url = buildUrl(auth.hosts.api, `/v1/accounts/${auth.accountSegment}${suffix}`, query);
  const accessToken = await mintReadOnlyToken(auth.hosts.api, auth.clientId, auth.clientSecret);
  return send({
    api: 'Users',
    url,
    method: 'GET',
    headers: { authorization: `Bearer ${accessToken}`, accept: 'application/json', 'user-agent': USER_AGENT },
    secrets: [auth.clientSecret, accessToken],
  });
}

/**
 * client_credentials token for the Users API. Scopes are fixed when the
 * OAuth application is created, so a token is accepted only when its scope
 * is exactly users.view: an application that can also suspend or reactivate
 * users is refused outright.
 */
async function mintReadOnlyToken(apiOrigin: string, clientId: string, clientSecret: string): Promise<string> {
  const body = (await send({
    api: 'Users',
    url: buildUrl(apiOrigin, '/v1/oauth/token'),
    method: 'POST',
    headers: {
      authorization: `Basic ${Buffer.from(`${clientId}:${clientSecret}`).toString('base64')}`,
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
      'user-agent': USER_AGENT,
    },
    body: 'grant_type=client_credentials',
    secrets: [clientSecret],
  })) as { access_token?: unknown; scope?: unknown } | null;

  const accessToken = body?.access_token;
  if (typeof accessToken !== 'string' || !/^[\x21-\x7e]+$/.test(accessToken)) {
    throw new OnePasswordApiError('The 1Password token endpoint did not return a usable access_token.');
  }
  const scopes = typeof body?.scope === 'string' ? body.scope.split(/\s+/).filter(Boolean) : [];
  if (!scopes.includes(USERS_READ_SCOPE) || scopes.some((s) => s !== USERS_READ_SCOPE)) {
    throw new CredentialError(
      `Refusing to use this 1Password OAuth client: this server is read-only and only accepts an application whose scope is exactly ${USERS_READ_SCOPE} (granted: ${redactText(scopes.join(' '), [accessToken, clientSecret]) || 'none'}). Create a Users API application with only "View users"; scopes cannot be changed after creation.`,
    );
  }
  return accessToken;
}

const MAX_VENDOR_MESSAGE = 1000;

/**
 * Error bodies differ per API: Events `{status, message}`, Users
 * `{code, message}`, OAuth `{error, error_description}`. 1Password documents
 * no request-id header; X-Request-Id is surfaced when present.
 */
async function vendorError(res: Response, api: Api, secrets: readonly string[]): Promise<OnePasswordApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  let code: string | undefined;
  let message: string | undefined;
  try {
    const parsed = JSON.parse(body) as Record<string, unknown>;
    const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : undefined);
    code = str(parsed.code) ?? str(parsed.error);
    message = str(parsed.message) ?? str(parsed.error_description);
  } catch {
    message = body.trim() || undefined;
  }
  const requestId = res.headers.get('x-request-id')?.trim() || undefined;

  const status = res.status;
  const hint =
    status === 400
      ? ': bad request (check the parameters)'
      : status === 401
        ? ': the credential is invalid, expired, or revoked'
        : status === 403
          ? ': the credential lacks permission for this endpoint (Events token features, Users API scope, or account)'
          : status === 404
            ? ': resource not found'
            : status === 429
              ? ': rate limited'
              : '';
  const retryAfter = status === 429 ? Number.parseInt(res.headers.get('retry-after') ?? '', 10) : Number.NaN;
  const parts = [
    `1Password ${api} API error (HTTP ${status}${code ? ` ${code}` : ''})${hint}.`,
    message ? message.slice(0, MAX_VENDOR_MESSAGE) : undefined,
    Number.isFinite(retryAfter) ? `Retry after ${retryAfter}s.` : undefined,
    requestId ? `(request_id: ${requestId})` : undefined,
  ];
  return new OnePasswordApiError(redactText(parts.filter(Boolean).join(' '), secrets), status, requestId);
}

/** Reads a response body as text, cancelling the stream as soon as it exceeds maxBytes. */
async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () =>
    new OnePasswordApiError(`1Password API response exceeded ${maxBytes} bytes; narrow the query with limit/max_page_size or a shorter time range.`);
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
