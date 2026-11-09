import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials, runWithCredentials } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { createServer } from '../server.js';
import { getDefaultToolset } from '../tools/index.js';
import { logger } from '../utils/logger.js';
import { VERSION } from '../version.js';
import {
  ACCOUNT_ID,
  always,
  apiRoute,
  basicAuth,
  clearEnvCredentials,
  FAKE_ACCESS_TOKEN,
  FAKE_CLIENT_ID,
  FAKE_CLIENT_SECRET,
  FAKE_ENV_CLIENT_SECRET,
  FAKE_ENV_EVENTS_TOKEN,
  FAKE_EVENTS_TOKEN,
  FULL_CREDS,
  jsonResponse,
  mockOnePassword,
  setEnvCredentials,
  textOf,
  tokenRoute,
  USER_ID,
} from './helpers.js';

const INTROSPECT = '1password_events_introspect';
const AUDIT = '1password_audit_events_list';
const USERS_LIST = '1password_users_list';
const USERS_GET = '1password_users_get';

let logSpy: ReturnType<typeof vi.spyOn>;
const logged = () => logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');

beforeEach(() => {
  setEnvCredentials();
  process.env.LOG_LEVEL = 'debug';
  logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  logSpy.mockRestore();
  resetGatewayLock();
  clearEnvCredentials();
  delete process.env.AUTH_MODE;
  process.env.LOG_LEVEL = 'error';
});

describe('upstream request headers', () => {
  it('Events GET sends exactly Authorization: Bearer, accept and user-agent, with redirect: manual', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ uuid: 'U1', features: ['auditevents'], account_uuid: ACCOUNT_ID }))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(calls[0].method).toBe('GET');
    expect(calls[0].url.href).toBe('https://events.1password.com/api/v2/auth/introspect');
    expect(calls[0].headers).toEqual({
      authorization: `Bearer ${FAKE_EVENTS_TOKEN}`,
      accept: 'application/json',
      'user-agent': `1password-mcp/${VERSION}`,
    });
    expect(calls[0].redirect).toBe('manual');
    expect(calls[0].body).toBeUndefined();
  });

  it('Events POST adds Content-Type: application/json and nothing else', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ cursor: 'c1', has_more: false, items: [] }))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls[0].method).toBe('POST');
    expect(calls[0].headers).toEqual({
      authorization: `Bearer ${FAKE_EVENTS_TOKEN}`,
      accept: 'application/json',
      'content-type': 'application/json',
      'user-agent': `1password-mcp/${VERSION}`,
    });
    expect(calls[0].redirect).toBe('manual');
  });

  it('Users API: mints a token with HTTP Basic + form body, then GETs with that bearer token', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({ results: [] }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(2);

    const [token, get] = calls;
    expect(token.method).toBe('POST');
    expect(token.url.href).toBe('https://api.1password.com/v1/oauth/token');
    expect(token.headers).toEqual({
      authorization: basicAuth(),
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
      'user-agent': `1password-mcp/${VERSION}`,
    });
    expect(token.body).toBe('grant_type=client_credentials');
    expect(token.redirect).toBe('manual');

    expect(get.method).toBe('GET');
    expect(get.url.href).toBe(`https://api.1password.com/v1/accounts/${ACCOUNT_ID}/users`);
    expect(get.headers).toEqual({
      authorization: `Bearer ${FAKE_ACCESS_TOKEN}`,
      accept: 'application/json',
      'user-agent': `1password-mcp/${VERSION}`,
    });
    expect(get.redirect).toBe('manual');
  });

  it('Events token is never sent to the Users API, and client credentials never reach the Events API', async () => {
    const { calls } = mockOnePassword([tokenRoute(), always(() => jsonResponse({ results: [], cursor: 'c', has_more: false, items: [] }))]);
    const ts = getDefaultToolset();
    await ts.dispatch(INTROSPECT, {});
    await ts.dispatch(USERS_LIST, {});
    for (const c of calls) {
      const sent = JSON.stringify(c.headers) + (c.body ?? '');
      if (c.url.hostname.startsWith('events.')) {
        expect(sent).not.toContain(FAKE_CLIENT_SECRET);
        expect(sent).not.toContain(Buffer.from(`${FAKE_CLIENT_ID}:${FAKE_CLIENT_SECRET}`).toString('base64'));
      } else {
        expect(sent).not.toContain(FAKE_EVENTS_TOKEN);
      }
    }
  });
});

describe('regions (fixed hosts only)', () => {
  it.each([
    ['us', 'events.1password.com', 'api.1password.com'],
    ['ent', 'events.ent.1password.com', 'api.ent.1password.com'],
    ['ca', 'events.1password.ca', 'api.1password.ca'],
    ['eu', 'events.1password.eu', 'api.1password.eu'],
    [' EU ', 'events.1password.eu', 'api.1password.eu'],
  ])('region %j routes Events to %s and Users to %s', async (region, eventsHost, apiHost) => {
    setEnvCredentials({ ONEPASSWORD_REGION: region });
    const { calls } = mockOnePassword([tokenRoute(), always(() => jsonResponse({ results: [], features: [] }))]);
    const ts = getDefaultToolset();
    await ts.dispatch(INTROSPECT, {});
    await ts.dispatch(USERS_LIST, {});
    expect(calls.map((c) => `${c.url.protocol}//${c.url.host}`)).toEqual([`https://${eventsHost}`, `https://${apiHost}`, `https://${apiHost}`]);
  });

  it.each(['', 'us-east-1', 'evil.example.net', 'https://events.1password.com', 'com'])('rejects region %j without any request', async (region) => {
    setEnvCredentials({ ONEPASSWORD_REGION: region });
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/region/i);
    expect(textOf(res)).toMatch(/us, ent, ca, eu/);
    expect(calls).toHaveLength(0);
  });
});

describe('credential checks before any request', () => {
  it('an Events tool without an Events token names the missing credential', async () => {
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: undefined });
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/Events token/);
    expect(textOf(res)).toMatch(/ONEPASSWORD_EVENTS_TOKEN|X-OnePassword-Events-Token/);
    expect(calls).toHaveLength(0);
  });

  it.each(['ONEPASSWORD_CLIENT_ID', 'ONEPASSWORD_CLIENT_SECRET', 'ONEPASSWORD_ACCOUNT_ID'])('a Users tool without %s refuses before any request', async (missing) => {
    setEnvCredentials({ [missing]: undefined });
    const { calls } = mockOnePassword([tokenRoute(), always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/Users API/);
    expect(calls).toHaveLength(0);
  });

  it('rejects a token containing header-injection characters', async () => {
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: 'abc\r\nX-Injected: 1' });
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain('X-Injected');
    expect(calls).toHaveLength(0);
  });

  it('rejects a client ID containing ":" (it would corrupt the Basic credential)', async () => {
    setEnvCredentials({ ONEPASSWORD_CLIENT_ID: 'id:with-colon' });
    const { calls } = mockOnePassword([tokenRoute()]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });
});

describe('Users API token scope (read-only enforcement)', () => {
  it.each([
    'users.view users.suspend',
    'users.view users.reactivate',
    'users.view users.suspend users.reactivate',
    'users.suspend',
    'users.view users.something_new',
  ])('refuses a token with scope %j and never calls the Users endpoint', async (scope) => {
    const { calls } = mockOnePassword([tokenRoute(scope), apiRoute(() => jsonResponse({ results: [] }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/users\.view/);
    expect(textOf(res)).toMatch(/read-only|only/i);
    expect(textOf(res)).not.toContain(FAKE_ACCESS_TOKEN);
    expect(calls.map((c) => c.url.pathname)).toEqual(['/v1/oauth/token']);
  });

  it.each([undefined, '', 'users.read'])('refuses a token whose scope (%j) does not include users.view', async (scope) => {
    const { calls } = mockOnePassword([tokenRoute(scope), apiRoute(() => jsonResponse({ results: [] }))]);
    const res = await getDefaultToolset().dispatch(USERS_GET, { user_id: USER_ID });
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it('accepts exactly users.view', async () => {
    const { calls } = mockOnePassword([tokenRoute('users.view'), apiRoute(() => jsonResponse({ id: USER_ID }))]);
    const res = await getDefaultToolset().dispatch(USERS_GET, { user_id: USER_ID });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(2);
  });

  it('refuses a token response without an access_token', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ token_type: 'Bearer', scope: 'users.view' }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(1);
  });

  it('maps a token endpoint 401 to a clear client-credentials error', async () => {
    mockOnePassword([always(() => jsonResponse({ error: 'invalid_client' }, 401))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 401/);
    expect(textOf(res)).toMatch(/invalid_client/);
    expect(textOf(res)).not.toContain(FAKE_CLIENT_SECRET);
  });
});

describe('redirects', () => {
  it.each([301, 302, 303, 307, 308])('Events API: refuses HTTP %i and never follows Location', async (status) => {
    const { calls } = mockOnePassword([always(() => new Response(null, { status, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(new RegExp(`redirect.*HTTP ${status}`, 'i'));
    expect(calls).toHaveLength(1);
    expect(calls[0].url.hostname).toBe('events.1password.com');
  });

  it('Users API: a redirect on the token endpoint is refused before any credential is re-sent', async () => {
    const { calls } = mockOnePassword([always(() => new Response(null, { status: 307, headers: { location: 'https://evil.example.net/token' } }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/redirect/i);
    expect(calls).toHaveLength(1);
  });

  it('Users API: a redirect on the users endpoint is refused', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => new Response(null, { status: 302, headers: { location: 'https://evil.example.net/' } }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/redirect.*HTTP 302/i);
    expect(calls).toHaveLength(2);
  });
});

describe('error mapping', () => {
  it.each([
    [400, /HTTP 400/, /bad request/i],
    [401, /HTTP 401/, /invalid, expired, or revoked/],
    [403, /HTTP 403/, /lacks permission/],
    [404, /HTTP 404/, /not found/i],
    [429, /HTTP 429/, /rate limited/i],
    [500, /HTTP 500/, /Upstream says/],
  ])('Events API HTTP %i surfaces status, hint and vendor message', async (status, statusRe, hintRe) => {
    mockOnePassword([always(() => jsonResponse({ status, message: `Upstream says ${status}` }, status))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(/1Password Events API/);
    expect(text).toMatch(statusRe);
    expect(text).toMatch(hintRe);
    expect(text).toContain(`Upstream says ${status}`);
  });

  it('Users API errors surface the vendor code and message', async () => {
    mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({ code: 'permission_denied', message: 'account_uuid_mismatch' }, 403))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    const text = textOf(res);
    expect(text).toMatch(/1Password Users API error \(HTTP 403 permission_denied\)/);
    expect(text).toContain('account_uuid_mismatch');
  });

  it('surfaces the vendor request id (X-Request-Id) when the response carries one', async () => {
    mockOnePassword([always(() => jsonResponse({ status: 500, message: 'boom' }, 500, { 'x-request-id': 'req_op_123' }))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(textOf(res)).toContain('(request_id: req_op_123)');
  });

  it('includes Retry-After on 429', async () => {
    mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({ code: 'resource_exhausted', message: 'slow down' }, 429, { 'retry-after': '17' }))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(textOf(res)).toMatch(/Retry after 17s/);
  });

  it('handles a non-JSON error body', async () => {
    mockOnePassword([always(() => new Response('<html>Bad gateway</html>', { status: 502, headers: { 'x-request-id': 'req_hdr_1' } }))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 502/);
    expect(textOf(res)).toContain('request_id: req_hdr_1');
  });

  it('maps a network failure to a clear error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/could not reach/i);
  });

  it('refuses an oversized response body', async () => {
    process.env.ONEPASSWORD_MAX_UPSTREAM_BYTES = '1024';
    try {
      mockOnePassword([always(() => jsonResponse({ items: ['x'.repeat(5000)] }))]);
      const res = await getDefaultToolset().dispatch(AUDIT, {});
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/exceeded 1024 bytes/);
    } finally {
      delete process.env.ONEPASSWORD_MAX_UPSTREAM_BYTES;
    }
  });
});

describe('credentials never leak', () => {
  it('the Events token is redacted when the vendor echoes it, and absent from logs', async () => {
    mockOnePassword([always(() => jsonResponse({ status: 401, message: `bad token ${FAKE_EVENTS_TOKEN}` }, 401))]);
    const res = await getDefaultToolset().dispatch(AUDIT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_EVENTS_TOKEN);
    expect(textOf(res)).toContain('[REDACTED]');
    expect(logged()).not.toContain(FAKE_EVENTS_TOKEN);
  });

  it('the client secret and the minted access token are redacted from Users API errors', async () => {
    mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({ code: 'internal', message: `x ${FAKE_CLIENT_SECRET} y ${FAKE_ACCESS_TOKEN}` }, 500))]);
    const res = await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(textOf(res)).not.toContain(FAKE_CLIENT_SECRET);
    expect(textOf(res)).not.toContain(FAKE_ACCESS_TOKEN);
    expect(logged()).not.toContain(FAKE_CLIENT_SECRET);
    expect(logged()).not.toContain(FAKE_ACCESS_TOKEN);
  });

  it('is redacted from successful output that happens to contain it', async () => {
    mockOnePassword([always(() => jsonResponse({ note: `token=${FAKE_EVENTS_TOKEN}` }))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(textOf(res)).not.toContain(FAKE_EVENTS_TOKEN);
  });

  it('gateway (header) credentials are redacted from errors and logs too', async () => {
    lockGatewayMode();
    const headerToken = 'op-gateway-header-token-0123456789';
    mockOnePassword([always(() => jsonResponse({ status: 500, message: `boom ${headerToken}` }, 500))]);
    const res = await runWithCredentials({ ...FULL_CREDS, eventsToken: headerToken }, () => getDefaultToolset().dispatch(AUDIT, {}));
    expect(textOf(res)).not.toContain(headerToken);
    expect(logged()).not.toContain(headerToken);
  });

  it('the logger redacts the per-request gateway secrets exactly, even short ones', () => {
    lockGatewayMode();
    const shortToken = 'op-tok-9';
    const shortSecret = 'op-sec-9';
    runWithCredentials({ ...FULL_CREDS, eventsToken: shortToken, clientSecret: shortSecret }, () => {
      logger.warn(`message with ${shortToken} and ${shortSecret}`, { echoed: shortToken });
    });
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(shortToken);
    expect(logged()).not.toContain(shortSecret);
    expect(logged()).toContain('[REDACTED]');
  });

  it('the logger redacts the env-mode secrets', () => {
    logger.warn(`echo ${FAKE_EVENTS_TOKEN} ${FAKE_CLIENT_SECRET}`);
    expect(logged()).not.toContain(FAKE_EVENTS_TOKEN);
    expect(logged()).not.toContain(FAKE_CLIENT_SECRET);
  });

  it('an unexpected internal error never echoes raw error text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error(`socket closed for ${FAKE_EVENTS_TOKEN}`); }));
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_EVENTS_TOKEN);
    expect(logged()).not.toContain(FAKE_EVENTS_TOKEN);
  });

  it('nothing logged during full successful Events and Users calls contains a credential', async () => {
    mockOnePassword([tokenRoute(), always(() => jsonResponse({ results: [], cursor: 'c', has_more: false, items: [] }))]);
    await getDefaultToolset().dispatch(AUDIT, {});
    await getDefaultToolset().dispatch(USERS_LIST, {});
    expect(logSpy).toHaveBeenCalled();
    for (const secret of [FAKE_EVENTS_TOKEN, FAKE_CLIENT_SECRET, FAKE_ACCESS_TOKEN]) expect(logged()).not.toContain(secret);
  });
});

describe('credential source', () => {
  it('stdio/env mode reads ONEPASSWORD_* variables', () => {
    expect(resolveCredentials()).toEqual(FULL_CREDS);
  });

  it('gateway mode never falls back to the environment', async () => {
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN, ONEPASSWORD_CLIENT_SECRET: FAKE_ENV_CLIENT_SECRET });
    process.env.AUTH_MODE = 'gateway';
    expect(() => resolveCredentials()).toThrow(/X-OnePassword-/);
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(INTROSPECT, {});
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('gateway mode uses the per-request credentials, not env, and never mixes the two', async () => {
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN, ONEPASSWORD_CLIENT_SECRET: FAKE_ENV_CLIENT_SECRET });
    lockGatewayMode();
    const { calls } = mockOnePassword([always(() => jsonResponse({ features: [] }))]);
    // Header set carries an Events token only: the Users tool must not borrow env client credentials.
    const eventsOnly = { region: 'eu', eventsToken: FAKE_EVENTS_TOKEN };
    const ok = await runWithCredentials(eventsOnly, () => getDefaultToolset().dispatch(INTROSPECT, {}));
    expect(ok.isError, textOf(ok)).toBeFalsy();
    expect(calls[0].headers.authorization).toBe(`Bearer ${FAKE_EVENTS_TOKEN}`);
    expect(calls[0].url.hostname).toBe('events.1password.eu');

    const users = await runWithCredentials(eventsOnly, () => getDefaultToolset().dispatch(USERS_LIST, {}));
    expect(users.isError).toBe(true);
    expect(textOf(users)).toMatch(/X-OnePassword-Client-Id/);
    expect(calls).toHaveLength(1);
  });
});

describe('end to end over MCP (mocked upstream)', () => {
  it('tools/list returns 6 read-only tools and tools/call round-trips an audit-events read', async () => {
    const { calls } = mockOnePassword([
      (call) =>
        call.url.pathname === '/api/v2/auditevents'
          ? jsonResponse({
              cursor: 'aGVsbG8hIElzIGl0IG1lIHlvdSdyZSBsb29raW5nIGZvcj8K',
              has_more: true,
              items: [{ uuid: '56YE2TYN2VFYRLNSHKPW5NVT5E', action: 'join', object_type: 'gm', actor_uuid: 'GLF6WUEKS5CSNDJ2OG6TCZD3M4' }],
            })
          : undefined,
    ]);
    const server = createServer(getDefaultToolset());
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'e2e', version: '0.0.0' });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(6);
      expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);

      const result = (await client.callTool({ name: AUDIT, arguments: { limit: 5, start_time: '2026-11-01T00:00:00Z' } })) as {
        isError?: boolean;
        content: Array<{ type: string; text: string }>;
      };
      expect(result.isError).toBeFalsy();
      const body = JSON.parse(result.content[0].text);
      expect(body).toMatchObject({ cursor: 'aGVsbG8hIElzIGl0IG1lIHlvdSdyZSBsb29raW5nIGZvcj8K', has_more: true });
      expect(body.items[0]).toMatchObject({ uuid: '56YE2TYN2VFYRLNSHKPW5NVT5E', action: 'join' });
      expect(calls).toHaveLength(1);
      expect(JSON.parse(calls[0].body!)).toEqual({ limit: 5, start_time: '2026-11-01T00:00:00Z' });
    } finally {
      await client.close();
      await server.close();
    }
  });
});
