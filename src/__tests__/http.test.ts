import { createHmac } from 'node:crypto';
import { request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials } from '../client.js';
import { isGatewayMode, resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError, type HttpConfig } from '../http.js';
import { resetToolsets } from '../tools/index.js';
import {
  ACCOUNT_ID,
  ENV_CREDENTIAL_KEYS,
  FAKE_ACCESS_TOKEN,
  FAKE_CLIENT_ID,
  FAKE_CLIENT_SECRET,
  FAKE_ENV_CLIENT_SECRET,
  FAKE_ENV_EVENTS_TOKEN,
  FAKE_EVENTS_TOKEN,
  FAKE_S2S_SECRET,
  jsonResponse,
  setEnvCredentials,
} from './helpers.js';

const ENV_KEYS = [
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_HOST',
  'MCP_HTTP_PORT',
  'MCP_ALLOWED_HOSTS',
  'ONEPASSWORD_TOOL_TIERS',
  ...ENV_CREDENTIAL_KEYS,
];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});
afterEach(async () => {
  vi.unstubAllGlobals();
  resetGatewayLock();
  resetToolsets();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = { s2sSecret: FAKE_S2S_SECRET, host: '127.0.0.1', port: 0, authMode: 'gateway', allowedHosts: null, ...overrides };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

const listTools = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
const callIntrospect = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: '1password_events_introspect', arguments: {} } });
const callUsers = JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: '1password_users_list', arguments: {} } });

const gatewayHeaders = {
  'x-onepassword-region': 'eu',
  'x-onepassword-events-token': FAKE_EVENTS_TOKEN,
  'x-onepassword-client-id': FAKE_CLIENT_ID,
  'x-onepassword-client-secret': FAKE_CLIENT_SECRET,
  'x-onepassword-account-id': ACCOUNT_ID,
};

function post(port: number, body: string, headers: Record<string, string> = {}, path = '/mcp') {
  return realFetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body,
  });
}

/** Loopback traffic goes to the real fetch (the server under test); 1Password traffic is recorded and mocked. */
function stubOnePasswordOnly() {
  const upstream: Array<{ host: string; path: string; authorization: string | null }> = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === '127.0.0.1') return realFetch(input, init);
      upstream.push({ host: url.hostname, path: url.pathname, authorization: new Headers(init?.headers).get('authorization') });
      if (url.pathname === '/v1/oauth/token') return jsonResponse({ access_token: FAKE_ACCESS_TOKEN, token_type: 'Bearer', expires_in: 900, scope: 'users.view' });
      return jsonResponse({ uuid: 'INTEGRATION', features: ['auditevents'], account_uuid: 'Contoso-account', results: [] });
    }),
  );
  return upstream;
}

type RpcResult = { result: { tools?: Array<{ name: string }>; content?: Array<{ text: string }>; isError?: boolean } };

describe('resolveHttpConfig (startup fails closed)', () => {
  it('refuses an empty S2S secret (the container default)', () => {
    // Mirrors the Dockerfile ENV with no CONDUIT_S2S_SECRET supplied.
    expect(() =>
      resolveHttpConfig({ MCP_TRANSPORT: 'http', MCP_HTTP_PORT: '8080', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway', ONEPASSWORD_TOOL_TIERS: 'read' }),
    ).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['unknown', /shorter than 32/],
    ['short-but-random-Xy7', /shorter than 32/],
    ['a'.repeat(64), /repeated/],
    ['abcd'.repeat(10), /repeated/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });

  it('a whitespace-only S2S secret counts as empty', () => {
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: '   ', AUTH_MODE: 'gateway' })).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it('accepts a strong secret and defaults to 127.0.0.1:8080', () => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway' })).toMatchObject({
      host: '127.0.0.1',
      port: 8080,
      authMode: 'gateway',
      allowedHosts: null,
    });
  });

  it('insecure dev mode always binds loopback and still refuses a placeholder', () => {
    expect(resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway' })).toMatchObject({ host: '127.0.0.1', s2sSecret: '' });
    expect(() => resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', CONDUIT_S2S_SECRET: 'changeme' })).toThrow(StartupError);
  });

  it('env mode requires a valid region and at least one credential set', () => {
    const base = { CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env' };
    expect(() => resolveHttpConfig(base)).toThrow(/ONEPASSWORD_REGION/);
    expect(() => resolveHttpConfig({ ...base, ONEPASSWORD_REGION: 'mars', ONEPASSWORD_EVENTS_TOKEN: FAKE_EVENTS_TOKEN })).toThrow(/region/i);
    expect(() => resolveHttpConfig({ ...base, ONEPASSWORD_REGION: 'us' })).toThrow(/ONEPASSWORD_EVENTS_TOKEN/);
    expect(() => resolveHttpConfig({ ...base, ONEPASSWORD_REGION: 'us', ONEPASSWORD_EVENTS_TOKEN: FAKE_EVENTS_TOKEN })).not.toThrow();
    expect(() =>
      resolveHttpConfig({ ...base, ONEPASSWORD_REGION: 'us', ONEPASSWORD_CLIENT_ID: FAKE_CLIENT_ID, ONEPASSWORD_CLIENT_SECRET: FAKE_CLIENT_SECRET, ONEPASSWORD_ACCOUNT_ID: ACCOUNT_ID }),
    ).not.toThrow();
  });

  it('a startup error never echoes a credential', () => {
    try {
      resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env', ONEPASSWORD_REGION: 'mars', ONEPASSWORD_EVENTS_TOKEN: FAKE_EVENTS_TOKEN });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).not.toContain(FAKE_EVENTS_TOKEN);
    }
  });

  it('rejects unknown AUTH_MODE', () => {
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gatway' })).toThrow(/AUTH_MODE/);
  });

  it.each([' gateway', 'GATEWAY', '\tGateway\n'])('padded/cased AUTH_MODE %j is gateway at startup and per request', (raw) => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: raw }).authMode).toBe('gateway');
    process.env.AUTH_MODE = raw;
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN });
    expect(isGatewayMode()).toBe(true);
    expect(() => resolveCredentials()).toThrow(/X-OnePassword-/);
  });

  it('an unparseable AUTH_MODE at request time fails closed (treated as gateway)', () => {
    process.env.AUTH_MODE = 'gatway';
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN });
    expect(() => resolveCredentials()).toThrow(/X-OnePassword-/);
  });
});

describe('HTTP transport', () => {
  it('/health is open and reveals no credentials', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(JSON.parse(body)).toMatchObject({ status: 'ok', mode: 'gateway' });
    expect(body).not.toMatch(/op-|token|secret/i);
  });

  it('rejects /mcp without a valid S2S header', async () => {
    const port = await listen();
    expect((await post(port, listTools, gatewayHeaders)).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint('wrong-secret-wrong-secret-wrong-secret') })).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET, Math.floor(Date.now() / 1000) - 3600) })).status).toBe(401);
  });

  it('enforces MCP_ALLOWED_HOSTS', async () => {
    const port = await listen({ allowedHosts: new Set(['1password-mcp.internal']) });
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })).status).toBe(403);
  });

  it('rejects bodies over 1 MiB with 413', async () => {
    const port = await listen();
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(1024 * 1024) } });
    // The server answers 413 and drops the socket; the client may see the 413 or an EPIPE/reset mid-upload.
    const outcome = await post(port, big, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) }).then(
      (res) => res.status,
      (err: Error & { cause?: { code?: string } }) => err.cause?.code,
    );
    expect([413, 'EPIPE', 'ECONNRESET']).toContain(outcome);
  });

  it('answers 400 to a request target that is not a parseable URL (no crash)', async () => {
    const port = await listen();
    const status = await new Promise<number | undefined>((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port, method: 'POST', path: '//h:99999/', timeout: 5000 }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.on('timeout', () => req.destroy(new Error('timed out')));
      req.on('error', reject);
      req.end();
    });
    expect(status).toBe(400);
    expect((await realFetch(`http://127.0.0.1:${port}/health`)).status).toBe(200);
  });

  it('rejects non-POST methods', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/mcp`, { method: 'GET', headers: { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) } });
    expect(res.status).toBe(405);
  });

  it('gateway mode requires X-OnePassword-* headers even when ONEPASSWORD_* env is set', async () => {
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN, ONEPASSWORD_CLIENT_SECRET: FAKE_ENV_CLIENT_SECRET });
    const upstream = stubOnePasswordOnly();
    const port = await listen();
    const res = await post(port, callIntrospect, { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-OnePassword-Region/);
    expect(upstream).toEqual([]);
  });

  it('gateway mode requires a credential header besides the region', async () => {
    const upstream = stubOnePasswordOnly();
    const port = await listen();
    const res = await post(port, callIntrospect, { 'x-onepassword-region': 'us', 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(401);
    expect(upstream).toEqual([]);
  });

  it('gateway mode sends the header credentials upstream to the header region and ignores env', async () => {
    process.env.AUTH_MODE = 'gateway';
    setEnvCredentials({ ONEPASSWORD_REGION: 'us', ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN, ONEPASSWORD_CLIENT_SECRET: FAKE_ENV_CLIENT_SECRET });
    const upstream = stubOnePasswordOnly();
    const port = await listen();
    const headers = { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };

    const list = (await (await post(port, listTools, headers)).json()) as RpcResult;
    expect(list.result.tools).toHaveLength(6);

    const call = (await (await post(port, callIntrospect, headers)).json()) as RpcResult;
    expect(call.result.isError).toBeFalsy();
    expect(call.result.content?.[0].text).toContain('Contoso-account');

    const users = (await (await post(port, callUsers, headers)).json()) as RpcResult;
    expect(users.result.isError).toBeFalsy();

    expect(upstream).toEqual([
      { host: 'events.1password.eu', path: '/api/v2/auth/introspect', authorization: `Bearer ${FAKE_EVENTS_TOKEN}` },
      { host: 'api.1password.eu', path: '/v1/oauth/token', authorization: `Basic ${Buffer.from(`${FAKE_CLIENT_ID}:${FAKE_CLIENT_SECRET}`).toString('base64')}` },
      { host: 'api.1password.eu', path: `/v1/accounts/${ACCOUNT_ID}/users`, authorization: `Bearer ${FAKE_ACCESS_TOKEN}` },
    ]);
  });

  it('gateway mode with an Events-only header set refuses Users tools instead of borrowing env credentials', async () => {
    setEnvCredentials({ ONEPASSWORD_CLIENT_SECRET: FAKE_ENV_CLIENT_SECRET });
    const upstream = stubOnePasswordOnly();
    const port = await listen();
    const headers = { 'x-onepassword-region': 'us', 'x-onepassword-events-token': FAKE_EVENTS_TOKEN, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };
    const res = (await (await post(port, callUsers, headers)).json()) as RpcResult;
    expect(res.result.isError).toBe(true);
    expect(res.result.content?.[0].text).toMatch(/X-OnePassword-Client-Id/);
    expect(upstream).toEqual([]);
  });

  it('gateway mode rejects an unknown region header with a clear tool error and no upstream call', async () => {
    const upstream = stubOnePasswordOnly();
    const port = await listen();
    const res = (await (await post(port, callIntrospect, { ...gatewayHeaders, 'x-onepassword-region': 'evil.example.net', 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })).json()) as RpcResult;
    expect(res.result.isError).toBe(true);
    expect(res.result.content?.[0].text).toMatch(/region/i);
    expect(upstream).toEqual([]);
  });

  it('starting in gateway mode locks the process out of env credentials', async () => {
    await listen();
    setEnvCredentials({ ONEPASSWORD_EVENTS_TOKEN: FAKE_ENV_EVENTS_TOKEN });
    expect(() => resolveCredentials()).toThrow(/X-OnePassword-/);
  });

  describe('X-Conduit-Tool-Tiers (reduce-only)', () => {
    async function listWith(port: number, extra: Record<string, string>): Promise<string[]> {
      const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), ...extra });
      expect(res.status).toBe(200);
      return ((await res.json()) as RpcResult).result.tools!.map((t) => t.name);
    }

    it('absent header or "read" exposes all 6 read tools', async () => {
      const port = await listen();
      expect(await listWith(port, {})).toHaveLength(6);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'read' })).toHaveLength(6);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'READ, write, admin' })).toHaveLength(6);
    });

    it('an empty or non-read header exposes zero tools and blocks calls', async () => {
      const upstream = stubOnePasswordOnly();
      const port = await listen();
      expect(await listWith(port, { 'x-conduit-tool-tiers': '' })).toEqual([]);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'write,admin' })).toEqual([]);
      const res = (await (await post(port, callIntrospect, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), 'x-conduit-tool-tiers': '' })).json()) as RpcResult;
      expect(res.result.isError).toBe(true);
      expect(res.result.content?.[0].text).toBe('Error: Unknown tool: 1password_events_introspect');
      expect(upstream).toEqual([]);
    });
  });
});
