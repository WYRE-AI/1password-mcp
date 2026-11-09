import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildUrl } from '../client.js';
import { ALL_TOOL_DEFS, getDefaultToolset } from '../tools/index.js';
import { ArgumentError } from '../types.js';
import { pathSegment } from '../validate.js';
import {
  ACCOUNT_ID,
  always,
  apiRoute,
  clearEnvCredentials,
  jsonResponse,
  mockOnePassword,
  setEnvCredentials,
  textOf,
  tokenRoute,
  USER_ID,
} from './helpers.js';

beforeEach(() => {
  setEnvCredentials();
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearEnvCredentials();
});

const FEEDS = [
  ['1password_audit_events_list', '/api/v2/auditevents'],
  ['1password_item_usages_list', '/api/v2/itemusages'],
  ['1password_signin_attempts_list', '/api/v2/signinattempts'],
] as const;

describe('catalog: one tool per documented read endpoint', () => {
  it('maps every tool to exactly its endpoint', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
    const ts = getDefaultToolset();
    const expected: Record<string, string> = {
      '1password_events_introspect': 'GET https://events.1password.com/api/v2/auth/introspect',
      '1password_audit_events_list': 'POST https://events.1password.com/api/v2/auditevents',
      '1password_item_usages_list': 'POST https://events.1password.com/api/v2/itemusages',
      '1password_signin_attempts_list': 'POST https://events.1password.com/api/v2/signinattempts',
      '1password_users_list': `GET https://api.1password.com/v1/accounts/${ACCOUNT_ID}/users`,
      '1password_users_get': `GET https://api.1password.com/v1/accounts/${ACCOUNT_ID}/users/${USER_ID}`,
    };
    expect(ts.tools.map((t) => t.name).sort()).toEqual(Object.keys(expected).sort());
    for (const [name, endpoint] of Object.entries(expected)) {
      calls.length = 0;
      const res = await ts.dispatch(name, name === '1password_users_get' ? { user_id: USER_ID } : {});
      expect(res.isError, `${name}: ${textOf(res)}`).toBeFalsy();
      const last = calls[calls.length - 1];
      expect(`${last.method} ${last.url.origin}${last.url.pathname}`, name).toBe(endpoint);
      expect(last.url.search, name).toBe('');
    }
  });

  it('no tool takes an array parameter (no documented 1Password read endpoint has one), so there is no array serialization to get wrong', () => {
    for (const d of ALL_TOOL_DEFS) {
      for (const [key, schema] of Object.entries(d.tool.inputSchema.properties ?? {})) {
        expect((schema as { type?: string }).type, `${d.tool.name}.${key}`).not.toBe('array');
      }
    }
  });

  it('every input schema forbids undeclared properties', () => {
    for (const d of ALL_TOOL_DEFS) expect(d.tool.inputSchema.additionalProperties, d.tool.name).toBe(false);
  });
});

describe.each(FEEDS)('Events feed %s', (tool, path) => {
  it('first request sends a ResetCursor with the documented default limit 100', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ cursor: 'c', has_more: false, items: [] }))]);
    await getDefaultToolset().dispatch(tool, {});
    expect(calls[0].url.pathname).toBe(path);
    expect(JSON.parse(calls[0].body!)).toEqual({ limit: 100 });
  });

  it('passes limit, start_time and end_time through and caps limit at 1000', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ cursor: 'c', has_more: false, items: [] }))]);
    const res = await getDefaultToolset().dispatch(tool, {
      limit: 5000,
      start_time: '2026-11-01T00:00:00Z',
      end_time: '2026-11-02T00:00:00.123+01:00',
    });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(JSON.parse(calls[0].body!)).toEqual({ limit: 1000, start_time: '2026-11-01T00:00:00Z', end_time: '2026-11-02T00:00:00.123+01:00' });
  });

  it('pagination passthrough: sends only {cursor} and returns cursor/has_more unchanged (no auto-paging)', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ cursor: 'next-cursor-2', has_more: true, items: [{ uuid: 'A' }] }))]);
    const res = await getDefaultToolset().dispatch(tool, { cursor: 'prev-cursor-1' });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(JSON.parse(calls[0].body!)).toEqual({ cursor: 'prev-cursor-1' });
    expect(JSON.parse(textOf(res))).toEqual({ cursor: 'next-cursor-2', has_more: true, items: [{ uuid: 'A' }] });
  });

  it('rejects cursor combined with ResetCursor fields', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(tool, { cursor: 'c', limit: 10 });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/cursor/);
    expect(calls).toHaveLength(0);
  });

  it.each([0, -1, 1.5, 'ten'])('rejects limit %j', async (limit) => {
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(tool, { limit });
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it.each(['yesterday', '2026-11-01', '2026-11-01 00:00:00Z', '2026-11-01T00:00:00'])('rejects non-RFC 3339 start_time %j', async (start_time) => {
    const { calls } = mockOnePassword([always(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch(tool, { start_time });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/RFC 3339/);
    expect(calls).toHaveLength(0);
  });
});

describe('1password_users_list', () => {
  it('passes filter, max_page_size and page_token through, capping max_page_size at 1000', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({ results: [] }))]);
    const res = await getDefaultToolset().dispatch('1password_users_list', { filter: 'user.isSuspended()', max_page_size: 5000, page_token: 'tok/+=' });
    expect(res.isError, textOf(res)).toBeFalsy();
    const params = calls[1].url.searchParams;
    expect([...params.entries()]).toEqual([
      ['filter', 'user.isSuspended()'],
      ['max_page_size', '1000'],
      ['page_token', 'tok/+='],
    ]);
  });

  it('returns next_page_token unchanged and does not fetch the next page', async () => {
    const { calls } = mockOnePassword([
      tokenRoute(),
      apiRoute(() => jsonResponse({ results: [{ id: USER_ID, state: 'ACTIVE' }], next_page_token: 'page-2' })),
    ]);
    const res = await getDefaultToolset().dispatch('1password_users_list', { filter: 'user.isActive()' });
    expect(JSON.parse(textOf(res))).toEqual({ results: [{ id: USER_ID, state: 'ACTIVE' }], next_page_token: 'page-2' });
    expect(calls).toHaveLength(2);
  });

  it.each(['user.isactive()', 'active', 'user.isActive() or 1=1', ''])('rejects filter %j (case-sensitive enum)', async (filter) => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('1password_users_list', { filter });
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('the account comes from the credential, never from tool arguments', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
    await getDefaultToolset().dispatch('1password_users_list', { account: 'OTHERACCOUNTOTHERACCOUNT00', account_id: 'x' });
    expect(calls[1].url.pathname).toBe(`/v1/accounts/${ACCOUNT_ID}/users`);
  });
});

describe('path parameters', () => {
  it.each(['..', '.', 'a/b', 'a\\b', '%2e%2e', '%2F', 'abc%5Cdef', 'a\u0000b', '', '   ', 'x'.repeat(257)])(
    'rejects user_id %j before any request',
    async (user_id) => {
      const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
      const res = await getDefaultToolset().dispatch('1password_users_get', { user_id });
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/user_id/);
      expect(calls).toHaveLength(0);
    },
  );

  it('rejects a non-string user_id', async () => {
    mockOnePassword();
    const res = await getDefaultToolset().dispatch('1password_users_get', { user_id: 42 });
    expect(res.isError).toBe(true);
  });

  it.each(['../..', 'A/B', '%2e%2e'])('rejects a traversal account ID %j from the credential', async (accountId) => {
    setEnvCredentials({ ONEPASSWORD_ACCOUNT_ID: accountId });
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
    const res = await getDefaultToolset().dispatch('1password_users_list', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/account/i);
    expect(calls).toHaveLength(0);
  });

  it('percent-encodes a path segment', () => {
    expect(pathSegment('a b?c#d', 'user_id')).toBe('a%20b%3Fc%23d');
    expect(pathSegment(` ${USER_ID} `, 'user_id')).toBe(USER_ID);
  });

  it('sends an encoded user ID on the wire', async () => {
    const { calls } = mockOnePassword([tokenRoute(), apiRoute(() => jsonResponse({}))]);
    await getDefaultToolset().dispatch('1password_users_get', { user_id: 'odd id?' });
    expect(calls[1].url.pathname).toBe(`/v1/accounts/${ACCOUNT_ID}/users/odd%20id%3F`);
    expect(calls[1].url.search).toBe('');
  });
});

describe('buildUrl (fixed origin + exact path)', () => {
  it('builds on a fixed 1Password origin', () => {
    expect(buildUrl('https://api.1password.eu', '/v1/accounts/X/users', { filter: 'user.isActive()' }).href).toBe(
      'https://api.1password.eu/v1/accounts/X/users?filter=user.isActive%28%29',
    );
  });

  it.each([
    ['https://evil.example.net', '/v1/x'],
    ['https://api.1password.com', '//evil.example.net/x'],
    ['https://api.1password.com', '/v1/../admin'],
    ['https://api.1password.com', '/v1/x?y=1'],
    ['https://api.1password.com', '/v1/x#frag'],
    ['https://api.1password.com.evil.example.net', '/v1/x'],
    ['http://api.1password.com', '/v1/x'],
  ])('refuses origin %s with path %s', (origin, path) => {
    expect(() => buildUrl(origin, path)).toThrow(ArgumentError);
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments such as a base URL', async () => {
    const { calls } = mockOnePassword([always(() => jsonResponse({ cursor: 'c', has_more: false, items: [] }))]);
    await getDefaultToolset().dispatch('1password_audit_events_list', { baseUrl: 'https://evil.example.net', host: 'evil', limit: 2 });
    expect(calls[0].url.origin).toBe('https://events.1password.com');
    expect(JSON.parse(calls[0].body!)).toEqual({ limit: 2 });
  });
});
