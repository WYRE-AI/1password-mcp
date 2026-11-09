import { vi } from 'vitest';
import type { OnePasswordCredentials } from '../types.js';
import type { CallToolResult } from '../tools/types.js';

/**
 * Every fake credential used by the test suite lives here. .gitleaks.toml
 * allowlists these exact strings and nothing broader.
 */
export const FAKE_EVENTS_TOKEN = 'op-events-test-token-not-real-1234567890';
export const FAKE_CLIENT_ID = 'op-test-client-id-0001';
export const FAKE_CLIENT_SECRET = 'op-test-client-secret-not-real-1234567890';
export const FAKE_ACCESS_TOKEN = 'op-test-access-token-not-real-0001';
export const FAKE_ENV_EVENTS_TOKEN = 'op-env-events-token-must-not-be-used-0000';
export const FAKE_ENV_CLIENT_SECRET = 'op-env-client-secret-must-not-be-used-0000';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';

/** Example IDs from the 1Password Users API docs (26-character uppercase). */
export const ACCOUNT_ID = 'WX52YXL2MVEPBK43P3R4XMWKXI';
export const USER_ID = 'IR7VJHJ36JHINBFAD7V2T5MP3E';

export const EVENTS_US = 'https://events.1password.com';
export const API_US = 'https://api.1password.com';

export const FULL_CREDS: OnePasswordCredentials = {
  region: 'us',
  eventsToken: FAKE_EVENTS_TOKEN,
  clientId: FAKE_CLIENT_ID,
  clientSecret: FAKE_CLIENT_SECRET,
  accountId: ACCOUNT_ID,
};

/** Sets the env-mode (stdio) credentials to the FULL_CREDS values. */
export function setEnvCredentials(overrides: Record<string, string | undefined> = {}): void {
  const values: Record<string, string | undefined> = {
    ONEPASSWORD_REGION: 'us',
    ONEPASSWORD_EVENTS_TOKEN: FAKE_EVENTS_TOKEN,
    ONEPASSWORD_CLIENT_ID: FAKE_CLIENT_ID,
    ONEPASSWORD_CLIENT_SECRET: FAKE_CLIENT_SECRET,
    ONEPASSWORD_ACCOUNT_ID: ACCOUNT_ID,
    ...overrides,
  };
  for (const [k, v] of Object.entries(values)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
}

export const ENV_CREDENTIAL_KEYS = [
  'ONEPASSWORD_REGION',
  'ONEPASSWORD_EVENTS_TOKEN',
  'ONEPASSWORD_CLIENT_ID',
  'ONEPASSWORD_CLIENT_SECRET',
  'ONEPASSWORD_ACCOUNT_ID',
];

export function clearEnvCredentials(): void {
  for (const k of ENV_CREDENTIAL_KEYS) delete process.env[k];
}

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export interface RecordedCall {
  method: string;
  url: URL;
  headers: Record<string, string>;
  redirect: RequestRedirect | undefined;
  body: string | undefined;
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

/**
 * Stubs globalThis.fetch as the 1Password APIs. Unmatched requests answer 599
 * so a wrong path fails the test loudly instead of looking like a vendor 404.
 */
export function mockOnePassword(routes: Route[] = []) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const body = init?.body === undefined || init.body === null ? undefined : String(init.body);
    const call: RecordedCall = { method: init?.method ?? 'GET', url, headers, redirect: init?.redirect, body };
    calls.push(call);
    for (const route of routes) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.method} ${url.pathname}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock };
}

/** Answers every request with the given response factory. */
export function always(respond: (call: RecordedCall) => Response): Route {
  return (call) => respond(call);
}

/** Answers POST /v1/oauth/token with a token carrying `scope` (null: no scope field at all). */
export function tokenRoute(scope: string | null = 'users.view'): Route {
  return (call) =>
    call.method === 'POST' && call.url.pathname === '/v1/oauth/token'
      ? jsonResponse({ access_token: FAKE_ACCESS_TOKEN, token_type: 'Bearer', expires_in: 900, ...(scope === null ? {} : { scope }) })
      : undefined;
}

/** Answers any non-token request with `respond`. */
export function apiRoute(respond: (call: RecordedCall) => Response): Route {
  return (call) => (call.url.pathname === '/v1/oauth/token' ? undefined : respond(call));
}

/** The HTTP Basic credential 1Password expects on the client_credentials token request. */
export function basicAuth(id = FAKE_CLIENT_ID, secret = FAKE_CLIENT_SECRET): string {
  return `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}`;
}
