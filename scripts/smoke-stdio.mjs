#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// plus credential handling. Makes no network call: every tool call here is
// one the server must refuse before any request (an unknown region, a
// path-traversal ID, an unknown tool). Upstream round-trips are covered by
// the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const EVENTS_TOKEN = 'op-smoke-events-token-not-real-0000';
const CLIENT_SECRET = 'op-smoke-client-secret-not-real-0000';

const EXPECTED = [
  '1password_audit_events_list',
  '1password_events_introspect',
  '1password_item_usages_list',
  '1password_signin_attempts_list',
  '1password_users_get',
  '1password_users_list',
];

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

async function withServer(region, fn) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: ['dist/index.js'],
    env: {
      PATH: process.env.PATH ?? '',
      LOG_LEVEL: 'error',
      ONEPASSWORD_REGION: region,
      ONEPASSWORD_EVENTS_TOKEN: EVENTS_TOKEN,
      ONEPASSWORD_CLIENT_ID: 'op-smoke-client-id',
      ONEPASSWORD_CLIENT_SECRET: CLIENT_SECRET,
      ONEPASSWORD_ACCOUNT_ID: 'WX52YXL2MVEPBK43P3R4XMWKXI',
    },
  });
  const client = new Client({ name: 'smoke', version: '0.0.0' });
  await client.connect(transport);
  try {
    await fn(client);
  } finally {
    await client.close().catch(() => {});
  }
}

function leaks(text) {
  return text.includes(EVENTS_TOKEN) || text.includes(CLIENT_SECRET);
}

try {
  await withServer('mars', async (client) => {
    const { tools } = await client.listTools();
    const names = tools.map((t) => t.name).sort();
    if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
    if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
    if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

    const refused = await client.callTool({ name: '1password_events_introspect', arguments: {} });
    const text = refused.content?.[0]?.text ?? '';
    if (!refused.isError || !/Unknown 1Password region/.test(text)) fail(`unknown region was not refused: ${text.slice(0, 200)}`);
    if (leaks(text)) fail('credential leaked into tool output');

    const unknown = await client.callTool({ name: '1password_users_suspend', arguments: {} });
    if (!unknown.isError) fail('unknown tool did not error');
  });

  await withServer('us', async (client) => {
    const traversal = await client.callTool({ name: '1password_users_get', arguments: { user_id: '../..' } });
    const text = traversal.content?.[0]?.text ?? '';
    if (!traversal.isError || !/user_id/.test(text)) fail(`path traversal was not refused: ${text.slice(0, 200)}`);
    if (leaks(text)) fail('credential leaked into tool output');
  });

  if (!process.exitCode) console.log(`smoke-stdio: OK (${EXPECTED.length} read-only tools; bad region and path traversal refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
}
