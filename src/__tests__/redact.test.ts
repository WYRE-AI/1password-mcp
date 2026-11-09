import { describe, expect, it } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { FAKE_EVENTS_TOKEN } from './helpers.js';

// Shaped like a JWT (the Events API bearer token format) but not a real one.
const JWT_SHAPED = 'eyJhbGciOiJFUzI1NiIsImtpZCI6InRlc3QifQ.eyJzdWIiOiJ0ZXN0LW5vdC1yZWFsIn0.c2lnbmF0dXJlLW5vdC1yZWFs';

describe('redaction', () => {
  it('removes known secrets, bearer/basic credentials and anything JWT-shaped', () => {
    expect(redactText(`a ${FAKE_EVENTS_TOKEN} b`, [FAKE_EVENTS_TOKEN])).toBe(`a ${REDACTED} b`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText('Authorization: Basic b3AtaWQ6b3Atc2VjcmV0')).toBe(`Authorization: ${REDACTED}`);
    expect(redactText(`token ${JWT_SHAPED} end`)).toBe(`token ${REDACTED} end`);
  });

  it('keeps 1Password IDs, cursors and page tokens (data the caller needs, not credentials)', () => {
    const body = {
      cursor: 'aGVsbG8hIElzIGl0IG1lIHlvdSdyZSBsb29raW5nIGZvcj8K',
      has_more: true,
      next_page_token: 'page-2',
      items: [{ uuid: '56YE2TYN2VFYRLNSHKPW5NVT5E', session_uuid: 'A2B3C4', item_uuid: 'I1', vault_uuid: 'V1', account_uuid: 'ACC' }],
      features: ['auditevents', 'itemusages', 'signinattempts'],
    };
    expect(JSON.parse(renderSafe(body, 10_000))).toEqual(body);
  });

  it('redacts string values under credential-named keys', () => {
    expect(
      redactValue({ authorization: 'Bearer y', access_token: 'z', client_secret: 's', nested: [{ password: 'p', 'X-OnePassword-Events-Token': 't' }] }),
    ).toEqual({
      authorization: REDACTED,
      access_token: REDACTED,
      client_secret: REDACTED,
      nested: [{ password: REDACTED, 'X-OnePassword-Events-Token': REDACTED }],
    });
  });

  it('serializes tool output compactly (no pretty-print whitespace counted against the cap)', () => {
    expect(renderSafe({ items: [{ uuid: 'a' }], has_more: false }, 10_000)).toBe('{"items":[{"uuid":"a"}],"has_more":false}');
  });

  it('caps upstream bodies at 4 MiB by default', () => {
    delete process.env.ONEPASSWORD_MAX_UPSTREAM_BYTES;
    expect(maxUpstreamBytes()).toBe(4 * 1024 * 1024);
  });

  it('redacts before truncating so a token cannot survive as a prefix', () => {
    const out = renderSafe(`${'x'.repeat(10)}${JWT_SHAPED}`, 30);
    expect(out).not.toContain('eyJhbGciOiJFUzI1');
  });
});
