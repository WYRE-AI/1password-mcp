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

  it('redacts JWTs glued to other text, to a dotted token, or to each other', () => {
    expect(redactText(`abc${JWT_SHAPED}`)).toBe(`abc${REDACTED}`);
    expect(redactText(`foo.bar.${JWT_SHAPED} x`)).toBe(`foo.bar.${REDACTED} x`);
    expect(redactText(`${JWT_SHAPED}.${JWT_SHAPED}`)).toBe(`${REDACTED}.${REDACTED}`);
    // Back-to-back with no separator: the second token starts inside the first one's signature.
    const glued = redactText(`[${JWT_SHAPED}${JWT_SHAPED}${JWT_SHAPED}]`);
    expect(glued).toBe(`[${REDACTED}]`);
    expect(glued).not.toMatch(/c2lnbmF0|eyJzdWIi/);
  });

  it('leaves ordinary text alone', () => {
    const text = 'Signed in from 10.0.0.1 via app.example.com v1.2.3; eyJ alone, eyJabc.def.ghi, Bearer, Basic auth off.';
    expect(redactText(text)).toBe(text);
  });

  it('keeps paging fields when a page is cut, whatever their position upstream', () => {
    const items = Array.from({ length: 50 }, (_, i) => ({ uuid: `U${i}`, email: `user${i}@example.com` }));
    const users = renderSafe({ results: items, next_page_token: 'page-2' }, 300);
    expect(users).toContain('"next_page_token":"page-2"');
    expect(users).toMatch(/\[truncated: \d+ more characters omitted/);
    const events = renderSafe({ items, cursor: 'CUR', has_more: true }, 300);
    expect(events.startsWith('{"cursor":"CUR","has_more":true,')).toBe(true);
    // Output that fits is serialized as-is.
    expect(renderSafe({ results: [], next_page_token: 'p' }, 1000)).toBe('{"results":[],"next_page_token":"p"}');
  });
});

describe('redaction runs in linear time on hostile input', () => {
  const fill = (unit: string, n: number) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const cases: Array<[string, (n: number) => string]> = [
    ['"-eyJ" repeated', (n) => fill('-eyJ', n)],
    ['"eyJ" repeated', (n) => fill('eyJ', n)],
    ['short dotted eyJ segments', (n) => fill('eyJaaaaaaaa.', n)],
    ['chained JWT-shaped tokens', (n) => fill(`${JWT_SHAPED}.`, n)],
    ['back-to-back JWT-shaped tokens', (n) => fill(JWT_SHAPED, n)],
    ['Bearer followed by whitespace', (n) => `Bearer${' '.repeat(n)}!`],
    ['Basic near-misses', (n) => fill('Basic aaaaaaa! ', n)],
  ];

  /** Best of three runs, in ms. */
  function time(input: string): number {
    let best = Infinity;
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      renderSafe(input, 60_000, [FAKE_EVENTS_TOKEN]);
      best = Math.min(best, performance.now() - t0);
    }
    return best;
  }

  it.each(cases)('%s: 4M chars under 500 ms, scaling roughly linearly', (_name, make) => {
    const t1 = time(make(1_000_000));
    const t4 = time(make(4_000_000));
    expect(t4).toBeLessThan(500);
    // 4x the input should cost about 4x; quadratic would be 16x. A floor keeps timer noise on tiny values out.
    expect(t4 / Math.max(t1, 5)).toBeLessThan(8);
  });

  it('still redacts every token in a long chain, dotted or back-to-back', () => {
    expect(redactText(`${JWT_SHAPED}.`.repeat(10_000))).toBe(`${REDACTED}.`.repeat(10_000));
    expect(redactText(JWT_SHAPED.repeat(10_000))).toBe(REDACTED);
  });
});
