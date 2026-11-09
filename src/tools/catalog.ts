/**
 * The six documented 1Password read endpoints this server exposes, one tool
 * each, all read tier:
 *   Events API  GET  /api/v2/auth/introspect
 *               POST /api/v2/auditevents | itemusages | signinattempts (query cursors, read-only)
 *   Users API   GET  /v1/accounts/{account}/users[/{user}]  (token scope must be exactly users.view)
 * Parameters, limits and enums follow https://www.1password.dev/events-api/
 * and https://www.1password.dev/users-api/. Never exposed: Users API
 * suspend/reactivate, and anything from Connect (vault contents).
 */
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { eventsCall, usersGet } from '../client.js';
import { ArgumentError } from '../types.js';
import { pathSegment, rfc3339 } from '../validate.js';
import type { ToolArgs, ToolDef } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

const MAX_TOKEN = 4096;
const EVENTS_MAX_LIMIT = 1000;
const EVENTS_DEFAULT_LIMIT = 100;
const USERS_MAX_PAGE_SIZE = 1000;
const USERS_FILTERS = ['user.isActive()', 'user.isSuspended()'] as const;

function present(value: unknown): boolean {
  return value !== undefined && value !== null;
}

function nonEmptyString(value: unknown, key: string, max = MAX_TOKEN): string {
  if (typeof value !== 'string' || value.trim() === '') throw new ArgumentError(`"${key}" must be a non-empty string.`);
  const s = value.trim();
  if (s.length > max) throw new ArgumentError(`"${key}" is too long (max ${max}).`);
  return s;
}

/** Integer >= 1; values above the vendor maximum are capped to it. */
function cappedInt(value: unknown, key: string, max: number): number {
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isInteger(n)) throw new ArgumentError(`"${key}" must be an integer.`);
  if (n < 1) throw new ArgumentError(`"${key}" must be at least 1.`);
  return Math.min(n, max);
}

/**
 * Every tool is declared as `{ name: '...', ... }` so
 * scripts/lint-destructive-warnings.mjs can see each tool name.
 */
interface ReadTool {
  name: string;
  description: string;
  properties?: Record<string, object>;
  required?: string[];
  handler: ToolDef['handler'];
}

function readTool({ name, description, properties = {}, required = [], handler }: ReadTool): ToolDef {
  const tool: Tool = {
    name,
    description,
    inputSchema: { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false },
    annotations: READ_ONLY,
  };
  return { tier: 'read', tool, handler };
}

// ---- Events API -------------------------------------------------------------

const FEED_PROPERTIES = {
  cursor: {
    type: 'string',
    maxLength: MAX_TOKEN,
    description: 'Continue a previous query: pass the cursor from the previous response (use it alone, without limit/start_time/end_time). Omit to start a new query.',
  },
  limit: {
    type: 'integer',
    minimum: 1,
    maximum: EVENTS_MAX_LIMIT,
    description: `Events per request (1-${EVENTS_MAX_LIMIT}, default ${EVENTS_DEFAULT_LIMIT}; larger values are capped).`,
  },
  start_time: {
    type: 'string',
    description: 'Start of the range, RFC 3339 (e.g. 2026-11-01T00:00:00Z). Default: one hour before end_time, or one hour ago. Data is kept for 120 days.',
  },
  end_time: { type: 'string', description: 'End of the range, RFC 3339 (e.g. 2026-11-02T00:00:00Z).' },
};

/** Request body for a feed: either `{cursor}` or a ResetCursor `{limit, start_time?, end_time?}`. */
function feedBody(args: ToolArgs): Record<string, unknown> {
  if (present(args.cursor)) {
    if (present(args.limit) || present(args.start_time) || present(args.end_time)) {
      throw new ArgumentError('"cursor" continues a previous query and cannot be combined with limit, start_time, or end_time. Omit cursor to start a new query.');
    }
    return { cursor: nonEmptyString(args.cursor, 'cursor') };
  }
  const body: Record<string, unknown> = { limit: present(args.limit) ? cappedInt(args.limit, 'limit', EVENTS_MAX_LIMIT) : EVENTS_DEFAULT_LIMIT };
  if (present(args.start_time)) body.start_time = rfc3339(args.start_time, 'start_time');
  if (present(args.end_time)) body.end_time = rfc3339(args.end_time, 'end_time');
  return body;
}

const FEED_PAGING =
  'Returns {cursor, has_more, items}; when has_more is true, call again with that cursor for the next page (no automatic paging). Read-only: the request is a POST only because the query travels in the body.';

/** One of the three Events API feeds. `feature` is the Events token scope it needs. */
function eventsFeed({ name, path, feature, what }: { name: string; path: string; feature: string; what: string }): ToolDef {
  return readTool({
    name,
    description: `${what} Needs an Events token with the ${feature} feature. Returns activity metadata only, never passwords or other secret values. ${FEED_PAGING}`,
    properties: FEED_PROPERTIES,
    handler: (args, creds) => eventsCall(creds, 'POST', path, feedBody(args)),
  });
}

// ---- catalog ----------------------------------------------------------------

export const CATALOG_TOOLS: ToolDef[] = [
  readTool({
    name: '1password_events_introspect',
    description:
      'Check the 1Password Events token: returns the integration uuid, issued_at, the features it may read (auditevents, itemusages, signinattempts) and the account_uuid it was issued for. Use it first to confirm which client account and feeds you can see.',
    handler: (_args, creds) => eventsCall(creds, 'GET', '/api/v2/auth/introspect'),
  }),
  eventsFeed({
    name: '1password_audit_events_list',
    path: '/api/v2/auditevents',
    feature: 'auditevents',
    what: 'List audit events: actions team members performed in the 1Password account (user, group, vault and admin changes), with actor, action, object, session and location.',
  }),
  eventsFeed({
    name: '1password_item_usages_list',
    path: '/api/v2/itemusages',
    feature: 'itemusages',
    what: 'List item usage events: when items in shared vaults were accessed, used or modified, with vault/item UUIDs, user, client and location.',
  }),
  eventsFeed({
    name: '1password_signin_attempts_list',
    path: '/api/v2/signinattempts',
    feature: 'signinattempts',
    what: 'List sign-in attempts and their outcome or failure cause (category, type, country, target user, client, location). Use it for security triage of failed or suspicious sign-ins.',
  }),
  readTool({
    name: '1password_users_list',
    description:
      'List users in the 1Password account (id, email, display_name, state ACTIVE or SUSPENDED, create_time) for license and offboarding review. Returns {results, next_page_token}; pass next_page_token as page_token with the same filter for the next page (no automatic paging). An empty page is {}.',
    properties: {
      filter: { type: 'string', enum: [...USERS_FILTERS], description: 'Only active or only suspended users (case-sensitive). Omit for both.' },
      max_page_size: {
        type: 'integer',
        minimum: 1,
        maximum: USERS_MAX_PAGE_SIZE,
        description: `Users per page (1-${USERS_MAX_PAGE_SIZE}, default 100; larger values are capped). Ignored by 1Password when page_token is set.`,
      },
      page_token: { type: 'string', maxLength: MAX_TOKEN, description: 'next_page_token from the previous response.' },
    },
    handler: (args, creds) => {
      let filter: string | undefined;
      if (present(args.filter)) {
        filter = nonEmptyString(args.filter, 'filter');
        if (!(USERS_FILTERS as readonly string[]).includes(filter)) throw new ArgumentError(`"filter" must be one of: ${USERS_FILTERS.join(', ')}.`);
      }
      return usersGet(creds, '/users', {
        filter,
        max_page_size: present(args.max_page_size) ? cappedInt(args.max_page_size, 'max_page_size', USERS_MAX_PAGE_SIZE) : undefined,
        page_token: present(args.page_token) ? nonEmptyString(args.page_token, 'page_token') : undefined,
      });
    },
  }),
  readTool({
    name: '1password_users_get',
    description: 'Get one user in the 1Password account (id, email, display_name, state, create_time) by user ID.',
    properties: { user_id: { type: 'string', minLength: 1, maxLength: 256, description: 'User ID (26-character uppercase), e.g. from 1password_users_list.' } },
    required: ['user_id'],
    handler: (args, creds) => usersGet(creds, `/users/${pathSegment(args.user_id, 'user_id')}`),
  }),
];
