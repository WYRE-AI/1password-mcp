# 1Password MCP Server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for 1Password Business and Enterprise accounts. It gives an MSP the security view of a client's 1Password account: what admins changed, which shared-vault items were used, who failed to sign in, and who has a seat.

It talks to two official APIs on fixed regional hosts:

- **[Events API](https://www.1password.dev/events-api/)**: activity metadata only. It never returns passwords or other secret values.
- **[Users API](https://www.1password.dev/users-api/)** (optional): user inventory, with an OAuth client limited to `users.view`.

Nothing here can create, change, suspend, or delete anything. Vault contents (1Password Connect) are out of scope.

## Tools

| # | Tool | Endpoint | Needs |
| --- | --- | --- | --- |
| 1 | `1password_events_introspect` | `GET /api/v2/auth/introspect` | Events token |
| 2 | `1password_audit_events_list` | `POST /api/v2/auditevents` | Events token with `auditevents` |
| 3 | `1password_item_usages_list` | `POST /api/v2/itemusages` | Events token with `itemusages` |
| 4 | `1password_signin_attempts_list` | `POST /api/v2/signinattempts` | Events token with `signinattempts` |
| 5 | `1password_users_list` | `GET /v1/accounts/{account}/users` | Users API client (`users.view`) + account ID |
| 6 | `1password_users_get` | `GET /v1/accounts/{account}/users/{user}` | Users API client (`users.view`) + account ID |

The three Events feeds are `POST` because the query travels in the body. They only read.

The whole catalog is in [`src/tools/catalog.ts`](src/tools/catalog.ts).

**Pagination.** Nothing pages automatically.
- Events feeds: the first call sends a ResetCursor (`limit` 1-1000, default 100, plus optional RFC 3339 `start_time` and `end_time`). Each response has `cursor`, `has_more`, and `items`. To get the next page, call again with `cursor` alone.
- `1password_users_list`: takes `filter` (`user.isActive()` or `user.isSuspended()`, case-sensitive), `max_page_size` (1-1000), and `page_token`. Responses carry `next_page_token`.
- Limits above the vendor maximum are capped.

**Parameters.** The user ID is validated (no `.`, `..`, `/`, `\`, encoded separators, or control characters) and percent-encoded. The account ID always comes from the credential, never from a tool argument. No documented read endpoint takes an array, so there is no array encoding.

**Errors.** Vendor errors come back as tool errors (`isError: true`). They include the HTTP status, the vendor `code` or `error`, the message, `Retry-After` on 429, and `X-Request-Id` when present. 1Password does not document a request-id header.

## Credentials

One credential set per client account. Pick the region, then supply either half or both.

| Setting | Gateway header | Env var (stdio / `AUTH_MODE=env`) |
| --- | --- | --- |
| Region: `us` (1password.com), `ent` (ent.1password.com), `ca` (1password.ca), `eu` (1password.eu) | `X-OnePassword-Region` | `ONEPASSWORD_REGION` |
| Events Reporting token | `X-OnePassword-Events-Token` | `ONEPASSWORD_EVENTS_TOKEN` |
| Users API OAuth client ID | `X-OnePassword-Client-Id` | `ONEPASSWORD_CLIENT_ID` |
| Users API OAuth client secret | `X-OnePassword-Client-Secret` | `ONEPASSWORD_CLIENT_SECRET` |
| Account ID (26 characters) | `X-OnePassword-Account-Id` | `ONEPASSWORD_ACCOUNT_ID` |

Env vars use the `ONEPASSWORD_` prefix because `1PASSWORD_...` is not a valid shell or Kubernetes/Azure Container Apps variable name.

**Events token.** An owner or admin creates it at 1Password.com > Integrations > Events Reporting. Scope it only to the features needed, and set a 90- or 180-day expiry; the default is never.

**Users API client.** Create an OAuth application with only "View users" (`users.view`). Scopes cannot be changed after creation. The server mints a 15-minute token for each call (`POST /v1/oauth/token`, HTTP Basic, `grant_type=client_credentials`). It refuses the token unless its `scope` is exactly `users.view`. An application that can also suspend or reactivate users is rejected before any Users API call.

| Mode | Where credentials come from |
| --- | --- |
| stdio | `ONEPASSWORD_*` |
| HTTP, `AUTH_MODE=env` | `ONEPASSWORD_*`. Startup refuses an unknown region or no usable credential. |
| HTTP, `AUTH_MODE=gateway` (container default) | The `X-OnePassword-*` headers on each request, **only**. A request needs the region plus at least one credential header, or it gets 401. The environment is never read, a tool missing its half of the credentials errors instead of borrowing env values, and the process stays locked to gateway mode once started. |

Upstream requests send `Authorization: Bearer <token>`, `accept: application/json`, and `user-agent: 1password-mcp/<version>`. The Events feeds also send `content-type: application/json`. Redirects are never followed.

## Tool tiers

All tools are tier `read`, and `read` is the default (`ONEPASSWORD_TOOL_TIERS=read`). Conduit's `X-Conduit-Tool-Tiers` header can only narrow the set. A present-but-empty (or non-`read`) header exposes zero tools.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `ONEPASSWORD_REGION` and the credential vars | unset | See [Credentials](#credentials). Ignored in gateway mode. |
| `ONEPASSWORD_TOOL_TIERS` | `read` | Comma-separated tiers. Only `read` is valid. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. The image sets `http`. |
| `AUTH_MODE` | `env` | `env` or `gateway`. The image sets `gateway`. |
| `MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind address. The image sets `0.0.0.0`. |
| `MCP_HTTP_PORT` | `8080` | HTTP port. |
| `MCP_ALLOWED_HOSTS` | unset | Optional `Host` header allowlist for `/mcp`. |
| `CONDUIT_S2S_SECRET` | unset | Required for HTTP. 32+ characters, not a placeholder (`openssl rand -hex 32`). Never logged. |
| `MCP_ALLOW_INSECURE_DEV` | unset | `1` = local development without S2S; binds 127.0.0.1 only. |
| `ONEPASSWORD_REQUEST_TIMEOUT_MS` | `30000` | Upstream request timeout (max 120000). |
| `ONEPASSWORD_MAX_RESPONSE_CHARS` | `60000` | Tool output cap (redacted first, then truncated). |
| `ONEPASSWORD_MAX_UPSTREAM_BYTES` | `4194304` (4 MiB) | Upstream body cap, enforced while streaming (max 128 MiB). |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs go to stderr and are redacted. |

See [`.env.example`](.env.example).

## Running

### stdio

```bash
npm ci --ignore-scripts && npm run build
ONEPASSWORD_REGION=us ONEPASSWORD_EVENTS_TOKEN=... node dist/index.js
```

### HTTP (behind the Conduit gateway)

```bash
docker build --platform linux/amd64 -t 1password-mcp .
CONDUIT_S2S_SECRET=$(openssl rand -hex 32) docker compose up
```

`/health` is unauthenticated liveness. `/mcp` requires a valid `X-Gateway-S2S` signature, accepts `POST` only, and is stateless (one server per request, JSON responses), so a tool call always runs inside its own request's credentials.

## Rate limits and data window

- Events API: 600 requests per minute and 30,000 per hour. Data is kept for 120 days.
- Users API list users: 100 requests per minute and 6,000 per hour. Each Users tool call also makes one token request.

On 429 the tool error includes `Retry-After`.

## Security

- **Fixed hosts.** Only the eight regional origins in [`src/regions.ts`](src/regions.ts) are reachable. Every built URL is checked to stay on one of them at exactly the expected path. There is no base-URL setting, header, or argument.
- **Read-only.** Only the six endpoints above are called. Users API `:suspend`/`:reactivate` and all of Connect are never exposed.
- **Credentials.** Credentials are restricted to visible ASCII (no header injection). Events tokens never go to the Users API, and client credentials never go to the Events API.
- **Redaction.** Credentials and minted access tokens are redacted from tool output, tool errors, and logs. This covers exact matches for env and per-request values, plus `Bearer`/`Basic` and JWT-shaped strings.
- **Limits.** Upstream bodies are bounded while streaming. Request bodies to `/mcp` are capped at 1 MiB.
- **Container.** Non-root, digest-pinned base image, `npm ci --ignore-scripts`, no secret build args or env.

## Development

```bash
npm ci --ignore-scripts
npm run build
npm test            # vitest, no network
npm run lint
npm run lint:destructive
npm run typecheck
npm run smoke       # spawns dist/index.js over stdio, no network
```

## Verifying the image

Release images on `ghcr.io/wyre-ai/1password-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/1password-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/1password-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.

## License

Apache-2.0
