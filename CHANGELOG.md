# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Added

- Read-only MCP server for 1Password Business/Enterprise (WYREAI-437), with stdio and stateless streamable HTTP (Conduit gateway) transports.
- Six read-tier tools, one per documented read endpoint. Events API: token introspection, audit events, item usages, and sign-in attempts. Users API: list users and get a user.
- Pagination passthrough with no automatic paging. Events feeds take a ResetCursor (`limit`, `start_time`, `end_time`) or `cursor` alone and return `cursor`/`has_more`. Users list takes `filter`, `max_page_size`, and `page_token` and returns `next_page_token`. Limits are capped at the vendor maximum (1000).
- Vendor errors surface as tool errors with HTTP status, vendor code, message, `Retry-After` on 429, and `X-Request-Id` when present.

### Security

- Fixed regional hosts (`us`, `ent`, `ca`, `eu`) are chosen by region code only; there is no base-URL setting, header, or argument. Every built URL is checked to stay on a known 1Password origin at exactly the expected path.
- Users API tokens are minted per call and refused unless their scope is exactly `users.view`, so an OAuth application that can suspend or reactivate users is never used.
- Redirects are never followed (`redirect: "manual"`; any 3xx is an error).
- The user ID is validated and percent-encoded. The account ID comes only from the credential.
- Gateway mode (`AUTH_MODE=gateway`) reads credentials only from `X-OnePassword-Region`, `X-OnePassword-Events-Token`, `X-OnePassword-Client-Id`, `X-OnePassword-Client-Secret`, and `X-OnePassword-Account-Id`, and never from the environment. The process is locked to gateway mode once the HTTP server starts.
- Events tokens, client secrets, and minted access tokens are redacted from tool output, tool errors, and logs.
- The HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, fail-closed `CONDUIT_S2S_SECRET` (32+ characters, no placeholders), `X-Conduit-Tool-Tiers` that can only narrow (empty header = zero tools), a 1 MiB request cap, and bounded upstream bodies.
- Env vars use the `ONEPASSWORD_` prefix because `1PASSWORD_` is not a valid shell or Kubernetes variable name.
