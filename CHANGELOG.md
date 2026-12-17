# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Fixed

- JWT redaction runs in linear time. The `eyJ...\....\....` regex retried from every `eyJ` of a long run and was quadratic (128k characters of `eyJ` repeated took about 11 s); a single-pass scanner replaces it, and 4M characters of hostile input now take under 50 ms.
- A JWT glued straight onto the previous one (no separator) is fully redacted; before, the second token's payload and signature leaked.
- Output cut at the response cap keeps its paging fields (`cursor`, `has_more`, `next_page_token`): they are moved to the front before cutting, so a large Users API page no longer loses `next_page_token`.
- The HTTP transport answers 400 to a request target that is not a valid URL (e.g. `//h:99999/`). Before, the URL parse threw outside any handler and the unhandled rejection crashed the process.

### Added

- Read-only MCP server for 1Password Business/Enterprise (WYREAI-437), with stdio and stateless streamable HTTP (Conduit gateway) transports.
- Six read-tier tools, one per documented read endpoint. Events API: token introspection, audit events, item usages, and sign-in attempts. Users API: list users and get a user.
- Pagination passthrough with no automatic paging. Events feeds take a ResetCursor (`limit`, `start_time`, `end_time`) or `cursor` alone and return `cursor`/`has_more`. Users list takes `filter`, `max_page_size`, and `page_token` and returns `next_page_token`. Limits are capped at the vendor maximum (1000).
- Vendor errors surface as tool errors with HTTP status, vendor code, message, `Retry-After` on 429, and `X-Request-Id` when present.

### Security


- Bump vite to 7.3.8 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
- Fixed regional hosts (`us`, `ent`, `ca`, `eu`) are chosen by region code only; there is no base-URL setting, header, or argument. Every built URL is checked to stay on a known 1Password origin at exactly the expected path.
- Users API tokens are minted per call and refused unless their scope is exactly `users.view`, so an OAuth application that can suspend or reactivate users is never used.
- Redirects are never followed (`redirect: "manual"`; any 3xx is an error).
- The user ID is validated and percent-encoded. The account ID comes only from the credential.
- Gateway mode (`AUTH_MODE=gateway`) reads credentials only from `X-OnePassword-Region`, `X-OnePassword-Events-Token`, `X-OnePassword-Client-Id`, `X-OnePassword-Client-Secret`, and `X-OnePassword-Account-Id`, and never from the environment. The process is locked to gateway mode once the HTTP server starts.
- Events tokens, client secrets, and minted access tokens are redacted from tool output, tool errors, and logs.
- The HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, fail-closed `CONDUIT_S2S_SECRET` (32+ characters, no placeholders), `X-Conduit-Tool-Tiers` that can only narrow (empty header = zero tools), a 1 MiB request cap, and bounded upstream bodies.
- Env vars use the `ONEPASSWORD_` prefix because `1PASSWORD_` is not a valid shell or Kubernetes variable name.

### Changed

- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

