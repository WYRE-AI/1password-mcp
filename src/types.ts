/**
 * One tenant's 1Password credential set. Region picks the fixed hosts; the
 * Events token serves the Events API tools, and the OAuth client plus account
 * ID serve the Users API tools. Either half may be absent; a tool that needs
 * the missing half refuses with a clear error.
 */
export interface OnePasswordCredentials {
  region: string;
  eventsToken?: string;
  clientId?: string;
  clientSecret?: string;
  accountId?: string;
}

/** Caller-supplied arguments failed validation. Never reaches 1Password. */
export class ArgumentError extends Error {}

/** A credential is missing or malformed. Messages never contain the credential. */
export class CredentialError extends Error {}

/** Any non-2xx, redirect, oversized, malformed, or unreachable upstream response. */
export class OnePasswordApiError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly requestId?: string,
  ) {
    super(message);
  }
}
