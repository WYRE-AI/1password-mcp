import { regionHosts, type RegionHosts } from './regions.js';
import { CredentialError, type OnePasswordCredentials } from './types.js';
import { pathSegment } from './validate.js';

/** Where each credential comes from, named in every "missing" error so the fix is obvious in either mode. */
const SOURCES = {
  eventsToken: 'X-OnePassword-Events-Token header in gateway mode, ONEPASSWORD_EVENTS_TOKEN otherwise',
  users:
    'X-OnePassword-Client-Id, X-OnePassword-Client-Secret and X-OnePassword-Account-Id headers in gateway mode; ONEPASSWORD_CLIENT_ID, ONEPASSWORD_CLIENT_SECRET and ONEPASSWORD_ACCOUNT_ID otherwise',
};

/** Restricted to visible ASCII so a credential can never inject header lines. Errors never include the value. */
function visibleAscii(raw: string, what: string): string {
  const value = raw.trim();
  if (!/^[\x21-\x7e]+$/.test(value)) throw new CredentialError(`The ${what} contains invalid characters.`);
  return value;
}

export interface EventsAuth {
  hosts: RegionHosts;
  token: string;
}

/** Region hosts plus the Events API bearer token, or a CredentialError naming what is missing. */
export function eventsAuth(creds: OnePasswordCredentials): EventsAuth {
  const hosts = regionHosts(creds.region);
  if (!creds.eventsToken?.trim()) {
    throw new CredentialError(`This tool uses the 1Password Events API and needs an Events token (${SOURCES.eventsToken}).`);
  }
  return { hosts, token: visibleAscii(creds.eventsToken, '1Password Events token') };
}

export interface UsersAuth {
  hosts: RegionHosts;
  clientId: string;
  clientSecret: string;
  /** Already validated and percent-encoded for use as a path segment. */
  accountSegment: string;
}

/** Region hosts plus the Users API OAuth client and account, or a CredentialError naming what is missing. */
export function usersAuth(creds: OnePasswordCredentials): UsersAuth {
  const hosts = regionHosts(creds.region);
  if (!creds.clientId?.trim() || !creds.clientSecret?.trim() || !creds.accountId?.trim()) {
    throw new CredentialError(`This tool uses the 1Password Users API and needs a users.view OAuth client and the account ID (${SOURCES.users}).`);
  }
  const clientId = visibleAscii(creds.clientId, '1Password OAuth client ID');
  if (clientId.includes(':')) throw new CredentialError('The 1Password OAuth client ID must not contain ":".');
  return {
    hosts,
    clientId,
    clientSecret: visibleAscii(creds.clientSecret, '1Password OAuth client secret'),
    accountSegment: pathSegment(creds.accountId, 'account ID'),
  };
}
