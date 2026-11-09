import { CredentialError } from './types.js';

/**
 * The only hosts this server ever calls, one pair per 1Password region
 * (https://www.1password.dev/events-api/servers.md and
 * https://www.1password.dev/users-api/conventions.md). The region comes from
 * the tenant's credential; the hosts never do.
 */
export const REGIONS = {
  us: { events: 'https://events.1password.com', api: 'https://api.1password.com' },
  ent: { events: 'https://events.ent.1password.com', api: 'https://api.ent.1password.com' },
  ca: { events: 'https://events.1password.ca', api: 'https://api.1password.ca' },
  eu: { events: 'https://events.1password.eu', api: 'https://api.1password.eu' },
} as const;

export type Region = keyof typeof REGIONS;
export type RegionHosts = (typeof REGIONS)[Region];

export const REGION_NAMES = Object.keys(REGIONS) as Region[];

/** Every origin a request may go to. buildUrl refuses anything else. */
export const ALLOWED_ORIGINS: ReadonlySet<string> = new Set(Object.values(REGIONS).flatMap((h) => [h.events, h.api]));

/** Trimmed, case-insensitive region code to its fixed hosts. */
export function regionHosts(raw: string | undefined): RegionHosts {
  const value = (raw ?? '').trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(REGIONS, value)) {
    throw new CredentialError(
      `Unknown 1Password region. Use one of: ${REGION_NAMES.join(', ')} (us = 1password.com, ent = ent.1password.com, ca = 1password.ca, eu = 1password.eu).`,
    );
  }
  return REGIONS[value as Region];
}
