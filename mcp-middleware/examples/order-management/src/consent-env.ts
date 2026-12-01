// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

import { consentRetryAuthorizer, createServiceLoginConsent, type LocalVerifier, type RetryAuthorization, type RetryAuthorizer, type ServiceLoginConsent } from '@helixid/mcp-middleware';
import type { kyaos } from '@helixid/sdk-js';

/** The variables `readConsentSettings` reads (story L3-H). */
export const CONSENT_VARIABLES = ['KYAOS_HELIX_CONSENT_URL', 'KYAOS_CONSENT_WINDOW_SECONDS', 'KYAOS_CONSENT_USERS', 'KYAOS_CONSENT_SERVICE_NAME'] as const;

export interface ConsentSettings {
  /** Helix's API base URL: the consent page and the consent API. */
  helixUrl: string;
  windowSeconds: number;
  /** The users this sample logs in on its consent page (username → password): demo accounts only. */
  users: Map<string, string>;
  serviceName?: string;
}

function seconds(env: Readonly<Record<string, string | undefined>>, name: string): number | undefined {
  const raw = env[name]?.trim();
  if (!raw) return undefined;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < 1) throw new Error(`${name}: ${raw} is not a positive whole number of seconds`);
  return value;
}

/**
 * Story L3-H from the environment: `KYAOS_HELIX_CONSENT_URL` (Helix's API
 * base) turns the challenge's consent page into Helix's, where the user's own
 * did:key signs the grant, after this service logged the user in on its own
 * consent page; `KYAOS_CONSENT_USERS` (required: the users that page logs in,
 * `name:password,...`, demo accounts), `KYAOS_CONSENT_WINDOW_SECONDS` (the
 * longest the user may allow, default one day; the user chooses this or less
 * on the page) and `KYAOS_CONSENT_SERVICE_NAME` (the pages' branding).
 * Undefined when the URL is unset; throws on anything malformed, or on another
 * variable set without it.
 */
export function readConsentSettings(env: Readonly<Record<string, string | undefined>>): ConsentSettings | undefined {
  const helixUrl = env['KYAOS_HELIX_CONSENT_URL']?.trim();
  if (!helixUrl) {
    const stray = CONSENT_VARIABLES.slice(1).find((name) => env[name]?.trim());
    if (stray !== undefined) throw new Error(`${stray} needs KYAOS_HELIX_CONSENT_URL`);
    return undefined;
  }
  let url: URL;
  try {
    url = new URL(helixUrl);
  } catch {
    throw new Error(`KYAOS_HELIX_CONSENT_URL: ${helixUrl} is not a URL`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('KYAOS_HELIX_CONSENT_URL must be http(s)');
  const windowSeconds = seconds(env, 'KYAOS_CONSENT_WINDOW_SECONDS') ?? 86_400;
  const users = new Map<string, string>();
  for (const entry of (env['KYAOS_CONSENT_USERS'] ?? '').split(',').map((item) => item.trim()).filter((item) => item.length > 0)) {
    const at = entry.indexOf(':');
    if (at < 1 || at === entry.length - 1) throw new Error(`KYAOS_CONSENT_USERS: ${entry} is not name:password`);
    users.set(entry.slice(0, at), entry.slice(at + 1));
  }
  if (users.size === 0) throw new Error('KYAOS_HELIX_CONSENT_URL needs KYAOS_CONSENT_USERS: consent starts with this service logging its user in');
  const serviceName = env['KYAOS_CONSENT_SERVICE_NAME']?.trim();
  return {
    helixUrl: helixUrl.replace(/\/+$/, ''),
    windowSeconds,
    users,
    ...(serviceName ? { serviceName } : {}),
  };
}

/**
 * The challenge's consent page (this service's own, `loginUrl`), the step after
 * its login (`start`: the Helix page with the pass), and the retry authorizer;
 * the verifier is read when a retry arrives.
 */
export function consentFromSettings(
  settings: ConsentSettings,
  serviceDid: string,
  signer: kyaos.Signer,
  verifierOf: () => Pick<LocalVerifier, 'verify'> | undefined,
  loginUrl: string,
): { authorizationUrl: ServiceLoginConsent['authorizationUrl']; start: (startId: string, username: string) => Promise<string | undefined>; authorizer: RetryAuthorizer } {
  const consent = createServiceLoginConsent({
    helixUrl: settings.helixUrl,
    serviceDid,
    signer,
    windowSeconds: settings.windowSeconds,
    loginUrl,
    ...(settings.serviceName === undefined ? {} : { display: { serviceName: settings.serviceName } }),
  });
  return {
    authorizationUrl: consent.authorizationUrl,
    start: async (startId, username) => (await consent.start(startId, username)).url,
    authorizer: async (input): Promise<RetryAuthorization> => {
      const verifier = verifierOf();
      if (verifier === undefined) throw new Error('no local verifier: the retry cannot be verified here');
      return consentRetryAuthorizer(verifier)(input);
    },
  };
}

export function describeConsent(settings: ConsentSettings | undefined): string {
  if (settings === undefined) return 'off (set KYAOS_HELIX_CONSENT_URL)';
  return `Helix ${settings.helixUrl}, window ${settings.windowSeconds} s, sign-in at /consent for ${settings.users.size} demo user${settings.users.size === 1 ? '' : 's'}`;
}

/** Per-tool settings, as the middleware takes them. */
export type ToolSettings = Record<string, { minimumLevel?: 'L1' | 'L2' | 'L3'; requireDelegation?: boolean }>;

/**
 * With Helix consent on, every tool needs the user's consent: the agent's own
 * base visas do not cover it, only a grant from a consent (or a chain it
 * starts) does. Without this, an agent holding the scope calls on its own
 * authority and the consent page is never shown. Other per-tool settings stay.
 */
export function requireConsentFor(tools: ToolSettings | undefined, toolNames: readonly string[]): ToolSettings {
  const result: ToolSettings = { ...(tools ?? {}) };
  for (const tool of toolNames) result[tool] = { ...result[tool], requireDelegation: true };
  return result;
}
