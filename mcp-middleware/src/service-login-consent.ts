// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

/**
 * User consent that starts at the service: the service logs its user in with
 * its own login, and only then sends them to Helix's consent page, with a pass
 * it signed for that consent request and that user. Helix runs no end-user
 * login and opens the page only with such a pass.
 *
 * 1. `authorizationUrl` is the challenge's `authorizationUrl` function: per
 *    challenge it keeps what the challenge is for (the agent, the tool, the
 *    scopes) under a fresh start id, and answers the service's own page,
 *    `loginUrl?start=<id>`.
 * 2. The service's page logs the user in, however the service does that,
 *    then calls `start(startId, userId)`: the consent request is created at
 *    Helix for that user (who logged in, so there is no separate check of a
 *    named user), the pass is signed, and the answer is the Helix page URL to
 *    redirect to.
 * 3. On Helix's page the user chooses; Helix signs the grant with the user's
 *    own key and sends them back to `returnUrl`. The agent's retry carries the
 *    grant, which {@link consentRetryAuthorizer} verifies.
 *
 * The service never holds a key able to sign as a user.
 */

import { randomBytes } from 'node:crypto';
import { kyaos } from '@helixid/sdk-js';
import type { ChallengeContext, HelixConsentRef } from './needs-authorization.js';

/** What a challenge asked for, kept until the user starts consent at the service. */
export interface ConsentStart {
  agentDid: string;
  tool: string;
  scopes: string[];
  /** Milliseconds since the epoch after which the start id is no longer valid. */
  expiresAt: number;
}

/** Where pending starts are kept. Each is taken once. A multi-instance service passes a shared store. */
export interface ConsentStartStore {
  put(id: string, start: ConsentStart): void | Promise<void>;
  /** The start, removed from the store; undefined when unknown. */
  take(id: string): ConsentStart | undefined | Promise<ConsentStart | undefined>;
}

/** One process's pending starts. */
export class MemoryConsentStartStore implements ConsentStartStore {
  readonly #starts = new Map<string, ConsentStart>();

  put(id: string, start: ConsentStart): void {
    this.#starts.set(id, start);
  }

  take(id: string): ConsentStart | undefined {
    const start = this.#starts.get(id);
    this.#starts.delete(id);
    // Expired ones are dropped as they are met.
    for (const [key, value] of this.#starts) if (value.expiresAt <= Date.now()) this.#starts.delete(key);
    return start;
  }
}

export interface ServiceLoginConsentOptions {
  /** Helix's API base URL, where the consent page lives. */
  helixUrl: string;
  /** This service's DID: the grant's target, and the signer of the consent request and the pass. */
  serviceDid: string;
  /** This service's Signer (the one that signs its response proofs). */
  signer: kyaos.Signer;
  /** The longest the user may allow; the user chooses this or less on Helix's page. */
  windowSeconds: number;
  /** This service's page that logs the user in and calls `start`, e.g. `https://air.example/consent`. */
  loginUrl: string;
  /** Where pending starts are kept; default one process's memory. */
  store?: ConsentStartStore | undefined;
  /** How long a start id stays valid; default 600 s (as long as a consent request at Helix). */
  startTtlSeconds?: number | undefined;
  display?: { serviceName?: string; agentName?: string; logoUrl?: string } | undefined;
  /** Where Helix's page sends the user back, unless `start` names another. */
  returnUrl?: string | undefined;
  fetch?: kyaos.consent.ConsentFetch | undefined;
  /** Milliseconds since the epoch; default `Date.now`. */
  now?: (() => number) | undefined;
}

export interface StartedConsent {
  /**
   * Where to send the logged-in user: Helix's consent page with the pass; or,
   * when the user's live grant already answered the request, the return URL.
   * Undefined when it was reused and no return URL is set: tell the user they
   * can go back to the agent.
   */
  url: string | undefined;
  /** The consent request at Helix. */
  requestId: string;
  /** True when the user had already given this agent a live grant covering the request: no Helix page, no second Allow. */
  reused: boolean;
}

export interface ServiceLoginConsent {
  /**
   * The challenge's `authorizationUrl`: keeps the challenge under a start id and
   * answers this service's page, with the challenge's `helixConsent` (this
   * service's Helix and the start id, which the agent asks Helix about).
   */
  authorizationUrl(context: ChallengeContext): Promise<{ url: string; helixConsent: HelixConsentRef }>;
  /**
   * After this service logged its user in: creates the consent request at
   * Helix for `serviceUserId`, signs the pass, and answers where to redirect.
   * Throws {@link ConsentStartUnknownError} for a start id that is unknown,
   * used or expired.
   */
  start(startId: string, serviceUserId: string, options?: { returnUrl?: string | undefined }): Promise<StartedConsent>;
  /** Withdraws a user's consent (Helix revokes the grant under the user's key). */
  withdraw(consentId: string): Promise<kyaos.consent.WithdrawnConsent>;
}

/** The start id is unknown, already used or expired: the user should go back to the agent and try again. */
export class ConsentStartUnknownError extends Error {
  constructor() {
    super('This consent link is no longer valid: go back to the agent and try again');
    this.name = 'ConsentStartUnknownError';
  }
}

export function createServiceLoginConsent(options: ServiceLoginConsentOptions): ServiceLoginConsent {
  if (!(options.windowSeconds > 0) || !Number.isFinite(options.windowSeconds)) throw new RangeError('createServiceLoginConsent: windowSeconds must be a positive number');
  if (options.signer.did !== options.serviceDid) throw new Error('createServiceLoginConsent: the signer must be the service DID');
  const login = new URL(options.loginUrl);
  if (login.protocol !== 'https:' && login.protocol !== 'http:') throw new Error(`createServiceLoginConsent: loginUrl must be http(s), got ${options.loginUrl}`);
  const ttlSeconds = options.startTtlSeconds ?? 600;
  if (!(ttlSeconds > 0) || !Number.isFinite(ttlSeconds)) throw new RangeError('createServiceLoginConsent: startTtlSeconds must be a positive number');
  const store = options.store ?? new MemoryConsentStartStore();
  const now = options.now ?? Date.now;
  const fetchOption = options.fetch === undefined ? {} : { fetch: options.fetch };

  return {
    async authorizationUrl(context): Promise<{ url: string; helixConsent: HelixConsentRef }> {
      const id = randomBytes(18).toString('base64url');
      await store.put(id, { agentDid: context.agentDid, tool: context.tool, scopes: [...context.scopes], expiresAt: now() + ttlSeconds * 1000 });
      const url = new URL(login);
      url.searchParams.set('start', id);
      return { url: url.toString(), helixConsent: { helixUrl: options.helixUrl.replace(/\/+$/, ''), ref: id } };
    },

    async start(startId, serviceUserId, startOptions = {}): Promise<StartedConsent> {
      if (serviceUserId === '') throw new RangeError('start: serviceUserId names the user this service logged in');
      const pending = typeof startId === 'string' && startId !== '' ? await store.take(startId) : undefined;
      if (pending === undefined || pending.expiresAt <= now()) throw new ConsentStartUnknownError();
      const returnUrl = startOptions.returnUrl ?? options.returnUrl;
      const created = await kyaos.consent.createConsentRequest({
        helixUrl: options.helixUrl,
        signer: options.signer,
        serviceUserId,
        grant: kyaos.consent.unsignedRootGrant({
          agentDid: pending.agentDid,
          serviceDid: options.serviceDid,
          scopes: pending.scopes,
          validUntil: new Date(now() + options.windowSeconds * 1000),
        }),
        ...(options.display === undefined ? {} : { display: options.display }),
        ...(returnUrl === undefined ? {} : { returnUrl }),
        // The agent finds this request by the start id; and a live grant this user already gave the agent answers it at once.
        challengeRef: startId,
        reuseLiveGrant: true,
        ...fetchOption,
        now: now(),
      });
      if (created.status === 'approved') return { url: returnUrl, requestId: created.id, reused: true };
      const pass = await kyaos.consent.signConsentPass({ helixUrl: options.helixUrl, signer: options.signer, requestId: created.id, serviceUserId, now: now() });
      return { url: kyaos.consent.consentPageUrl(options.helixUrl, created.id, pass), requestId: created.id, reused: false };
    },

    withdraw(consentId): Promise<kyaos.consent.WithdrawnConsent> {
      return kyaos.consent.withdrawConsent({ helixUrl: options.helixUrl, signer: options.signer, consentId, ...fetchOption, now: now() });
    },
  };
}
