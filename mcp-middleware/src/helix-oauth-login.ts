// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

/**
 * Sign-in for MCP clients that use HelixID as their OAuth authorization
 * server, on the provider's side. Helix runs no end-user login: when an MCP
 * client sends a user to Helix's `/oauth/authorize`, Helix sends the browser
 * on to the login page registered for the provider's OAuth resource, with
 * `?helix_authorization=<id>`.
 *
 * 1. The provider's page logs the user in, however the provider does that.
 * 2. It then calls `complete(authorizationId, serviceUserId)`: the login
 *    assertion (`helix-oauth-login+jwt`) is signed with the service's DID key
 *    and the answer is the Helix URL to redirect the browser to.
 * 3. Helix checks the assertion, finds or creates the user's agent for that
 *    client, shows its consent page (skipped while a live grant covers the
 *    scopes), and returns an authorization code to the client.
 *
 * The provider never holds a key able to sign as the user, and Helix never
 * stores the user id: only a hash of it with the service DID (the token's `sub`).
 */

import { kyaos } from '@helixid/sdk-js';

/** The query parameter Helix adds to the login page: the authorization the user is signing in for. */
export const HELIX_AUTHORIZATION_PARAM = kyaos.consent.OAUTH_AUTHORIZATION_PARAM;

export interface HelixOAuthLoginOptions {
  /** Helix's API base URL: the authorization server's issuer. Required: there is no default. */
  helixUrl: string;
  /** The service the OAuth resource is registered for: the assertion's signer. */
  serviceDid: string;
  /** That service's Signer (the one that signs its response proofs). */
  signer: kyaos.Signer;
  /** How long each assertion lives, 1 to 120 seconds; default 120. */
  ttlSeconds?: number | undefined;
  /** Milliseconds since the epoch; default `Date.now`. */
  now?: (() => number) | undefined;
}

export interface HelixOAuthLogin {
  /**
   * The authorization id on a request to the login page (its URL, or its
   * query as `URLSearchParams`), or undefined when the request names none: the
   * page was not opened by Helix.
   */
  authorizationIdOf(request: string | URL | URLSearchParams): string | undefined;
  /**
   * After the provider logged its user in: signs the login assertion for
   * `authorizationId` and `serviceUserId` and answers where to redirect the
   * browser (Helix's `/oauth/authorize/login`).
   */
  complete(authorizationId: string, serviceUserId: string): Promise<{ url: string }>;
}

export function createHelixOAuthLogin(options: HelixOAuthLoginOptions): HelixOAuthLogin {
  if (typeof options.helixUrl !== 'string' || options.helixUrl.trim() === '') {
    throw new Error('createHelixOAuthLogin: helixUrl is required (the Helix API your OAuth resource is registered with)');
  }
  const helix = new URL(options.helixUrl);
  if (helix.protocol !== 'https:' && helix.protocol !== 'http:') throw new Error(`createHelixOAuthLogin: helixUrl must be http(s), got ${options.helixUrl}`);
  if (options.signer.did !== options.serviceDid) throw new Error('createHelixOAuthLogin: the signer must be the service DID');
  const helixUrl = options.helixUrl.trim().replace(/\/+$/, '');
  const now = options.now ?? Date.now;

  return {
    authorizationIdOf(request): string | undefined {
      const params =
        request instanceof URLSearchParams ? request : request instanceof URL ? request.searchParams : new URL(request, 'http://login.invalid').searchParams;
      const id = params.get(HELIX_AUTHORIZATION_PARAM);
      return id === null || id === '' ? undefined : id;
    },

    async complete(authorizationId, serviceUserId): Promise<{ url: string }> {
      const assertion = await kyaos.consent.signOAuthLoginAssertion({
        helixUrl,
        signer: options.signer,
        authorizationId,
        serviceUserId,
        ...(options.ttlSeconds === undefined ? {} : { ttlSeconds: options.ttlSeconds }),
        now: now(),
      });
      return { url: kyaos.consent.oauthLoginUrl(helixUrl, assertion) };
    },
  };
}
