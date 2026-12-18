// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// Sign-in for MCP clients using HelixID as their OAuth authorization server: Helix sends the user to the
// provider's login page with ?helix_authorization=<id>; after its login the provider signs a login assertion
// for that authorization and user and redirects the browser back to Helix with it.
import { describe, expect, it } from 'vitest';
import { buildDIDDocument, kyaos, generateKeyPair } from '@helixid/sdk-js';
import { HELIX_AUTHORIZATION_PARAM, createHelixOAuthLogin } from '../src/helix-oauth-login.js';

const HELIX = 'https://helix.example';
const SERVICE = 'did:web:orders.example:services:aa';
const keys = generateKeyPair();
const signer = new kyaos.EnvSigner({ did: SERVICE, envVar: 'K', env: { K: keys.privateKey } });
const serviceDocument = buildDIDDocument(SERVICE, keys.publicKey);

const decode = (jws: string, part: 0 | 1): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[part]!, 'base64url').toString('utf8')) as Record<string, unknown>;

describe('createHelixOAuthLogin', () => {
  it('reads the authorization id Helix put on the login page URL', () => {
    const login = createHelixOAuthLogin({ helixUrl: HELIX, serviceDid: SERVICE, signer });
    expect(HELIX_AUTHORIZATION_PARAM).toBe('helix_authorization');
    expect(login.authorizationIdOf('/login?helix_authorization=az-1&x=1')).toBe('az-1');
    expect(login.authorizationIdOf(new URL('https://orders.example/login?helix_authorization=az-2'))).toBe('az-2');
    expect(login.authorizationIdOf(new URLSearchParams({ helix_authorization: 'az-3' }))).toBe('az-3');
    expect(login.authorizationIdOf('/login')).toBeUndefined();
    expect(login.authorizationIdOf('/login?helix_authorization=')).toBeUndefined();
  });

  it('signs the login assertion with the service DID and answers the Helix URL to redirect to', async () => {
    const now = Date.parse('2026-12-18T10:00:00Z');
    const login = createHelixOAuthLogin({ helixUrl: `${HELIX}/`, serviceDid: SERVICE, signer, ttlSeconds: 60, now: () => now });
    const { url } = await login.complete('az-1', 'user-42');

    const target = new URL(url);
    expect(`${target.origin}${target.pathname}`).toBe(`${HELIX}/oauth/authorize/login`);
    const assertion = target.searchParams.get('assertion')!;
    expect(decode(assertion, 0)).toMatchObject({ typ: 'helix-oauth-login+jwt', alg: 'EdDSA' });
    expect(decode(assertion, 1)).toMatchObject({
      iss: SERVICE,
      aud: `${HELIX}/oauth/authorize/login`,
      authorizationId: 'az-1',
      serviceUserId: 'user-42',
      iat: now / 1000,
      exp: now / 1000 + 60,
    });
    // Helix checks it against the service's DID document: the signature verifies with the service's key.
    const { payload } = await kyaos.verifyJwsByKid(assertion, async (did: string) => (did === SERVICE ? serviceDocument : null) as never, { expectedDid: SERVICE });
    expect(payload).toMatchObject({ authorizationId: 'az-1' });
  });

  it('refuses a missing helixUrl, a non-http one, and a signer that is not the service', () => {
    expect(() => createHelixOAuthLogin({ helixUrl: '', serviceDid: SERVICE, signer })).toThrow(/helixUrl is required/);
    expect(() => createHelixOAuthLogin({ helixUrl: 'ftp://helix.example', serviceDid: SERVICE, signer })).toThrow(/http\(s\)/);
    expect(() => createHelixOAuthLogin({ helixUrl: HELIX, serviceDid: 'did:web:other.example', signer })).toThrow(/signer must be the service DID/);
  });

  it('passes on the signer\'s refusal of an empty user or authorization', async () => {
    const login = createHelixOAuthLogin({ helixUrl: HELIX, serviceDid: SERVICE, signer });
    await expect(login.complete('az-1', '')).rejects.toThrow(/logged-in user/);
    await expect(login.complete('', 'user-42')).rejects.toThrow(/helix_authorization/);
  });
});
