// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// User consent, the SDK's side: consent requests and withdrawals (service); the grant the user signed, the
// grants read back from Helix, and the whole loop in one call (agent). Against a stand-in for Helix's consent
// API that signs real grants with a did:key, and a stand-in service that signs its challenges.
import { describe, expect, it, vi } from 'vitest';
import { generateKeyPair } from '../../../src/index.js';
import { publicKeyToMultibase } from '../../../src/core/keys.js';
import { ConsentFlowError } from '../../../src/core/HelixError.js';
import { signAttestationDocument } from '../../../src/core/credential-store.js';
import { buildDIDDocument } from '../../../src/core/did.js';
import {
  DELEGATION_CHAIN_META_KEY,
  EnvSigner,
  NEEDS_AUTHORIZATION,
  RESPONSE_PROOF_ENVELOPE_PROFILE,
  RESPONSE_PROOF_META_KEY,
  consent,
  hashRequest,
  hashResponse,
  proofPayload,
  readJwsHeader,
  signJws,
  verifyJwsByKid,
  type ProofMeta,
  type ProofRequest,
} from '../../../src/core/kyaos/index.js';
import { didKeyDocument } from '../../../src/core/kyaos/verifier/resolve.js';

const HELIX = 'https://helix.example';
const SERVICE = 'did:web:shop.example:services:aa';
const AGENT = 'did:web:helix.example:agents:bb';

function didKeySigner(): EnvSigner {
  const keys = generateKeyPair();
  return new EnvSigner({ did: `did:key:${publicKeyToMultibase(keys.publicKey)}`, envVar: 'K', env: { K: keys.privateKey } });
}

const user = didKeySigner();
const agentSigner = new EnvSigner({ did: AGENT, envVar: 'K', env: { K: generateKeyPair().privateKey } });
const serviceKeys = generateKeyPair();
const serviceSigner = new EnvSigner({ did: SERVICE, envVar: 'K', env: { K: serviceKeys.privateKey } });
const serviceDocument = buildDIDDocument(SERVICE, serviceKeys.publicKey);
const resolveDid = async (did: string) => (did === SERVICE ? serviceDocument : null);

let counter = 0;
async function hop(overrides: { issuer?: EnvSigner; invoker?: string; target?: string; validUntil?: string; allowedAction?: string[]; parent?: string; origin?: Record<string, unknown> } = {}) {
  counter += 1;
  const signer = overrides.issuer ?? user;
  const target = overrides.target ?? SERVICE;
  const id = `urn:zcap:${counter}`;
  return signAttestationDocument(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2', 'https://w3id.org/security/zcap/v1', 'https://kya-os.org/ns/delegation/v1'],
      id,
      type: ['VerifiableCredential', 'DelegationCredential'],
      issuer: signer.did,
      validUntil: overrides.validUntil ?? new Date(Date.now() + 3_600_000).toISOString(),
      credentialSubject: {
        id,
        invoker: overrides.invoker ?? AGENT,
        parentCapability: overrides.parent ?? target,
        invocationTarget: target,
        allowedAction: overrides.allowedAction ?? ['orders:read'],
        // As Helix signs a grant: on behalf of the user who issued it.
        ...(overrides.origin ?? { onBehalfOf: signer.did, issuerType: 'user' }),
      },
      credentialStatus: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '0', statusListCredential: `${HELIX}/v1/status-list/x` },
    },
    signer,
    new Date().toISOString(),
  );
}

type Answer = { status: number; body: unknown };
function helix(routes: Record<string, (body: Record<string, unknown> | undefined) => Answer | Promise<Answer>>) {
  const calls: Array<{ url: string; method: string; request?: string }> = [];
  const fetch: consent.ConsentFetch = vi.fn(async (url, init) => {
    const body = init?.body === undefined ? undefined : (JSON.parse(init.body) as Record<string, unknown>);
    calls.push({ url, method: init?.method ?? 'GET', ...(body === undefined ? {} : { request: body['request'] as string }) });
    const route = routes[`${init?.method ?? 'GET'} ${url}`];
    const answer = route === undefined ? { status: 404, body: { error: { code: 'NOT_FOUND', message: url } } } : await route(body);
    return { ok: answer.status < 300, status: answer.status, json: async () => answer.body };
  });
  return { fetch, calls };
}

const claimsOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;

describe('service side', () => {
  it('fills the unsigned root grant from its catalog', () => {
    expect(consent.unsignedRootGrant({ agentDid: AGENT, serviceDid: SERVICE, scopes: ['a', 'b'], validUntil: new Date('2027-01-01T00:00:00Z'), caveats: [{ type: 'Expiry' }] })).toEqual({
      validUntil: '2027-01-01T00:00:00.000Z',
      credentialSubject: { invoker: AGENT, invocationTarget: SERVICE, parentCapability: SERVICE, allowedAction: ['a', 'b'], caveats: [{ type: 'Expiry' }] },
    });
    expect(consent.unsignedRootGrant({ agentDid: AGENT, serviceDid: SERVICE, scopes: ['a'], validUntil: '2027-01-01T00:00:00Z' })).toMatchObject({ validUntil: '2027-01-01T00:00:00Z' });
  });

  it('signs the consent request as the service and returns the consent page URL', async () => {
    const page = `${HELIX}/consent/abc`;
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/requests`]: () => ({ status: 201, body: { id: 'abc', authorizationUrl: page, resultUrl: `${HELIX}/v1/consent/requests/abc`, expiresAt: 1, status: 'pending' } }) });
    const grant = consent.unsignedRootGrant({ agentDid: AGENT, serviceDid: SERVICE, scopes: ['orders:read'], validUntil: new Date(Date.now() + 86_400_000) });
    const created = await consent.createConsentRequest({ helixUrl: `${HELIX}/`, signer: serviceSigner, serviceUserId: 'u1', grant, display: { serviceName: 'Shop' }, returnUrl: 'https://shop.example/back', fetch });
    expect(created.authorizationUrl).toBe(page);
    const jws = calls[0]!.request!;
    expect(readJwsHeader(jws).typ).toBe(consent.CONSENT_REQUEST_TYP);
    expect(claimsOf(jws)).toMatchObject({ iss: SERVICE, aud: `${HELIX}/v1/consent/requests`, serviceUserId: 'u1', grant, display: { serviceName: 'Shop' }, returnUrl: 'https://shop.example/back' });
    expect(claimsOf(jws)['jti']).toMatch(/^urn:uuid:/);
    // No key material in the request (rule 7).
    expect(jws).not.toMatch(/privateKey|"d":/);
    const bare = await consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u1', grant, fetch, now: Date.now() });
    expect(claimsOf(calls[1]!.request!)).not.toHaveProperty('display');
    expect(bare.id).toBe('abc');
  });

  it('surfaces a refusal and a malformed answer', async () => {
    const grant = consent.unsignedRootGrant({ agentDid: AGENT, serviceDid: SERVICE, scopes: ['x'], validUntil: new Date(Date.now() + 1000) });
    const refused = helix({ [`POST ${HELIX}/v1/consent/requests`]: () => ({ status: 403, body: { error: { code: 'CONSENT_SERVICE_UNKNOWN', message: 'unknown' } } }) });
    await expect(consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u', grant, fetch: refused.fetch })).rejects.toMatchObject({ reason: 'consent_request_refused', httpStatus: 403, helixCode: 'CONSENT_SERVICE_UNKNOWN', message: expect.stringContaining('CONSENT_SERVICE_UNKNOWN') });
    const odd = helix({ [`POST ${HELIX}/v1/consent/requests`]: () => ({ status: 201, body: {} }) });
    await expect(consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u', grant, fetch: odd.fetch })).rejects.toMatchObject({ httpStatus: 502 });
    const broken: consent.ConsentFetch = async () => ({ ok: false, status: 500, json: async () => { throw new Error('not json'); } });
    await expect(consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u', grant, fetch: broken })).rejects.toMatchObject({ message: expect.stringContaining('500'), helixCode: undefined });
    // No answer at all: an outage (503, consent_unreachable), whatever the transport threw.
    const down: consent.ConsentFetch = async () => { throw new TypeError('fetch failed'); };
    await expect(consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u', grant, fetch: down })).rejects.toMatchObject({ reason: 'consent_unreachable', httpStatus: 503, message: 'Helix could not be reached: fetch failed' });
    const odder: consent.ConsentFetch = async () => { throw 'socket closed'; };
    await expect(consent.createConsentRequest({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u', grant, fetch: odder })).rejects.toMatchObject({ reason: 'consent_unreachable', message: 'Helix could not be reached: socket closed' });
  });

  it('withdraws in a request the service signs', async () => {
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/withdrawals`]: () => ({ status: 200, body: { consentId: 'c1', userDid: user.did, revoked: ['urn:zcap:1'] } }) });
    expect(await consent.withdrawConsent({ helixUrl: HELIX, signer: serviceSigner, consentId: 'c1', fetch })).toMatchObject({ revoked: ['urn:zcap:1'] });
    expect(readJwsHeader(calls[0]!.request!).typ).toBe(consent.CONSENT_WITHDRAWAL_TYP);
    expect(claimsOf(calls[0]!.request!)).toMatchObject({ iss: SERVICE, consentId: 'c1' });
    const refused = helix({});
    await expect(consent.withdrawConsent({ helixUrl: HELIX, signer: serviceSigner, consentId: 'c1', fetch: refused.fetch, now: Date.now() })).rejects.toMatchObject({ reason: 'consent_withdrawal_refused' });
  });
});

describe('the consent pass: the service hands its logged-in user to Helix', () => {
  it('signs a pass for one request and one user, the page as its audience, short-lived, used once', async () => {
    const signer = didKeySigner();
    const now = Date.parse('2026-12-01T10:00:00Z');
    const pass = await consent.signConsentPass({ helixUrl: `${HELIX}/`, signer, requestId: 'req-1', serviceUserId: 'ada', now });

    expect(readJwsHeader(pass).typ).toBe(consent.CONSENT_PASS_TYP);
    const { payload } = await verifyJwsByKid(pass, async (did: string) => didKeyDocument(did) as never, { expectedDid: signer.did });
    expect(payload).toMatchObject({ iss: signer.did, aud: `${HELIX}/consent/req-1`, consentRequestId: 'req-1', serviceUserId: 'ada', iat: now / 1000, exp: now / 1000 + 120 });
    expect(typeof (payload as { jti?: unknown }).jti).toBe('string');
    const shorter = await consent.signConsentPass({ helixUrl: HELIX, signer, requestId: 'req-1', serviceUserId: 'ada', ttlSeconds: 30, now });
    expect(JSON.parse(Buffer.from(shorter.split('.')[1]!, 'base64url').toString()).exp).toBe(now / 1000 + 30);
  });

  it('refuses a lifetime Helix would refuse, and no user', async () => {
    const signer = didKeySigner();
    for (const ttlSeconds of [0, 121, 1.5]) {
      await expect(consent.signConsentPass({ helixUrl: HELIX, signer, requestId: 'r', serviceUserId: 'ada', ttlSeconds })).rejects.toThrow(/ttlSeconds/);
    }
    await expect(consent.signConsentPass({ helixUrl: HELIX, signer, requestId: 'r', serviceUserId: '' })).rejects.toThrow(/logged-in user/);
  });

  it('signs an OAuth login assertion for one authorization and one user, short-lived, the login endpoint as its audience', async () => {
    const signer = didKeySigner();
    const now = Date.parse('2026-12-01T10:00:00Z');
    const assertion = await consent.signOAuthLoginAssertion({ helixUrl: `${HELIX}/`, signer, authorizationId: 'az-1', serviceUserId: 'ada', now });

    expect(readJwsHeader(assertion).typ).toBe(consent.OAUTH_LOGIN_TYP);
    expect(consent.OAUTH_LOGIN_TYP).toBe('helix-oauth-login+jwt');
    const { payload } = await verifyJwsByKid(assertion, async (did: string) => didKeyDocument(did) as never, { expectedDid: signer.did });
    expect(payload).toMatchObject({ iss: signer.did, aud: `${HELIX}/oauth/authorize/login`, authorizationId: 'az-1', serviceUserId: 'ada', iat: now / 1000, exp: now / 1000 + 120 });
    expect(typeof (payload as { jti?: unknown }).jti).toBe('string');
    const shorter = await consent.signOAuthLoginAssertion({ helixUrl: HELIX, signer, authorizationId: 'az-1', serviceUserId: 'ada', ttlSeconds: 30, now });
    expect(JSON.parse(Buffer.from(shorter.split('.')[1]!, 'base64url').toString()).exp).toBe(now / 1000 + 30);
    expect(consent.oauthLoginUrl(`${HELIX}//`, 'a.b+c')).toBe(`${HELIX}/oauth/authorize/login?assertion=a.b%2Bc`);
    expect(consent.OAUTH_AUTHORIZATION_PARAM).toBe('helix_authorization');
  });

  it('refuses an OAuth login assertion Helix would refuse', async () => {
    const signer = didKeySigner();
    for (const ttlSeconds of [0, 121, 1.5]) {
      await expect(consent.signOAuthLoginAssertion({ helixUrl: HELIX, signer, authorizationId: 'a', serviceUserId: 'ada', ttlSeconds })).rejects.toThrow(/ttlSeconds/);
    }
    await expect(consent.signOAuthLoginAssertion({ helixUrl: HELIX, signer, authorizationId: '', serviceUserId: 'ada' })).rejects.toThrow(/helix_authorization/);
    for (const serviceUserId of ['', 'x'.repeat(257)]) {
      await expect(consent.signOAuthLoginAssertion({ helixUrl: HELIX, signer, authorizationId: 'a', serviceUserId })).rejects.toThrow(/logged-in user/);
    }
  });

  it('builds the page URL the service redirects to, with the pass in its query', () => {
    expect(consent.consentPageUrl(`${HELIX}//`, 'a/b')).toBe(`${HELIX}/consent/a%2Fb`);
    expect(consent.consentPageUrl(HELIX, 'req-1', 'x.y+z')).toBe(`${HELIX}/consent/req-1?pass=x.y%2Bz`);
  });
});

describe('agent side', () => {
  it('finds the result of the consent request the page URL names', () => {
    expect(consent.consentResultUrl(`${HELIX}/consent/abc`)).toBe(`${HELIX}/v1/consent/requests/abc`);
    expect(consent.consentResultUrl('http://127.0.0.1:3000/base/consent/x_y')).toBe('http://127.0.0.1:3000/base/v1/consent/requests/x_y');
    expect(consent.helixUrlOf(`${HELIX}/consent/abc`)).toBe(HELIX);
    for (const bad of ['not a url', `${HELIX}/elsewhere/abc`, 'ftp://helix.example/consent/abc']) {
      expect(() => consent.consentResultUrl(bad)).toThrow(ConsentFlowError);
    }
  });

  it('verifies the root hop from the did:key alone', async () => {
    const good = await hop();
    const { credentialSchemaViolations } = await import('../../../src/core/kyaos/verifier/credentials.js');
    expect(credentialSchemaViolations('hop', good)).toEqual([]);
    expect((await consent.verifyConsentHop(good, { agentDid: AGENT, serviceDid: SERVICE })).issuer).toBe(user.did);
    // The DID alone carries the key: what verifyJwsByKid sees for a did:key.
    expect(didKeyDocument(user.did)).toBeDefined();
    const webIssued = await hop({ issuer: serviceSigner });
    const cases: Array<[unknown, RegExp]> = [
      [{ not: 'a hop' }, /DelegationCredential/],
      [webIssued, /user did:key/],
      [await hop({ invoker: 'did:web:someone:else' }), /delegates to/],
      [await hop({ target: 'did:web:other:service' }), /targets/],
      [await hop({ parent: 'urn:zcap:parent' }), /valid root/],
      [{ ...good, credentialSubject: { ...good.credentialSubject, allowedAction: ['orders:write'] } }, /signature/],
      // Where a grant says who it acts for, that is the user who signed it.
      [await hop({ origin: { onBehalfOf: 'did:key:z6MkSomeoneElse', issuerType: 'user' } }), /does not say who it acts for.*is not the first link's issuer/],
      [await hop({ origin: { issuerType: 'user' } }), /does not say who it acts for/],
      [await hop({ origin: { onBehalfOf: user.did, issuerType: 'agent' } }), /issued by a user, not by agent/],
      [await hop({ validUntil: new Date(Date.now() - 1000).toISOString() }), /valid root|expired/],
    ];
    for (const [value, message] of cases) await expect(consent.verifyConsentHop(value, { agentDid: AGENT, serviceDid: SERVICE })).rejects.toThrow(message);
    // A grant from a Helix that does not name the two fields yet is still read.
    await expect(consent.verifyConsentHop(await hop({ origin: {} }), { agentDid: AGENT, serviceDid: SERVICE })).resolves.toBeDefined();
    const soon = await hop({ validUntil: new Date(Date.now() + 1000).toISOString() });
    await expect(consent.verifyConsentHop(soon, { agentDid: AGENT, serviceDid: SERVICE, now: Date.now() + 500 })).resolves.toBeDefined();
  });

  it('waits for the click, then returns the checked hop', async () => {
    const signed = await hop();
    let polls = 0;
    const { fetch } = helix({
      [`GET ${HELIX}/v1/consent/requests/abc`]: () => {
        polls += 1;
        return polls < 3 ? { status: 200, body: { id: 'abc', status: 'pending', expiresAt: 1 } } : { status: 200, body: { id: 'abc', status: 'approved', expiresAt: 1, consentId: 'c1', hop: signed } };
      },
    });
    const sleep = vi.fn(async () => undefined);
    const approved = await consent.awaitConsentHop(`${HELIX}/consent/abc`, { agentDid: AGENT, serviceDid: SERVICE, fetch, sleep, intervalMs: 5 });
    expect(approved).toEqual({ consentId: 'c1', hop: signed, helixUrl: HELIX });
    expect(sleep).toHaveBeenCalledTimes(2);
  });

  it('gives up when declined, expired, unknown or too slow', async () => {
    for (const status of ['denied', 'expired']) {
      const { fetch } = helix({ [`GET ${HELIX}/v1/consent/requests/abc`]: () => ({ status: 200, body: { id: 'abc', status, expiresAt: 1 } }) });
      await expect(consent.awaitConsentHop(`${HELIX}/consent/abc`, { agentDid: AGENT, serviceDid: SERVICE, fetch })).rejects.toMatchObject({ reason: 'consent_not_approved' });
    }
    await expect(consent.fetchConsentResult(`${HELIX}/consent/none`, helix({}).fetch)).rejects.toMatchObject({ reason: 'consent_not_approved', httpStatus: 404 });
    const broken: consent.ConsentFetch = async () => ({ ok: false, status: 500, json: async () => { throw new Error('x'); } });
    await expect(consent.fetchConsentResult(`${HELIX}/consent/abc`, broken)).rejects.toMatchObject({ httpStatus: 500 });
    const pending = helix({ [`GET ${HELIX}/v1/consent/requests/abc`]: () => ({ status: 200, body: { id: 'abc', status: 'pending', expiresAt: 1 } }) });
    await expect(consent.awaitConsentHop(`${HELIX}/consent/abc`, { agentDid: AGENT, serviceDid: SERVICE, fetch: pending.fetch, timeoutMs: 0 })).rejects.toMatchObject({ reason: 'consent_timeout' });
    vi.useFakeTimers();
    const waiting = consent.awaitConsentHop(`${HELIX}/consent/abc`, { agentDid: AGENT, serviceDid: SERVICE, fetch: pending.fetch, timeoutMs: 1500, intervalMs: 1000 });
    const caught = waiting.catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(3000);
    expect(await caught).toMatchObject({ reason: 'consent_timeout' });
    vi.useRealTimers();
  });

  it('reads back the live grants Helix holds for it, in a request the agent signs', async () => {
    const mine = await hop();
    const older = await hop();
    const foreign = await hop({ invoker: 'did:web:someone:else' });
    const answer = { status: 200, body: { grants: [mine, foreign, { not: 'a grant' }, older] } };
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => answer });
    // Named by the consent page a service just answered with: Helix knows the user and what is asked from it.
    const byRequest = await consent.findConsentGrants({ agentDid: AGENT, serviceDid: SERVICE, signer: agentSigner, authorizationUrl: `${HELIX}/consent/req%2F1`, fetch });
    expect(byRequest.map((grant) => grant.id)).toEqual([mine.id, older.id]);
    expect(readJwsHeader(calls[0]!.request!).typ).toBe(consent.CONSENT_LOOKUP_TYP);
    expect(claimsOf(calls[0]!.request!)).toMatchObject({ iss: AGENT, aud: `${HELIX}/v1/consent/grants`, requestId: 'req/1' });
    expect(claimsOf(calls[0]!.request!)).not.toHaveProperty('serviceUserId');
    // Or by the service and its own id for the user.
    await consent.findConsentGrants({ agentDid: AGENT, serviceDid: SERVICE, signer: agentSigner, helixUrl: `${HELIX}/`, serviceUserId: 'u1', fetch, now: Date.now() });
    expect(claimsOf(calls[1]!.request!)).toMatchObject({ iss: AGENT, serviceDid: SERVICE, serviceUserId: 'u1' });
    expect(claimsOf(calls[1]!.request!)).not.toHaveProperty('requestId');
    const odd = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: 'none' } }) });
    expect(await consent.findConsentGrants({ agentDid: AGENT, serviceDid: SERVICE, signer: agentSigner, helixUrl: HELIX, serviceUserId: 'u1', fetch: odd.fetch })).toEqual([]);
    const refused = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 403, body: { error: { code: 'CONSENT_REQUEST_INVALID' } } }) });
    await expect(consent.findConsentGrants({ agentDid: AGENT, serviceDid: SERVICE, signer: agentSigner, helixUrl: HELIX, serviceUserId: 'u1', fetch: refused.fetch })).rejects.toMatchObject({ reason: 'consent_lookup_refused', helixCode: 'CONSENT_REQUEST_INVALID' });
    for (const partial of [{}, { helixUrl: HELIX }, { serviceUserId: 'u1' }]) {
      await expect(consent.findConsentGrants({ agentDid: AGENT, serviceDid: SERVICE, signer: agentSigner, fetch, ...partial })).rejects.toMatchObject({ reason: 'consent_lookup_refused' });
    }
    // The lookup is signed by the agent's own key, which Helix checks against its DID document.
    const agentKey = didKeySigner();
    const own = helix({ [`POST ${HELIX}/v1/consent/grants`]: async () => ({ status: 200, body: { grants: [await hop({ invoker: agentKey.did })] } }) });
    expect(await consent.findConsentGrants({ agentDid: agentKey.did, serviceDid: SERVICE, signer: agentKey, helixUrl: HELIX, serviceUserId: 'u1', fetch: own.fetch })).toHaveLength(1);
    await expect(verifyJwsByKid(own.calls[0]!.request!, async (did) => didKeyDocument(did), { expectedDid: agentKey.did })).resolves.toBeDefined();
  });
});

describe('listConsentGrants: what an agent was given, or what a service\'s user gave at it', () => {
  it('signs the listing as the reader, and keeps only grants naming the reader as agent or service', async () => {
    const mine = await hop();
    const otherAgent = await hop({ invoker: 'did:web:someone:else' });
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [mine, otherAgent, { not: 'a grant' }, null, { credentialSubject: { invoker: AGENT } }] } }) });
    // An agent: everything given to it, or at one service, or one user there.
    expect((await consent.listConsentGrants({ helixUrl: `${HELIX}/`, signer: agentSigner, fetch })).map((grant) => grant.id)).toEqual([mine.id]);
    expect(claimsOf(calls[0]!.request!)).toEqual(expect.objectContaining({ iss: AGENT, aud: `${HELIX}/v1/consent/grants` }));
    expect(claimsOf(calls[0]!.request!)).not.toHaveProperty('serviceDid');
    await consent.listConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, serviceUserId: 'u1', fetch, now: Date.now() });
    expect(claimsOf(calls[1]!.request!)).toMatchObject({ serviceDid: SERVICE, serviceUserId: 'u1' });
    expect(readJwsHeader(calls[1]!.request!).typ).toBe(consent.CONSENT_LOOKUP_TYP);
    // A service: what its user gave at it, to any agent here (both grants name it as their service).
    expect((await consent.listConsentGrants({ helixUrl: HELIX, signer: serviceSigner, serviceUserId: 'u1', agentDid: AGENT, fetch })).map((grant) => grant.id)).toEqual([mine.id, otherAgent.id]);
    expect(claimsOf(calls[2]!.request!)).toMatchObject({ iss: SERVICE, serviceUserId: 'u1', agentDid: AGENT });
    const empty = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: {} }) });
    expect(await consent.listConsentGrants({ helixUrl: HELIX, signer: agentSigner, fetch: empty.fetch })).toEqual([]);
    const refused = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 400, body: { error: { code: 'CONSENT_REQUEST_INVALID' } } }) });
    await expect(consent.listConsentGrants({ helixUrl: HELIX, signer: serviceSigner, fetch: refused.fetch })).rejects.toMatchObject({ reason: 'consent_lookup_refused', helixCode: 'CONSENT_REQUEST_INVALID' });
  });

  it('the agent withdraws a grant on the user\'s word, in a request it signs', async () => {
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/withdrawals`]: () => ({ status: 200, body: { consentId: 'urn:zcap:1', userDid: user.did, revoked: ['urn:zcap:1'] } }) });
    expect(await consent.withdrawConsent({ helixUrl: HELIX, signer: agentSigner, consentId: 'urn:zcap:1', fetch })).toEqual({ consentId: 'urn:zcap:1', userDid: user.did, revoked: ['urn:zcap:1'] });
    expect(claimsOf(calls[0]!.request!)).toMatchObject({ iss: AGENT, consentId: 'urn:zcap:1' });
  });
});

describe('ConsentGrants: the grants an agent holds, in memory, per user and service', () => {
  it('keeps a grant per user and service until it ends, and the link a user has not answered yet', async () => {
    let now = Date.now();
    const grants = new consent.ConsentGrants({ clock: () => now });
    const grant = (await hop({ validUntil: new Date(now + 60_000).toISOString() })) as consent.ConsentHop;
    const ada = { serviceDid: SERVICE, user: 'ada' };
    expect(grants.get(ada)).toBeUndefined();
    const prompt = { authorizationUrl: `${HELIX}/consent/abc`, scopes: ['orders:read'], expiresAt: Math.floor(now / 1000) + 30, message: 'allow?' };
    grants.setPending(ada, prompt);
    expect(grants.pending(ada)).toEqual(prompt);
    expect(grants.pending({ serviceDid: SERVICE })).toBeUndefined();
    grants.put(ada, grant);
    expect(grants.get(ada)?.id).toBe(grant.id);
    // Keeping the grant closes the request it answered.
    expect(grants.pending(ada)).toBeUndefined();
    expect(grants.get({ serviceDid: SERVICE, user: 'bob' })).toBeUndefined();
    expect(grants.get({ serviceDid: SERVICE })).toBeUndefined();
    expect(grants.get({ serviceDid: 'did:web:other:service', user: 'ada' })).toBeUndefined();
    grants.drop(ada);
    expect(grants.get(ada)).toBeUndefined();
    grants.put(ada, grant);
    grants.setPending(ada, prompt);
    grants.setPending(ada, undefined);
    expect(grants.pending(ada)).toBeUndefined();
    grants.setPending(ada, prompt);
    now += 31_000;
    expect(grants.pending(ada)).toBeUndefined();
    now += 30_000;
    expect(grants.get(ada)).toBeUndefined();
    expect(new consent.ConsentGrants().get(ada)).toBeUndefined();
  });
});

describe('callWithConsent: the whole loop in one call', () => {
  const CALL = { name: 'place_order', arguments: { item: 'tea' } };
  const PAGE = `${HELIX}/consent/req-1`;
  const chainOf = (request: ProofRequest): Array<{ id: string }> | undefined =>
    ((request.params as { _meta?: Record<string, unknown> })._meta?.[DELEGATION_CHAIN_META_KEY] as Array<{ id: string }> | undefined);

  /** The service's signed needs_authorization answer to `request`, as the gate sends it. */
  async function challenge(request: ProofRequest, overrides: { by?: EnvSigner; expiresAt?: number; authorizationUrl?: string; helixConsent?: unknown } = {}): Promise<Record<string, unknown>> {
    const body = {
      error: NEEDS_AUTHORIZATION,
      message: 'place_order needs the user to allow orders:read',
      authorizationUrl: overrides.authorizationUrl ?? PAGE,
      resumeToken: 'resume-token-0000000000000000000000000000',
      expiresAt: overrides.expiresAt ?? Math.floor(Date.now() / 1000) + 600,
      scopes: ['orders:read'],
      ...(overrides.helixConsent === undefined ? {} : { helixConsent: overrides.helixConsent }),
    };
    const result = { isError: true, content: [{ type: 'text', text: JSON.stringify(body) }], structuredContent: body };
    const meta: ProofMeta = {
      did: SERVICE,
      kid: `${SERVICE}#key-1`,
      ts: Math.floor(Date.now() / 1000),
      nonce: 'b6VZmm9hXn-otOETBkvlvQ',
      audience: SERVICE,
      sessionId: 'none',
      requestHash: hashRequest(request as never),
      responseHash: hashResponse(result, RESPONSE_PROOF_ENVELOPE_PROFILE),
      outcome: 'needs_authorization',
      clientDid: AGENT,
      prf: RESPONSE_PROOF_ENVELOPE_PROFILE,
    };
    return { ...result, _meta: { [RESPONSE_PROOF_META_KEY]: { jws: await signJws(proofPayload(meta), overrides.by ?? serviceSigner), meta } } };
  }

  /** A service that runs the tool for a call carrying one of `accepted`, and asks for consent otherwise. */
  function service(accepted: Set<string>, overrides: Parameters<typeof challenge>[1] = {}) {
    const sent: ProofRequest[] = [];
    const send = async (request: ProofRequest): Promise<unknown> => {
      sent.push(request);
      const chain = chainOf(request);
      if (chain !== undefined && !chain.every((link) => accepted.has(link.id))) throw Object.assign(new Error('PROOF_INVALID: status_revoked'), { status: 401 });
      if (chain === undefined) return challenge(request, overrides);
      return { content: [{ type: 'text', text: 'ordered' }], structuredContent: { ordered: 'tea' } };
    };
    return { send, sent };
  }

  const base = { signer: agentSigner, serviceDid: SERVICE, resolveDid, intervalMs: 1, sleep: async () => undefined };

  it('asks the user once, waits, sends the call again with the grant, and carries it from then on', async () => {
    const grant = await hop();
    const shop = service(new Set([grant.id]));
    let answered = false;
    const { fetch, calls } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [] } }),
      [`GET ${HELIX}/v1/consent/requests/req-1`]: () => (answered ? { status: 200, body: { id: 'req-1', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } } : { status: 200, body: { id: 'req-1', status: 'pending', expiresAt: 1 } }),
    });
    const grants = new consent.ConsentGrants();
    const prompts: consent.ConsentPrompt[] = [];
    const first = await consent.callWithConsent(CALL, { ...base, send: shop.send, fetch, grants, user: 'ada', onAuthorizationRequired: (prompt) => { prompts.push(prompt); answered = true; } });
    expect(first).toEqual({ status: 'ok', response: { content: [{ type: 'text', text: 'ordered' }], structuredContent: { ordered: 'tea' } }, grant });
    expect(prompts).toEqual([{ authorizationUrl: PAGE, scopes: ['orders:read'], expiresAt: expect.any(Number), message: 'place_order needs the user to allow orders:read' }]);
    // Sent twice: without a chain (the challenge), then with the grant. Each time with a fresh proof to the service.
    expect(shop.sent.map((request) => chainOf(request)?.map((link) => link.id))).toEqual([undefined, [grant.id]]);
    expect(shop.sent.every((request) => request.method === 'tools/call' && (request.params as { name: string }).name === 'place_order')).toBe(true);
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })?.id).toBe(grant.id);
    // The next call carries the grant at once: one request to the service, none to Helix, no question.
    const asked = calls.length;
    const second = await consent.callWithConsent(CALL, { ...base, send: shop.send, fetch, grants, user: 'ada', onAuthorizationRequired: () => { throw new Error('asked again'); } });
    expect(second).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(shop.sent).toHaveLength(3);
    expect(calls).toHaveLength(asked);
    // Another user of the same agent has no grant: the service asks for that user.
    answered = false;
    const other = await consent.callWithConsent(CALL, { ...base, send: shop.send, fetch, grants, user: 'bob', waitForUser: false });
    expect(other.status).toBe('authorization_required');
  });

  it('after a restart reads the grant back from Helix: nothing was kept in a file, and the user is not asked', async () => {
    const grant = await hop();
    const shop = service(new Set([grant.id]));
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [grant] } }) });
    const result = await consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: shop.send, fetch, grants: new consent.ConsentGrants(), onAuthorizationRequired: () => { throw new Error('asked'); } });
    expect(result).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(claimsOf(calls[0]!.request!)).toMatchObject({ iss: AGENT, requestId: 'req-1' });
    expect(calls).toHaveLength(1);
  });

  it('without waiting hands back the link, then picks the grant up on a later call', async () => {
    const grant = await hop();
    const shop = service(new Set([grant.id]));
    let state: 'pending' | 'approved' | 'denied' = 'pending';
    const { fetch } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 503, body: {} }),
      [`GET ${HELIX}/v1/consent/requests/req-1`]: () => ({ status: 200, body: { id: 'req-1', status: state, expiresAt: 1, ...(state === 'approved' ? { consentId: grant.id, hop: grant } : {}) } }),
    });
    const grants = new consent.ConsentGrants();
    const options = { ...base, forUser: 'ada', send: shop.send, fetch, grants, waitForUser: false };
    const first = await consent.callWithConsent(CALL, options);
    expect(first).toEqual({ status: 'authorization_required', authorizationUrl: PAGE, scopes: ['orders:read'], expiresAt: expect.any(Number), message: expect.any(String) });
    // Still deciding: the same link, and the service is not asked for another.
    expect(await consent.callWithConsent(CALL, options)).toEqual(first);
    expect(shop.sent).toHaveLength(1);
    state = 'approved';
    expect(await consent.callWithConsent(CALL, options)).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(shop.sent.map((request) => chainOf(request)?.length)).toEqual([undefined, 1]);
    expect(grants.pending({ serviceDid: SERVICE })).toBeUndefined();
  });

  it('asks again when the user declined the earlier link, or Helix no longer knows it', async () => {
    const shop = service(new Set());
    let answer: Answer = { status: 200, body: { id: 'req-1', status: 'denied', expiresAt: 1 } };
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: {} }), [`GET ${HELIX}/v1/consent/requests/req-1`]: () => answer });
    const grants = new consent.ConsentGrants();
    const options = { ...base, forUser: 'ada', send: shop.send, fetch, grants, waitForUser: false };
    await consent.callWithConsent(CALL, options);
    expect((await consent.callWithConsent(CALL, options)).status).toBe('authorization_required');
    expect(shop.sent).toHaveLength(2);
    answer = { status: 404, body: { error: { code: 'CONSENT_REQUEST_NOT_FOUND' } } };
    await consent.callWithConsent(CALL, options);
    expect(shop.sent).toHaveLength(3);
  });

  it('throws when the user declines or does not decide in time, and shows nothing from a challenge it cannot verify', async () => {
    const shop = service(new Set());
    const denied = helix({ [`GET ${HELIX}/v1/consent/requests/req-1`]: () => ({ status: 200, body: { id: 'req-1', status: 'denied', expiresAt: 1 } }) });
    const grants = new consent.ConsentGrants();
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: shop.send, fetch: denied.fetch, grants })).rejects.toMatchObject({ reason: 'consent_not_approved' });
    expect(grants.pending({ serviceDid: SERVICE, user: 'ada' })).toBeUndefined();
    const slow = helix({ [`GET ${HELIX}/v1/consent/requests/req-1`]: () => ({ status: 200, body: { id: 'req-1', status: 'pending', expiresAt: 1 } }) });
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: shop.send, fetch: slow.fetch, grants, timeoutMs: 0 })).rejects.toMatchObject({ reason: 'consent_timeout' });
    // The user may still answer that link: a later call looks at it first.
    expect(grants.pending({ serviceDid: SERVICE, user: 'ada' })?.authorizationUrl).toBe(PAGE);
    const broken = helix({ [`GET ${HELIX}/v1/consent/requests/req-1`]: () => { throw new Error('socket closed'); } });
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: shop.send, fetch: broken.fetch, grants: new consent.ConsentGrants() })).rejects.toThrow('socket closed');
    // Signed by another key than the service's: the link is never shown.
    const forged = service(new Set(), { by: new EnvSigner({ did: SERVICE, envVar: 'K', env: { K: generateKeyPair().privateKey } }), authorizationUrl: 'https://evil.example/consent/x' });
    const shown = vi.fn();
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: forged.send, fetch: helix({}).fetch, grants: new consent.ConsentGrants(), onAuthorizationRequired: shown })).rejects.toThrow();
    expect(shown).not.toHaveBeenCalled();
  });

  it('forgets a grant the service refuses and asks as if there were none; other failures are the caller\'s', async () => {
    const withdrawn = (await hop()) as consent.ConsentHop;
    const fresh = await hop();
    const shop = service(new Set([fresh.id]));
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [fresh] } }) });
    const grants = new consent.ConsentGrants();
    grants.put({ serviceDid: SERVICE, user: 'ada' }, withdrawn);
    const result = await consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: shop.send, fetch, grants });
    expect(result).toMatchObject({ status: 'ok', grant: { id: fresh.id } });
    expect(shop.sent.map((request) => chainOf(request)?.[0]?.id)).toEqual([withdrawn.id, undefined, fresh.id]);
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })?.id).toBe(fresh.id);
    // The service is down: the grant stays, and the error is not hidden behind a second attempt.
    const down = vi.fn(async () => { throw Object.assign(new Error('bad gateway'), { status: 502 }); });
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: down, fetch, grants })).rejects.toThrow('bad gateway');
    expect(down).toHaveBeenCalledTimes(1);
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })?.id).toBe(fresh.id);
    // A refusal with no grant in hand is not a consent matter (the agent itself is refused).
    const refusing = vi.fn(async () => { throw Object.assign(new Error('revoked agent'), { httpStatus: 403 }); });
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: refusing, fetch, grants: new consent.ConsentGrants() })).rejects.toThrow('revoked agent');
    expect(refusing).toHaveBeenCalledTimes(1);
    // The grant is refused and so is the call without it.
    const never = vi.fn(async () => { throw Object.assign(new Error('refused'), { httpStatus: 403 }); });
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: never, fetch, grants })).rejects.toThrow('refused');
    expect(never).toHaveBeenCalledTimes(2);
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })).toBeUndefined();
  });

  it('a service that asks although the grant was carried gets a new one; a grant past its end is not sent', async () => {
    const narrow = (await hop()) as consent.ConsentHop;
    const wider = await hop({ allowedAction: ['orders:read', 'orders:write'] });
    const sent: ProofRequest[] = [];
    // This service wants more than the grant in hand allows: it asks instead of refusing.
    const send = async (request: ProofRequest): Promise<unknown> => {
      sent.push(request);
      return chainOf(request)?.[0]?.id === wider.id ? { structuredContent: { ok: true } } : challenge(request);
    };
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [wider] } }) });
    const grants = new consent.ConsentGrants();
    grants.put({ serviceDid: SERVICE, user: 'ada' }, narrow);
    expect(await consent.callWithConsent(CALL, { ...base, forUser: 'ada', send, fetch, grants })).toMatchObject({ status: 'ok', grant: { id: wider.id } });
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })?.id).toBe(wider.id);
    let now = Date.now();
    const ended = new consent.ConsentGrants({ clock: () => now });
    ended.put({ serviceDid: SERVICE, user: 'ada' }, (await hop({ validUntil: new Date(now + 1000).toISOString() })) as consent.ConsentHop);
    now += 2000;
    sent.length = 0;
    await consent.callWithConsent(CALL, { ...base, forUser: 'ada', send, fetch, grants: ended, clock: () => now });
    expect(chainOf(sent[0]!)).toBeUndefined();
  });

  it('keeps one store per Signer when none is given, and runs an own-authority call untouched', async () => {
    const grant = await hop();
    const shop = service(new Set([grant.id]));
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [grant] } }) });
    const signer = new EnvSigner({ did: AGENT, envVar: 'K', env: { K: generateKeyPair().privateKey } });
    await consent.callWithConsent(CALL, { ...base, forUser: 'ada', signer, send: shop.send, fetch });
    await consent.callWithConsent(CALL, { ...base, forUser: 'ada', signer, send: shop.send, fetch });
    expect(shop.sent.map((request) => chainOf(request)?.length)).toEqual([undefined, 1, 1]);
    // A service that needs no consent answers at once: no grant, no question.
    const open = vi.fn(async () => ({ structuredContent: { ok: true } }));
    expect(await consent.callWithConsent(CALL, { ...base, send: open, fetch, grants: new consent.ConsentGrants() })).toEqual({ status: 'ok', response: { structuredContent: { ok: true } } });
    expect(open).toHaveBeenCalledTimes(1);
  });
});

describe('consent that starts at the service: the agent side', () => {
  const CALL = { name: 'place_order', arguments: { item: 'tea' } };
  const START = 'https://shop.example/consent?start=start-0123456789abcdef';
  const REF = 'start-0123456789abcdef';
  const CONSENT = { helixUrl: HELIX, ref: REF };
  const chainOf = (request: ProofRequest): Array<{ id: string }> | undefined =>
    ((request.params as { _meta?: Record<string, unknown> })._meta?.[DELEGATION_CHAIN_META_KEY] as Array<{ id: string }> | undefined);
  // The service's DID document names its Helix, as Helix writes it on every service's document.
  const namedDocument = { ...serviceDocument, service: [{ id: '#helix', type: consent.HELIX_ID_SERVICE_TYPE, serviceEndpoint: `${HELIX}/` }] };
  const resolveNamed = async (did: string) => (did === SERVICE ? namedDocument : null);

  async function signedChallenge(request: ProofRequest, helixConsent: unknown = CONSENT): Promise<Record<string, unknown>> {
    const body = { error: NEEDS_AUTHORIZATION, message: 'log in at the shop', authorizationUrl: START, resumeToken: 'resume-token-0000000000000000000000000000', expiresAt: Math.floor(Date.now() / 1000) + 600, scopes: ['orders:read'], helixConsent };
    const result = { isError: true, content: [{ type: 'text', text: JSON.stringify(body) }], structuredContent: body };
    const meta: ProofMeta = {
      did: SERVICE, kid: `${SERVICE}#key-1`, ts: Math.floor(Date.now() / 1000), nonce: 'b6VZmm9hXn-otOETBkvlvQ', audience: SERVICE, sessionId: 'none',
      requestHash: hashRequest(request as never), responseHash: hashResponse(result, RESPONSE_PROOF_ENVELOPE_PROFILE), outcome: 'needs_authorization', clientDid: AGENT, prf: RESPONSE_PROOF_ENVELOPE_PROFILE,
    };
    return { ...result, _meta: { [RESPONSE_PROOF_META_KEY]: { jws: await signJws(proofPayload(meta), serviceSigner), meta } } };
  }

  function shop(accepted: Set<string>, helixConsent: unknown = CONSENT) {
    const sent: ProofRequest[] = [];
    const send = async (request: ProofRequest): Promise<unknown> => {
      sent.push(request);
      const chain = chainOf(request);
      if (chain === undefined) return signedChallenge(request, helixConsent);
      if (!chain.every((link) => accepted.has(link.id))) throw Object.assign(new Error('refused'), { status: 403 });
      return { content: [{ type: 'text', text: 'ordered' }] };
    };
    return { send, sent };
  }

  const base = { signer: agentSigner, serviceDid: SERVICE, resolveDid: resolveNamed, intervalMs: 1, sleep: async () => undefined };

  it("checks the challenge's Helix against the service's DID document, never the agent's own", async () => {
    await expect(consent.verifyServiceHelix(SERVICE, HELIX, resolveNamed)).resolves.toBeUndefined();
    // A did:web hosted on that Helix: its host is the Helix's (with its port).
    await expect(consent.verifyServiceHelix('did:web:127.0.0.1%3A3580:services:s1', 'http://127.0.0.1:3580/', async () => null)).resolves.toBeUndefined();
    await expect(consent.verifyServiceHelix(SERVICE, 'https://shop.example', async () => null)).resolves.toBeUndefined();
    for (const [url, resolver] of [
      ['https://evil.example', resolveNamed],
      ['https://helix.example', resolveDid],
      ['not a url', resolveNamed],
      ['https://helix.example', async () => { throw new Error('down'); }],
    ] as const) {
      await expect(consent.verifyServiceHelix(SERVICE, url, resolver as never)).rejects.toMatchObject({ reason: 'helix_url_mismatch' });
    }
    await expect(consent.verifyServiceHelix('did:key:z6Mk', HELIX, async () => ({ service: [{ type: 'HelixIdService', serviceEndpoint: 42 }] }) as never)).rejects.toMatchObject({ reason: 'helix_url_mismatch' });
  });

  it('asks Helix about the request made for its challenge: not yet, pending, approved, or a refusal', async () => {
    const grant = await hop();
    let answer: Answer = { status: 404, body: {} };
    const { fetch, calls } = helix({ [`POST ${HELIX}/v1/consent/challenges`]: () => answer });
    const options = { signer: agentSigner, forUser: 'ada', serviceDid: SERVICE, helixConsent: { helixUrl: `${HELIX}/`, ref: REF }, fetch };
    expect(await consent.findChallengeConsent(options)).toBeUndefined();
    expect(claimsOf(calls[0]!.request!)).toMatchObject({ iss: AGENT, aud: `${HELIX}/v1/consent/challenges`, serviceDid: SERVICE, challengeRef: REF });
    answer = { status: 200, body: { id: 'r', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } };
    expect(await consent.findChallengeConsent(options)).toMatchObject({ status: 'approved', consentId: grant.id });
    answer = { status: 400, body: { error: { code: 'CONSENT_REQUEST_INVALID', message: 'no' } } };
    await expect(consent.findChallengeConsent(options)).rejects.toMatchObject({ reason: 'consent_lookup_refused' });
  });

  it('waits for the decision: approved after login, a decline at once, an expiry, or a timeout', async () => {
    const grant = await hop();
    const answers: Answer[] = [{ status: 404, body: {} }, { status: 200, body: { id: 'r', status: 'pending', expiresAt: 1 } }, { status: 200, body: { id: 'r', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } }];
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/challenges`]: () => answers.shift() ?? { status: 500, body: {} } });
    const options = { signer: agentSigner, forUser: 'ada', serviceDid: SERVICE, helixConsent: CONSENT, fetch, intervalMs: 1, sleep: async () => undefined };
    expect(await consent.awaitChallengeConsent(options)).toMatchObject({ consentId: grant.id, helixUrl: HELIX, hop: { id: grant.id } });
    for (const status of ['denied', 'expired']) {
      const { fetch: refused } = helix({ [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 200, body: { id: 'r', status, expiresAt: 1 } }) });
      await expect(consent.awaitChallengeConsent({ ...options, fetch: refused })).rejects.toMatchObject({ reason: 'consent_not_approved' });
    }
    const { fetch: never } = helix({ [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 404, body: {} }) });
    await expect(consent.awaitChallengeConsent({ ...options, fetch: never, timeoutMs: 0 })).rejects.toMatchObject({ reason: 'consent_timeout' });
  });

  it('runs the loop for a challenge that starts at the service: the link, the wait through Helix, the retry, and the grant kept per person', async () => {
    const grant = await hop();
    const service = shop(new Set([grant.id]));
    let approved = false;
    const { fetch, calls } = helix({
      [`POST ${HELIX}/v1/consent/challenges`]: () => (approved ? { status: 200, body: { id: 'r', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } } : { status: 404, body: {} }),
    });
    const grants = new consent.ConsentGrants();
    const prompts: consent.ConsentPrompt[] = [];
    const first = await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants, forUser: 'ada', onAuthorizationRequired: (prompt) => { prompts.push(prompt); approved = true; } });
    expect(first).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(prompts).toEqual([expect.objectContaining({ authorizationUrl: START, helixConsent: CONSENT })]);
    // No lookup by the service's id for the user (the agent does not know it): only its own label, and its challenge.
    expect(calls.every((call) => call.url.endsWith('/v1/consent/challenges') || call.url.endsWith('/v1/consent/grants'))).toBe(true);
    for (const call of calls) expect(claimsOf(call.request!)).not.toHaveProperty('serviceUserId');
    expect(grants.get({ serviceDid: SERVICE, user: 'ada' })?.id).toBe(grant.id);
    // The same person's next call carries it; another person is asked.
    await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants, forUser: 'ada' });
    expect(chainOf(service.sent.at(-1)!)?.[0]?.id).toBe(grant.id);
    approved = false;
    const other = await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants, forUser: 'grace', waitForUser: false });
    expect(other).toMatchObject({ status: 'authorization_required', helixConsent: CONSENT });
  });

  it('without waiting: returns the link, then picks the grant up on a later call once the user allowed it (or forgets a declined link)', async () => {
    const grant = await hop();
    const service = shop(new Set([grant.id]));
    let answer: Answer = { status: 404, body: {} };
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/challenges`]: () => answer });
    const grants = new consent.ConsentGrants();
    const options = { ...base, send: service.send, fetch, grants, forUser: 'ada', waitForUser: false };
    expect(await consent.callWithConsent(CALL, options)).toMatchObject({ status: 'authorization_required', authorizationUrl: START });
    // Not started at the service yet: the same link, the service is not asked again.
    const sentBefore = service.sent.length;
    expect(await consent.callWithConsent(CALL, options)).toMatchObject({ status: 'authorization_required' });
    expect(service.sent.length).toBe(sentBefore);
    answer = { status: 200, body: { id: 'r', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } };
    expect(await consent.callWithConsent(CALL, options)).toMatchObject({ status: 'ok', grant: { id: grant.id } });

    const declinedGrants = new consent.ConsentGrants();
    answer = { status: 404, body: {} };
    await consent.callWithConsent(CALL, { ...options, grants: declinedGrants });
    answer = { status: 200, body: { id: 'r', status: 'denied', expiresAt: 1 } };
    expect(await consent.callWithConsent(CALL, { ...options, grants: declinedGrants })).toMatchObject({ status: 'authorization_required' });
    // The declined link was forgotten and the service asked again.
    expect(declinedGrants.pending({ serviceDid: SERVICE, user: 'ada' })).toBeDefined();
  });

  it("files the grant under the agent's label for the person when it picks it up", async () => {
    const grant = await hop();
    const service = shop(new Set([grant.id]));
    const { fetch, calls } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [] } }),
      [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 200, body: { id: 'r', status: 'approved', expiresAt: 1, consentId: grant.id, hop: grant } }),
    });
    await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), forUser: 'traveller-ada' });
    const lookups = calls.filter((call) => call.url.endsWith('/v1/consent/challenges')).map((call) => claimsOf(call.request!));
    expect(lookups.at(-1)).toMatchObject({ serviceDid: SERVICE, challengeRef: REF, forUser: 'traveller-ada' });
  });

  it('after a restart uses the grant it filed under the same label, with no prompt; never another label or an unlabelled one', async () => {
    const grant = await hop();
    const service = shop(new Set([grant.id]));
    const filedFor = new Map<string, unknown[]>([['traveller-ada', [grant]]]);
    const { fetch, calls } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: (body) => ({ status: 200, body: { grants: filedFor.get(claimsOf(body!['request'] as string)['forUser'] as string) ?? [] } }),
      [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 404, body: {} }),
    });
    const prompts: consent.ConsentPrompt[] = [];
    // A fresh cache: what a restarted agent has.
    const result = await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), forUser: 'traveller-ada', onAuthorizationRequired: (prompt) => void prompts.push(prompt) });
    expect(result).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(prompts).toEqual([]);
    expect(claimsOf(calls.find((call) => call.url.endsWith('/v1/consent/grants'))!.request!)).toMatchObject({ iss: AGENT, serviceDid: SERVICE, forUser: 'traveller-ada', aud: `${HELIX}/v1/consent/grants` });

    // Another person's label: nothing filed for her, so she is asked.
    const other = await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), forUser: 'traveller-grace', waitForUser: false });
    expect(other).toMatchObject({ status: 'authorization_required' });
    // No label at all: refused before Helix is asked anything.
    const before = calls.length;
    await expect(consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), waitForUser: false })).rejects.toMatchObject({ reason: 'for_user_required' });
    expect(calls.length).toBe(before);
  });

  it('asks the user when the filed grant does not cover the request, or Helix cannot be asked', async () => {
    const narrow = await hop({ allowedAction: ['orders:refund'] });
    const service = shop(new Set());
    const { fetch } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [narrow] } }),
      [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 404, body: {} }),
    });
    expect(await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), forUser: 'ada', waitForUser: false })).toMatchObject({ status: 'authorization_required' });
    const { fetch: refusing } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 500, body: {} }), [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 404, body: {} }) });
    expect(await consent.callWithConsent(CALL, { ...base, send: service.send, fetch: refusing, grants: new consent.ConsentGrants(), forUser: 'ada', waitForUser: false })).toMatchObject({ status: 'authorization_required' });
  });

  it("reads the grants it filed, keeping only those it can carry, and passes Helix's refusal on", async () => {
    const grant = await hop();
    const foreign = await hop({ target: 'did:web:other.example:services:x' });
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [grant, foreign, 'junk'] } }) });
    expect((await consent.findFiledConsentGrants({ helixUrl: `${HELIX}/`, signer: agentSigner, serviceDid: SERVICE, forUser: 'ada', fetch })).map((g) => g.id)).toEqual([grant.id]);
    const { fetch: refused } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 400, body: { error: { code: 'CONSENT_REQUEST_INVALID' } } }) });
    await expect(consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, forUser: 'ada', fetch: refused })).rejects.toMatchObject({ reason: 'consent_lookup_refused' });
    const { fetch: empty } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: {} }) });
    expect(await consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, forUser: 'ada', fetch: empty })).toEqual([]);
  });

  it("refuses a challenge whose Helix the service's DID document does not name, before asking any Helix", async () => {
    const service = shop(new Set(), { helixUrl: 'https://evil.example', ref: REF });
    const { fetch, calls } = helix({});
    await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: service.send, fetch })).rejects.toMatchObject({ reason: 'helix_url_mismatch' });
    expect(calls).toEqual([]);
  });

  it("refuses a challenge whose helixConsent is not one", async () => {
    for (const helixConsent of ['x', { helixUrl: 'ftp://h', ref: REF }, { helixUrl: 'not a url', ref: REF }, { helixUrl: HELIX, ref: 'short' }, { ref: REF }]) {
      const service = shop(new Set(), helixConsent);
      await expect(consent.callWithConsent(CALL, { ...base, forUser: 'ada', send: service.send, fetch: helix({}).fetch })).rejects.toMatchObject({ reason: 'challenge_malformed' });
    }
  });

  it('needs the label once the service asks for consent: nothing is asked or shown without one, and `user` counts as it', async () => {
    const grant = await hop();
    for (const label of [{}, { forUser: '' }, { user: '' }]) {
      const service = shop(new Set([grant.id]));
      const { fetch, calls } = helix({});
      const shown = vi.fn();
      const refused = consent.callWithConsent(CALL, { ...base, ...label, send: service.send, fetch, grants: new consent.ConsentGrants(), onAuthorizationRequired: shown });
      await expect(refused).rejects.toBeInstanceOf(ConsentFlowError);
      await expect(refused).rejects.toMatchObject({ reason: 'for_user_required', httpStatus: 400, message: consent.FOR_USER_REQUIRED_MESSAGE });
      expect(calls).toEqual([]);
      expect(shown).not.toHaveBeenCalled();
      expect(service.sent).toHaveLength(1);
    }
    // The earlier name is the label too.
    const service = shop(new Set([grant.id]));
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 200, body: { grants: [grant] } }) });
    expect(await consent.callWithConsent(CALL, { ...base, user: 'ada', send: service.send, fetch, grants: new consent.ConsentGrants() })).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    // A service that needs no consent: no label needed.
    const open = vi.fn(async () => ({ content: [{ type: 'text', text: 'ok' }] }));
    expect(await consent.callWithConsent(CALL, { ...base, send: open, fetch, grants: new consent.ConsentGrants() })).toMatchObject({ status: 'ok' });
  });

  it('the lookups that start or wait on consent need the label, and send nothing without one', async () => {
    const { fetch, calls } = helix({});
    const unlabelled = { signer: agentSigner, serviceDid: SERVICE, helixConsent: CONSENT, fetch } as unknown as Parameters<typeof consent.findChallengeConsent>[0];
    await expect(consent.findChallengeConsent(unlabelled)).rejects.toMatchObject({ reason: 'for_user_required' });
    await expect(consent.awaitChallengeConsent({ ...unlabelled, forUser: '' })).rejects.toMatchObject({ reason: 'for_user_required' });
    await expect(consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, fetch } as unknown as Parameters<typeof consent.findFiledConsentGrants>[0])).rejects.toMatchObject({ reason: 'for_user_required' });
    expect(calls).toEqual([]);
  });
  it('appUserId is the name for the person: grants are filed and found under it (sent as forUser, which every Helix reads)', async () => {
    const grant = await hop();
    const service = shop(new Set([grant.id]));
    const filedFor = new Map<string, unknown[]>([['u_42', [grant]]]);
    const { fetch, calls } = helix({
      [`POST ${HELIX}/v1/consent/grants`]: (body) => ({ status: 200, body: { grants: filedFor.get(claimsOf(body!['request'] as string)['forUser'] as string) ?? [] } }),
      [`POST ${HELIX}/v1/consent/challenges`]: () => ({ status: 404, body: {} }),
    });
    expect(await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), appUserId: 'u_42' })).toMatchObject({ status: 'ok', grant: { id: grant.id } });
    expect(claimsOf(calls.find((call) => call.url.endsWith('/v1/consent/grants'))!.request!)).toMatchObject({ forUser: 'u_42' });
    expect((await consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, appUserId: 'u_42', fetch })).map((g) => g.id)).toEqual([grant.id]);
    expect(await consent.findChallengeConsent({ signer: agentSigner, serviceDid: SERVICE, helixConsent: CONSENT, appUserId: 'u_42', fetch })).toBeUndefined();
    expect(claimsOf(calls.at(-1)!.request!)).toMatchObject({ forUser: 'u_42', challengeRef: REF });
    // The same value under the old name too is fine.
    expect(await consent.callWithConsent(CALL, { ...base, send: service.send, fetch, grants: new consent.ConsentGrants(), appUserId: 'u_42', forUser: 'u_42', user: 'u_42' })).toMatchObject({ status: 'ok' });
  });

  it('refuses appUserId and an earlier name of it naming different people, before anything is sent', async () => {
    const service = shop(new Set());
    const { fetch, calls } = helix({});
    for (const names of [{ appUserId: 'a', forUser: 'b' }, { appUserId: 'a', user: 'b' }, { forUser: 'a', user: 'b' }]) {
      await expect(consent.callWithConsent(CALL, { ...base, ...names, send: service.send, fetch, grants: new consent.ConsentGrants() })).rejects.toMatchObject({
        name: 'ConsentFlowError',
        reason: consent.ConsentReasons.APP_USER_ID_CONFLICT,
        httpStatus: 400,
      });
    }
    await expect(consent.findChallengeConsent({ signer: agentSigner, serviceDid: SERVICE, helixConsent: CONSENT, appUserId: 'a', forUser: 'b', fetch })).rejects.toMatchObject({ reason: 'app_user_id_conflict' });
    await expect(consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, appUserId: 'a', forUser: 'b', fetch })).rejects.toMatchObject({ reason: 'app_user_id_conflict' });
    expect(service.sent).toHaveLength(0);
    expect(calls).toEqual([]);
  });

  it("carries Helix's fix link (error.fixUrl) on a consent refusal", async () => {
    const fixUrl = 'https://app.helixid.dev/account/verify-email';
    const { fetch } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 403, body: { error: { code: 'EMAIL_NOT_VERIFIED', message: 'Verify your email', fixUrl } } }) });
    const error = await consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, appUserId: 'ada', fetch }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({ reason: 'consent_lookup_refused', helixCode: 'EMAIL_NOT_VERIFIED', fixUrl, details: { fixUrl } });
    const { fetch: plain } = helix({ [`POST ${HELIX}/v1/consent/grants`]: () => ({ status: 403, body: { error: { code: 'X', fixUrl: '' } } }) });
    const without = (await consent.findFiledConsentGrants({ helixUrl: HELIX, signer: agentSigner, serviceDid: SERVICE, appUserId: 'ada', fetch: plain }).catch((caught: unknown) => caught)) as ConsentFlowError;
    expect(without.fixUrl).toBeUndefined();
    expect(without.details).not.toHaveProperty('fixUrl');
  });
});
