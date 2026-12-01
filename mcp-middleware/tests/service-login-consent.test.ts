// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// Consent that starts at the service: the challenge points at the service's own page; after its login the
// service creates the consent request for the user who logged in and sends them to Helix with a pass.
import { describe, expect, it, vi } from 'vitest';
import { kyaos, generateKeyPair } from '@helixid/sdk-js';
import { ConsentStartUnknownError, MemoryConsentStartStore, createServiceLoginConsent } from '../src/service-login-consent.js';
import { MemoryResumeTokenStore } from '../src/resume-token-store.js';
import { createNeedsAuthorization } from '../src/needs-authorization.js';

const HELIX = 'https://helix.example';
const SERVICE = 'did:web:air.example:services:aa';
const AGENT = 'did:web:helix.example:agents:bb';
const signer = new kyaos.EnvSigner({ did: SERVICE, envVar: 'K', env: { K: generateKeyPair().privateKey } });
const CONTEXT = { agentDid: AGENT, tool: 'book_flight', scopes: ['flights:book'] };

function fakeHelix(status = 201, answer: 'pending' | 'approved' = 'pending') {
  const requests: string[] = [];
  const fetch: kyaos.consent.ConsentFetch = vi.fn(async (url: string, init?: { body?: string }) => {
    requests.push((JSON.parse(init?.body ?? '{}') as { request?: string }).request ?? '');
    if (url.endsWith('/withdrawals')) return { ok: true, status: 200, json: async () => ({ consentId: 'c1', userDid: 'did:key:z', revoked: ['c1'] }) };
    const created = { id: 'req-7', authorizationUrl: `${HELIX}/consent/req-7`, resultUrl: '', expiresAt: 1, status: answer, ...(answer === 'approved' ? { consentId: 'grant-1' } : {}) };
    return { ok: status < 300, status, json: async () => (status < 300 ? created : { error: { code: 'X' } }) };
  });
  return { fetch, requests };
}

const claims = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;
const startIdOf = (target: string | { url: string }): string => new URL(typeof target === 'string' ? target : target.url).searchParams.get('start')!;

describe('createServiceLoginConsent', () => {
  it("points the challenge at the service's own page, then creates the request for the user who logged in and signs the pass", async () => {
    const { fetch, requests } = fakeHelix();
    const now = Date.parse('2026-12-01T10:00:00Z');
    const consent = createServiceLoginConsent({
      helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 3600, loginUrl: 'https://air.example/consent?lang=en',
      display: { serviceName: 'Helix Air' }, returnUrl: 'https://air.example/done', fetch, now: () => now,
    });

    const link = await consent.authorizationUrl(CONTEXT);
    expect(link.url).toMatch(/^https:\/\/air\.example\/consent\?lang=en&start=[A-Za-z0-9_-]{24}$/);
    // The challenge also names this service's Helix and the start id, which the agent asks Helix about.
    expect(link.helixConsent).toEqual({ helixUrl: HELIX, ref: startIdOf(link) });
    // Nothing reaches Helix until the user has logged in at the service.
    expect(fetch).not.toHaveBeenCalled();

    const started = await consent.start(startIdOf(link), 'ada');
    expect(started).toMatchObject({ requestId: 'req-7', reused: false });
    const pass = new URL(started.url!).searchParams.get('pass')!;
    expect(started.url).toBe(`${HELIX}/consent/req-7?pass=${encodeURIComponent(pass)}`);
    expect(claims(pass)).toMatchObject({ iss: SERVICE, aud: `${HELIX}/consent/req-7`, consentRequestId: 'req-7', serviceUserId: 'ada', exp: now / 1000 + 120 });
    // The consent request names the user who logged in, and the grant is for the agent and scopes the challenge asked.
    expect(claims(requests[0]!)).toMatchObject({
      iss: SERVICE,
      serviceUserId: 'ada',
      display: { serviceName: 'Helix Air' },
      returnUrl: 'https://air.example/done',
      challengeRef: startIdOf(link),
      reuseLiveGrant: true,
      grant: { validUntil: new Date(now + 3_600_000).toISOString(), credentialSubject: { invoker: AGENT, invocationTarget: SERVICE, allowedAction: ['flights:book'] } },
    });
  });

  it("sends the user back at once when their live grant already answered the request: no Helix page, no pass", async () => {
    const { fetch, requests } = fakeHelix(201, 'approved');
    const consent = createServiceLoginConsent({ helixUrl: `${HELIX}/`, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', returnUrl: 'https://air.example/done', fetch });
    expect(await consent.start(startIdOf(await consent.authorizationUrl(CONTEXT)), 'ada')).toEqual({ url: 'https://air.example/done', requestId: 'req-7', reused: true });
    expect(requests).toHaveLength(1);
    const bare = createServiceLoginConsent({ helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', fetch });
    expect(await bare.start(startIdOf(await bare.authorizationUrl(CONTEXT)), 'ada')).toEqual({ url: undefined, requestId: 'req-7', reused: true });
  });

  it('uses each start once, and refuses one that is unknown or expired', async () => {
    const { fetch } = fakeHelix();
    let now = 1_000_000;
    const consent = createServiceLoginConsent({ helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', startTtlSeconds: 30, fetch, now: () => now });

    const once = startIdOf(await consent.authorizationUrl(CONTEXT));
    await consent.start(once, 'ada', { returnUrl: 'https://air.example/other' });
    await expect(consent.start(once, 'ada')).rejects.toBeInstanceOf(ConsentStartUnknownError);
    await expect(consent.start('never-issued', 'ada')).rejects.toThrow(/no longer valid/);
    await expect(consent.start('', 'ada')).rejects.toBeInstanceOf(ConsentStartUnknownError);

    const late = startIdOf(await consent.authorizationUrl(CONTEXT));
    now += 31_000;
    await expect(consent.start(late, 'ada')).rejects.toBeInstanceOf(ConsentStartUnknownError);
    await expect(consent.start(startIdOf(await consent.authorizationUrl(CONTEXT)), '')).rejects.toThrow(/logged in/);
  });

  it("passes Helix's refusal on, and withdraws through Helix", async () => {
    const refused = fakeHelix(403);
    const consent = createServiceLoginConsent({ helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', fetch: refused.fetch });
    await expect(consent.start(startIdOf(await consent.authorizationUrl(CONTEXT)), 'ada')).rejects.toMatchObject({ reason: 'consent_request_refused' });

    const ok = fakeHelix();
    const withdrawing = createServiceLoginConsent({ helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', fetch: ok.fetch });
    expect(await withdrawing.withdraw('c1')).toMatchObject({ revoked: ['c1'] });
    expect(claims(ok.requests[0]!)).toMatchObject({ consentId: 'c1', aud: `${HELIX}/v1/consent/withdrawals` });
  });

  it('refuses options that cannot work', () => {
    const base = { helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent' };
    expect(() => createServiceLoginConsent({ ...base, windowSeconds: 0 })).toThrow(/windowSeconds/);
    expect(() => createServiceLoginConsent({ ...base, serviceDid: 'did:web:other.example' })).toThrow(/signer must be the service DID/);
    expect(() => createServiceLoginConsent({ ...base, loginUrl: 'ftp://air.example/consent' })).toThrow(/http\(s\)/);
    expect(() => createServiceLoginConsent({ ...base, startTtlSeconds: -1 })).toThrow(/startTtlSeconds/);
  });

  it("is the challenge's authorizationUrl: the signed challenge carries the service's page", async () => {
    const consent = createServiceLoginConsent({ helixUrl: HELIX, serviceDid: SERVICE, signer, windowSeconds: 60, loginUrl: 'https://air.example/consent', fetch: fakeHelix().fetch });
    const needs = createNeedsAuthorization({ authorizationUrl: consent.authorizationUrl, store: new MemoryResumeTokenStore(), serviceDid: SERVICE });
    const error = await needs.challenge({ ...CONTEXT });
    expect(error.challenge.authorizationUrl).toMatch(/^https:\/\/air\.example\/consent\?start=/);
    expect(error.challenge.helixConsent).toEqual({ helixUrl: HELIX, ref: startIdOf(error.challenge.authorizationUrl) });
  });
});

describe('MemoryConsentStartStore', () => {
  it('gives each start back once and drops expired ones as it goes', () => {
    const store = new MemoryConsentStartStore();
    store.put('a', { ...CONTEXT, expiresAt: Date.now() + 60_000 });
    store.put('old', { ...CONTEXT, expiresAt: Date.now() - 1 });
    expect(store.take('a')).toMatchObject({ agentDid: AGENT });
    expect(store.take('a')).toBeUndefined();
    expect(store.take('old')).toBeUndefined();
  });
});
