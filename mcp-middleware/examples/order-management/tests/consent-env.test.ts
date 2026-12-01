// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The sample's consent: its own /consent page logs the user in, then sends them to Helix's page with a pass.
import { describe, expect, it, vi } from 'vitest';
import { generateKeyPair, kyaos } from '@helixid/sdk-js';
import { consentFromSettings, describeConsent, readConsentSettings, requireConsentFor } from '../src/consent-env.js';

const SERVICE = 'did:web:shop.example:services:aa';
const AGENT = 'did:web:helix.example:agents:bb';
const USERS = 'ada:pw-a, grace:pw:with:colons';

describe('readConsentSettings', () => {
  it('is off without the URL, and refuses its other variables alone', () => {
    expect(readConsentSettings({})).toBeUndefined();
    expect(() => readConsentSettings({ KYAOS_CONSENT_USERS: 'u:p' })).toThrow('KYAOS_CONSENT_USERS needs KYAOS_HELIX_CONSENT_URL');
  });

  it('reads the URL, the users the login page knows, the window and the branding', () => {
    expect(readConsentSettings({ KYAOS_HELIX_CONSENT_URL: 'https://helix.example/', KYAOS_CONSENT_USERS: USERS })).toEqual({
      helixUrl: 'https://helix.example',
      windowSeconds: 86_400,
      users: new Map([['ada', 'pw-a'], ['grace', 'pw:with:colons']]),
    });
    expect(
      readConsentSettings({ KYAOS_HELIX_CONSENT_URL: 'http://127.0.0.1:3000', KYAOS_CONSENT_WINDOW_SECONDS: '600', KYAOS_CONSENT_USERS: 'ada:x', KYAOS_CONSENT_SERVICE_NAME: 'Orders' }),
    ).toMatchObject({ helixUrl: 'http://127.0.0.1:3000', windowSeconds: 600, serviceName: 'Orders' });
    for (const env of [
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example' },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: ' , ' },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: 'nopassword' },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: ':pw' },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: 'ada:' },
      { KYAOS_HELIX_CONSENT_URL: 'not a url', KYAOS_CONSENT_USERS: USERS },
      { KYAOS_HELIX_CONSENT_URL: 'ftp://helix.example', KYAOS_CONSENT_USERS: USERS },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: USERS, KYAOS_CONSENT_WINDOW_SECONDS: '0' },
      { KYAOS_HELIX_CONSENT_URL: 'https://helix.example', KYAOS_CONSENT_USERS: USERS, KYAOS_CONSENT_WINDOW_SECONDS: '1.5' },
    ]) {
      expect(() => readConsentSettings(env)).toThrow();
    }
  });

  it('describes itself', () => {
    expect(describeConsent(undefined)).toMatch(/off/);
    expect(describeConsent({ helixUrl: 'https://h', windowSeconds: 60, users: new Map([['u', 'p']]) })).toBe('Helix https://h, window 60 s, sign-in at /consent for 1 demo user');
    expect(describeConsent({ helixUrl: 'https://h', windowSeconds: 60, users: new Map([['u', 'p'], ['v', 'q']]) })).toBe('Helix https://h, window 60 s, sign-in at /consent for 2 demo users');
  });
});

describe('consentFromSettings', () => {
  const signer = new kyaos.EnvSigner({ did: SERVICE, envVar: 'K', env: { K: generateKeyPair().privateKey } });

  it("points the challenge at this service's /consent, starts consent at Helix for the user who logged in, and verifies retries", async () => {
    const requests: string[] = [];
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockImplementation(async (_url, init) => {
      requests.push((JSON.parse(String((init as RequestInit).body)) as { request: string }).request);
      return new Response(JSON.stringify({ id: 'x', authorizationUrl: 'https://helix.example/consent/x', resultUrl: '', expiresAt: 1, status: 'pending' }), { status: 201 });
    });
    const verify = vi.fn(async () => ({ ok: true, agentDid: AGENT, effectiveScopes: ['orders:read'], reasons: [] }) as never);
    const holder: { verifier?: { verify: typeof verify } } = {};
    const consent = consentFromSettings({ helixUrl: 'https://helix.example', windowSeconds: 60, users: new Map(), serviceName: 'Orders' }, SERVICE, signer, () => holder.verifier, 'https://shop.example/consent');
    const { url: link, helixConsent } = await consent.authorizationUrl({ agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'] });
    expect(link).toMatch(/^https:\/\/shop\.example\/consent\?start=/);
    expect(helixConsent).toEqual({ helixUrl: 'https://helix.example', ref: new URL(link).searchParams.get('start') });
    expect(requests).toEqual([]);
    const url = await consent.start(new URL(link).searchParams.get('start')!, 'ada');
    expect(url).toMatch(/^https:\/\/helix\.example\/consent\/x\?pass=/);
    const claims = JSON.parse(Buffer.from(requests[0]!.split('.')[1]!, 'base64url').toString()) as { serviceUserId: string; display: unknown };
    expect(claims).toMatchObject({ serviceUserId: 'ada', display: { serviceName: 'Orders' } });
    const retry = { credential: { id: 'hop' }, token: { agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'], expiresAt: 0 }, agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'] };
    await expect(consent.authorizer(retry)).rejects.toThrow(/no local verifier/);
    holder.verifier = { verify };
    expect(await consent.authorizer(retry)).toEqual({ scopes: ['orders:read'] });
    const plain = consentFromSettings({ helixUrl: 'https://helix.example', windowSeconds: 60, users: new Map() }, SERVICE, signer, () => holder.verifier, 'https://shop.example/consent');
    await plain.start(new URL((await plain.authorizationUrl({ agentDid: AGENT, tool: 't', scopes: ['a'] })).url).searchParams.get('start')!, 'grace');
    expect(JSON.parse(Buffer.from(requests[1]!.split('.')[1]!, 'base64url').toString())).not.toHaveProperty('display');
    fetchMock.mockRestore();
  });
});

describe('requireConsentFor', () => {
  it("keeps every tool out of the agent's own authority, and keeps the other per-tool settings", () => {
    expect(requireConsentFor(undefined, ['lookup_order', 'cancel_order'])).toEqual({
      lookup_order: { requireDelegation: true },
      cancel_order: { requireDelegation: true },
    });
    expect(requireConsentFor({ lookup_order: { minimumLevel: 'L2' } }, ['lookup_order'])).toEqual({
      lookup_order: { minimumLevel: 'L2', requireDelegation: true },
    });
  });
});
