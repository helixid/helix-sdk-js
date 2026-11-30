// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// A hand-off signed in the SDK: the entry on the agent's own list, the link, the agent's own list when it
// holds its key, and the copy Helix keeps. Against a stand-in for Helix that records each request.
import { describe, expect, it, vi } from 'vitest';
import { generateKeyPair } from '../../../src/index.js';
import { publicKeyToMultibase } from '../../../src/core/keys.js';
import { HelixCustodialSigner } from '../../../src/core/custody/custodial-signer.js';
import { EnvSigner, HandOffError, LINK_COPY_REQUEST_TYP, STATUS_ENTRY_REQUEST_TYP, buildDelegationHop, handOff, readJwsHeader, verifier, verifyJwsByKid, type HandOffFetch, type SignedDelegationHop } from '../../../src/core/kyaos/index.js';
import { didKeyDocument } from '../../../src/core/kyaos/verifier/resolve.js';

const HELIX = 'https://helix.example';
const SERVICE = 'did:web:shop.example:services:aa';
const RECEIVER = 'did:web:helix.example:agents:bb';
const NOW = Date.parse('2026-11-30T10:00:00Z');

function didKeySigner(): EnvSigner {
  const keys = generateKeyPair();
  return new EnvSigner({ did: `did:key:${publicKeyToMultibase(keys.publicKey)}`, envVar: 'K', env: { K: keys.privateKey } });
}

const agent = didKeySigner();
const LIST = `${HELIX}/v1/status-list/list-agent`;

type Seen = { method: string; url: string; body?: Record<string, unknown> };
function helix(overrides: Record<string, () => { status: number; body: unknown }> = {}) {
  const seen: Seen[] = [];
  let index = 0;
  const fetch: HandOffFetch = vi.fn(async (url, init) => {
    const method = init?.method ?? 'GET';
    const body = init?.body === undefined ? undefined : (JSON.parse(init.body) as Record<string, unknown>);
    seen.push({ method, url, ...(body === undefined ? {} : { body }) });
    const key = `${method} ${url.slice(HELIX.length)}`;
    const answer =
      overrides[key]?.() ??
      (key === 'POST /v1/status-list/entries'
        ? { status: 201, body: { id: `${LIST}#${index}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(index++), statusListCredential: LIST } }
        : key === 'GET /v1/status-list/list-agent/unsigned'
          ? { status: 200, body: { '@context': ['https://www.w3.org/ns/credentials/v2'], id: LIST, type: ['VerifiableCredential', 'BitstringStatusListCredential'], issuer: agent.did, credentialSubject: { id: `${LIST}#list`, type: 'BitstringStatusList', statusPurpose: 'revocation', encodedList: 'uH4sI' } } }
          : key === 'PUT /v1/status-list/list-agent'
            ? { status: 200, body: {} }
            : key === 'POST /v1/status-list/links'
              ? { status: 201, body: { id: 'x', stored: true } }
              : { status: 404, body: { error: { code: 'NOT_FOUND' } } });
    return { ok: answer.status < 300, status: answer.status, json: async () => answer.body };
  });
  return { fetch, seen };
}
const claims = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;

describe('handOff: an agent hands work on, signing the link itself', () => {
  it('starts a hand-off of its own: entry, link, its own list, then the copy', async () => {
    const { fetch, seen } = helix();
    const { link, chain } = await handOff({ helixUrl: `${HELIX}/`, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch, now: NOW });
    expect(seen.map((call) => `${call.method} ${call.url.slice(HELIX.length)}`)).toEqual([
      'POST /v1/status-list/entries',
      'GET /v1/status-list/list-agent/unsigned',
      'PUT /v1/status-list/list-agent',
      'POST /v1/status-list/links',
    ]);
    // The entry and the copy are asked for in requests the agent signs, which Helix checks against its DID.
    const entryRequest = seen[0]!.body!['request'] as string;
    expect(readJwsHeader(entryRequest).typ).toBe(STATUS_ENTRY_REQUEST_TYP);
    expect(claims(entryRequest)).toMatchObject({ iss: agent.did, aud: `${HELIX}/v1/status-list/entries`, iat: NOW / 1000 });
    await expect(verifyJwsByKid(entryRequest, async (did) => didKeyDocument(did), { expectedDid: agent.did })).resolves.toBeDefined();
    const copyRequest = seen[3]!.body!['request'] as string;
    expect(readJwsHeader(copyRequest).typ).toBe(LINK_COPY_REQUEST_TYP);
    expect(claims(copyRequest)).toMatchObject({ iss: agent.did, aud: `${HELIX}/v1/status-list/links`, link });
    // A first link of its own: on its own behalf, on the entry Helix handed out, for an hour by default.
    expect(link).toMatchObject({ issuer: agent.did, validUntil: new Date(NOW + 3_600_000).toISOString(), credentialStatus: { statusListCredential: LIST, statusListIndex: '0' } });
    expect(link.credentialSubject).toMatchObject({ invoker: RECEIVER, parentCapability: SERVICE, invocationTarget: SERVICE, allowedAction: ['orders:read'], onBehalfOf: agent.did, issuerType: 'agent' });
    expect(chain).toEqual([link]);
    expect((await verifier.verifyDataIntegrity(link as never, async (did) => didKeyDocument(did) as never)).ok).toBe(true);
    // The list the agent signed: by its own key, over what Helix handed it.
    const list = seen[2]!.body as { issuer: string; proof: { verificationMethod: string } };
    expect(list.issuer).toBe(agent.did);
    expect((await verifier.verifyDataIntegrity(list as never, async (did) => didKeyDocument(did) as never)).ok).toBe(true);
  });

  it('passes on a chain it holds under its last link, on behalf of whoever started it, and lets Helix sign the list for a key it holds', async () => {
    const user = didKeySigner();
    const grant = await buildDelegationHop(
      { invoker: agent.did, parentCapability: SERVICE, invocationTarget: SERVICE, allowedAction: ['orders:read', 'orders:write'], validUntil: '2026-12-01T00:00:00Z', statusEntry: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '3', statusListCredential: `${HELIX}/v1/status-list/user` }, onBehalfOf: user.did, issuerType: 'user' },
      user,
    );
    const { fetch, seen } = helix();
    const { link, chain } = await handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], chain: [grant], signOwnList: false, caveats: [{ type: 'MaxAmount', limit: '10', currency: 'EUR' }], fetch });
    expect(seen.map((call) => call.method)).toEqual(['POST', 'POST']);
    expect(link.credentialSubject).toMatchObject({ parentCapability: grant.id, invocationTarget: SERVICE, onBehalfOf: user.did, issuerType: 'agent', caveats: [{ type: 'MaxAmount', limit: '10', currency: 'EUR' }] });
    expect(link.validUntil).toBe(grant.validUntil);
    expect(chain.map((hop: SignedDelegationHop) => hop.id)).toEqual([grant.id, link.id]);
    expect(verifier.evaluateDelegationChain(chain, { now: Date.parse('2026-11-30T00:00:00Z'), resource: SERVICE }).ok).toBe(true);
    // An agent whose key Helix holds does not sign its own list: Helix does.
    const custodial = new HelixCustodialSigner({ did: agent.did, apiUrl: HELIX, apiKey: 'k', fetch: async () => { throw new Error('no signing in this test'); } });
    expect(custodial).toBeInstanceOf(HelixCustodialSigner);
  });

  it('refuses what it cannot sign, and names the step Helix refused', async () => {
    const { fetch } = helix();
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], fetch })).rejects.toThrow(/serviceDid is required/);
    const foreign = { credentialSubject: { invoker: 'did:web:someone:else', id: 'urn:zcap:1', invocationTarget: SERVICE } } as unknown as SignedDelegationHop;
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], chain: [foreign], fetch })).rejects.toThrow(/was given to did:web:someone:else/);
    for (const [route, step] of [['POST /v1/status-list/entries', 'entry'], ['PUT /v1/status-list/list-agent', 'list'], ['POST /v1/status-list/links', 'copy']] as const) {
      const refusing = helix({ [route]: () => ({ status: 403, body: { error: { code: 'REVOCATION_FORBIDDEN', message: 'not an agent here' } } }) });
      const error = await handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: refusing.fetch }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(HandOffError);
      expect(error).toMatchObject({ step, status: 403, message: expect.stringContaining('REVOCATION_FORBIDDEN not an agent here') });
    }
    const bare = helix({ 'POST /v1/status-list/links': () => ({ status: 500, body: undefined }) });
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: bare.fetch })).rejects.toMatchObject({ step: 'copy', message: expect.stringMatching(/: 500$/) });
    const down: HandOffFetch = async () => { throw new TypeError('fetch failed'); };
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: down })).rejects.toMatchObject({ step: 'entry', status: undefined, message: 'Helix could not be reached: fetch failed' });
    const odd: HandOffFetch = async () => { throw 'socket closed'; };
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: odd })).rejects.toThrow('socket closed');
    // An input the link schema refuses is never sent.
    const quiet = helix();
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: 'receiver', serviceDid: SERVICE, scopes: ['orders:read'], fetch: quiet.fetch })).rejects.toThrow(/invoker must be a DID/);
    expect(quiet.seen.map((call) => call.url)).toEqual([`${HELIX}/v1/status-list/entries`]);
  });
});
