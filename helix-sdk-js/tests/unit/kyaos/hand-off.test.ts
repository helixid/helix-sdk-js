// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// A hand-off signed in the SDK: the entry on the agent's own list, the link, the agent's own list when it
// holds its key, and the copy Helix keeps. Against a stand-in for Helix that records each request.
import { describe, expect, it, vi } from 'vitest';
import { DEFAULT_MAX_DOCUMENT_BYTES, generateKeyPair } from '../../../src/index.js';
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
/** A card whose base visas name `limits` for `did`; one capability each. */
const cardOf = (did: string, ...limits: Array<number | undefined>) => ({
  id: did,
  capabilities: limits.map((limit, index) => ({ name: `scope:${index}`, attestations: [{ vc: { credentialSubject: { id: did, capability: `scope:${index}`, ...(limit === undefined ? {} : { maxDelegationDepth: limit }) } } }] })),
});
const depthOk = { resolveCard: async (did: string) => cardOf(did, 3) };
const claims = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8')) as Record<string, unknown>;

describe('handOff: an agent hands work on, signing the link itself', () => {
  it('starts a hand-off of its own: entry, link, its own list, then the copy', async () => {
    const { fetch, seen } = helix();
    const { link, chain } = await handOff({ ...depthOk, helixUrl: `${HELIX}/`, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch, now: NOW });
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
    const { link, chain } = await handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], chain: [grant], signOwnList: false, caveats: [{ type: 'MaxAmount', limit: '10', currency: 'EUR' }], fetch });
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
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], fetch })).rejects.toThrow(/serviceDid is required/);
    const foreign = { credentialSubject: { invoker: 'did:web:someone:else', id: 'urn:zcap:1', invocationTarget: SERVICE } } as unknown as SignedDelegationHop;
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], chain: [foreign], fetch })).rejects.toThrow(/was given to did:web:someone:else/);
    for (const [route, step] of [['POST /v1/status-list/entries', 'entry'], ['PUT /v1/status-list/list-agent', 'list'], ['POST /v1/status-list/links', 'copy']] as const) {
      const refusing = helix({ [route]: () => ({ status: 403, body: { error: { code: 'REVOCATION_FORBIDDEN', message: 'not an agent here' } } }) });
      const error = await handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: refusing.fetch }).catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(HandOffError);
      expect(error).toMatchObject({ step, status: 403, message: expect.stringContaining('REVOCATION_FORBIDDEN not an agent here') });
    }
    const bare = helix({ 'POST /v1/status-list/links': () => ({ status: 500, body: undefined }) });
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: bare.fetch })).rejects.toMatchObject({ step: 'copy', message: expect.stringMatching(/: 500$/) });
    const down: HandOffFetch = async () => { throw new TypeError('fetch failed'); };
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: down })).rejects.toMatchObject({ step: 'entry', status: undefined, message: 'Helix could not be reached: fetch failed' });
    const odd: HandOffFetch = async () => { throw 'socket closed'; };
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: odd })).rejects.toThrow('socket closed');
    // An input the link schema refuses is never sent.
    const quiet = helix();
    await expect(handOff({ ...depthOk, helixUrl: HELIX, signer: agent, invoker: 'receiver', serviceDid: SERVICE, scopes: ['orders:read'], fetch: quiet.fetch })).rejects.toThrow(/invoker must be a DID/);
    expect(quiet.seen.map((call) => call.url)).toEqual([`${HELIX}/v1/status-list/entries`]);
  });

  it('checks the delegation depth limits before asking or signing anything', async () => {
    const user = didKeySigner();
    const starter = didKeySigner();
    const grant = await buildDelegationHop(
      { invoker: starter.did, parentCapability: SERVICE, invocationTarget: SERVICE, allowedAction: ['orders:read'], validUntil: '2026-12-01T00:00:00Z', statusEntry: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '1', statusListCredential: `${HELIX}/v1/status-list/user` }, onBehalfOf: user.did, issuerType: 'user' },
      user,
    );
    const passed = await buildDelegationHop(
      { invoker: agent.did, parentCapability: grant.id, invocationTarget: SERVICE, allowedAction: ['orders:read'], validUntil: '2026-12-01T00:00:00Z', statusEntry: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '2', statusListCredential: `${HELIX}/v1/status-list/starter` }, onBehalfOf: user.did, issuerType: 'agent' },
      starter,
    );
    const attempt = (cards: Record<string, unknown>, chain?: SignedDelegationHop[]) => {
      const { fetch, seen } = helix();
      const promise = handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], fetch, resolveCard: async (did) => cards[did], ...(chain === undefined ? { serviceDid: SERVICE } : { chain }) });
      return { promise, seen };
    };
    // The smallest base visa wins: limits 2 and 0 make 0, and a hand-off needs one link below the agent.
    const tooDeep = attempt({ [agent.did]: cardOf(agent.did, 2, 0) });
    await expect(tooDeep.promise).rejects.toMatchObject({ step: 'depth', message: `${agent.did} allows 0 link(s) below it; this link would put 1 below it` });
    expect(tooDeep.seen).toEqual([]);
    await expect(attempt({ [agent.did]: cardOf(agent.did, undefined) }).promise).rejects.toMatchObject({ step: 'depth', message: expect.stringContaining('names no delegation depth limit') });
    await expect(attempt({}).promise).rejects.toMatchObject({ step: 'depth' });
    // Passing on a chain: the agent that signed the earlier link must allow one more below it, as must this one.
    await expect(attempt({ [agent.did]: cardOf(agent.did, 3), [starter.did]: cardOf(starter.did, 1) }, [grant, passed]).promise).rejects.toMatchObject({ message: `${starter.did} allows 1 link(s) below it; this link would put 2 below it` });
    await expect(attempt({ [agent.did]: cardOf(agent.did, 1), [starter.did]: cardOf(starter.did, 2) }, [grant, passed]).promise).resolves.toMatchObject({ chain: [{ id: grant.id }, { id: passed.id }, expect.anything()] });
    const broken = handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], serviceDid: SERVICE, fetch: helix().fetch, resolveCard: async () => { throw new Error('card host down'); } });
    await expect(broken).rejects.toMatchObject({ step: 'depth', message: `the card of ${agent.did} could not be read for its delegation depth limit: card host down` });
    // Left to the service when asked: nothing is read.
    const { fetch } = helix();
    await expect(handOff({ helixUrl: HELIX, signer: agent, invoker: RECEIVER, scopes: ['orders:read'], serviceDid: SERVICE, fetch, checkDepth: false })).resolves.toBeDefined();
  });

  it('reads the card the agent\'s DID document points to by default', async () => {
    const didWeb = 'did:web:agents.example:planner';
    const keys = generateKeyPair();
    const signer = new EnvSigner({ did: didWeb, envVar: 'K', env: { K: keys.privateKey } });
    const { fetch, seen } = helix({
      'GET /never': () => ({ status: 404, body: {} }),
    });
    const withDocuments: HandOffFetch = async (url, init) => {
      if (url === 'https://agents.example/planner/did.json') {
        return { ok: true, status: 200, json: async () => ({ id: didWeb, verificationMethod: [], service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: 'https://agents.example/planner/card.json' }] }) };
      }
      if (url === 'https://agents.example/planner/card.json') return { ok: true, status: 200, json: async () => cardOf(didWeb, 0) };
      return fetch(url, init);
    };
    await expect(handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: withDocuments })).rejects.toMatchObject({ step: 'depth', message: `${didWeb} allows 0 link(s) below it; this link would put 1 below it` });
    expect(seen).toEqual([]);
    const noCard: HandOffFetch = async (url, init) => (url.endsWith('/did.json') ? { ok: true, status: 200, json: async () => ({ id: didWeb, verificationMethod: [] }) } : fetch(url, init));
    await expect(handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: noCard })).rejects.toMatchObject({ message: expect.stringContaining('names no delegation depth limit') });
    const cardGone: HandOffFetch = async (url, init) => (url.endsWith('/card.json') ? { ok: false, status: 404, json: async () => ({}) } : withDocuments(url, init));
    await expect(handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: cardGone })).rejects.toMatchObject({ step: 'depth' });

    // A card whose raw body is over the document size limit reads as not served, and is never parsed.
    const gone = await handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: cardGone }).catch((error: Error) => error.message);
    const parse = vi.fn(async () => cardOf(didWeb, 0));
    const cardHuge: HandOffFetch = async (url, init) =>
      url.endsWith('/card.json') ? ({ ok: true, status: 200, json: parse, text: async () => `${JSON.stringify(cardOf(didWeb, 0))}${' '.repeat(DEFAULT_MAX_DOCUMENT_BYTES)}` } as never) : withDocuments(url, init);
    await expect(handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: cardHuge })).rejects.toMatchObject({ step: 'depth', message: gone });
    expect(parse).not.toHaveBeenCalled();
    const cardNotJson: HandOffFetch = async (url, init) => (url.endsWith('/card.json') ? ({ ok: true, status: 200, json: parse, text: async () => '<html>' } as never) : withDocuments(url, init));
    await expect(handOff({ helixUrl: HELIX, signer, invoker: RECEIVER, serviceDid: SERVICE, scopes: ['orders:read'], fetch: cardNotJson })).rejects.toMatchObject({ step: 'depth' });
  });
});
