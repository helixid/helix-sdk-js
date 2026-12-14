// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The signing transport against a stand-in service: discovery, event-stream answers, sessions, the consent link
// as a tool result, the grant picked up on the next call, and identity from the environment.
import { describe, expect, it, vi } from 'vitest';
import { generateKeyPair } from '../../../src/index.js';
import { buildDIDDocument } from '../../../src/core/did.js';
import { publicKeyToMultibase } from '../../../src/core/keys.js';
import { signAttestationDocument } from '../../../src/core/credential-store.js';
import {
  DELEGATION_CHAIN_META_KEY,
  EnvSigner,
  HelixTransport,
  NEEDS_AUTHORIZATION,
  REQUEST_PROOF_META_KEY,
  RESPONSE_PROOF_ENVELOPE_PROFILE,
  RESPONSE_PROOF_META_KEY,
  authorizationRequiredResult,
  consent,
  hashRequest,
  hashResponse,
  helixTransport,
  proofPayload,
  readAnswer,
  signJws,
  type JsonRpcMessage,
  type ProofMeta,
  type TransportFetch,
} from '../../../src/core/kyaos/index.js';

const ORIGIN = 'https://orders.example';
const HELIX = 'https://helix.example';
const SERVICE = 'did:web:orders.example';
const serviceKeys = generateKeyPair();
const serviceSigner = new EnvSigner({ did: SERVICE, envVar: 'K', env: { K: serviceKeys.privateKey } });
const serviceDocument = buildDIDDocument(SERVICE, serviceKeys.publicKey);
const agentKeys = generateKeyPair();
const AGENT = `did:key:${publicKeyToMultibase(agentKeys.publicKey)}`;
const agent = new EnvSigner({ did: AGENT, envVar: 'K', env: { K: agentKeys.privateKey } });
const userKeys = generateKeyPair();
const USER = `did:key:${publicKeyToMultibase(userKeys.publicKey)}`;
const user = new EnvSigner({ did: USER, envVar: 'K', env: { K: userKeys.privateKey } });
const resolveDid = async (did: string) => (did === SERVICE ? serviceDocument : null);

const response = (status: number, body: string, headers: Record<string, string> = { 'content-type': 'application/json' }) => ({
  ok: status < 300,
  status,
  headers: { get: (name: string) => headers[name.toLowerCase()] ?? null },
  text: async () => body,
});

async function signedResult(request: { method: string; params: Record<string, unknown> }, result: Record<string, unknown>, outcome: ProofMeta['outcome'] = 'allowed'): Promise<Record<string, unknown>> {
  const meta: ProofMeta = {
    did: SERVICE,
    kid: `${SERVICE}#key-1`,
    ts: Math.floor(Date.now() / 1000),
    nonce: 'b6VZmm9hXn-otOETBkvlvQ',
    audience: SERVICE,
    sessionId: 'none',
    requestHash: hashRequest(request),
    responseHash: hashResponse(result, RESPONSE_PROOF_ENVELOPE_PROFILE),
    outcome,
    clientDid: AGENT,
    prf: RESPONSE_PROOF_ENVELOPE_PROFILE,
  };
  return { ...result, _meta: { [RESPONSE_PROOF_META_KEY]: { jws: await signJws(proofPayload(meta), serviceSigner), meta } } };
}

async function grant(validUntil = new Date(Date.now() + 3_600_000).toISOString()) {
  return signAttestationDocument(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2', 'https://w3id.org/security/zcap/v1', 'https://kya-os.org/ns/delegation/v1'],
      id: 'urn:zcap:grant-1',
      type: ['VerifiableCredential', 'DelegationCredential'],
      issuer: USER,
      validUntil,
      credentialSubject: { id: 'urn:zcap:grant-1', invoker: AGENT, parentCapability: SERVICE, invocationTarget: SERVICE, allowedAction: ['orders:refund'], onBehalfOf: USER, issuerType: 'user' },
      credentialStatus: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '0', statusListCredential: `${HELIX}/v1/status-list/u` },
    },
    user,
    new Date().toISOString(),
  );
}

/**
 * A service that signs its answers (or not), runs `lookup_order` for anyone, and asks consent for `refund_order` until
 * the call carries a grant. Helix answers the consent result and grant lookups.
 */
function service(options: { proofs?: boolean; stream?: boolean; unsigned?: boolean; approved?: () => unknown } = {}) {
  const seen: Array<{ url: string; body?: JsonRpcMessage; headers: Record<string, string> }> = [];
  const fetch: TransportFetch = vi.fn(async (url, init) => {
    const body = init.body === undefined ? undefined : (JSON.parse(init.body) as JsonRpcMessage);
    seen.push({ url, ...(body === undefined ? {} : { body }), headers: init.headers });
    if (url === `${ORIGIN}/.well-known/mcp`) {
      return response(200, JSON.stringify({ version: '1.0', serverDid: SERVICE, endpoints: { tools: `${ORIGIN}/mcp` }, clockSkewSeconds: 120, capabilities: { proofs: options.proofs ?? true } }));
    }
    if (url === `${HELIX}/v1/consent/grants`) return response(200, JSON.stringify({ grants: [] }));
    if (url === `${HELIX}/v1/consent/requests/req-1`) {
      const approved = options.approved?.();
      return response(200, JSON.stringify(approved === undefined ? { id: 'req-1', status: 'pending', expiresAt: 1 } : { id: 'req-1', status: 'approved', expiresAt: 1, consentId: 'urn:zcap:grant-1', hop: approved }));
    }
    if (url !== `${ORIGIN}/mcp` || body === undefined) return response(404, '');
    const reply = (message: Record<string, unknown>, headers: Record<string, string> = {}) =>
      options.stream
        ? response(200, `event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', id: body.id, ...message })}\n\n`, { 'content-type': 'text/event-stream', ...headers })
        : response(200, JSON.stringify({ jsonrpc: '2.0', id: body.id, ...message }), { 'content-type': 'application/json', ...headers });
    if (body.method === 'initialize') return reply({ result: { protocolVersion: '2025-06-18', capabilities: {}, serverInfo: { name: 'orders', version: '1' } } }, { 'mcp-session-id': 'sess-1' });
    if (body.id === undefined) return response(202, '');
    if (body.method !== 'tools/call') return reply({ result: { tools: [] } });
    const params = body.params as Record<string, unknown> & { name: string; _meta?: Record<string, unknown> };
    const request = { method: 'tools/call', params };
    if (params._meta?.[REQUEST_PROOF_META_KEY] === undefined) return response(401, JSON.stringify({ error: 'unauthorized' }));
    if (params.name === 'boom') return reply({ error: { code: -32000, message: 'the tool failed' } });
    if (params.name === 'refund_order' && params._meta[DELEGATION_CHAIN_META_KEY] === undefined) {
      const challenge = { error: NEEDS_AUTHORIZATION, message: 'refund_order needs the user', authorizationUrl: `${HELIX}/consent/req-1`, resumeToken: 'resume-token-000000000000000000000000000000', expiresAt: Math.floor(Date.now() / 1000) + 600, scopes: ['orders:refund'] };
      return reply({ result: await signedResult(request, { isError: true, content: [{ type: 'text', text: JSON.stringify(challenge) }], structuredContent: challenge }, 'needs_authorization') });
    }
    const result = { content: [{ type: 'text', text: `${params.name} done` }] };
    return reply({ result: options.unsigned ? result : await signedResult(request, result) });
  });
  return { fetch, seen };
}

async function exchange(transport: HelixTransport, message: JsonRpcMessage): Promise<JsonRpcMessage[]> {
  const got: JsonRpcMessage[] = [];
  transport.onmessage = (answer) => void got.push(answer);
  await transport.send(message);
  return got;
}
const call = (id: number, name: string): JsonRpcMessage => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: {} } });

describe('helixTransport', () => {
  it('reads the service DID, carries the session, signs tool calls, and checks the signed answer', async () => {
    const { fetch, seen } = service();
    const transport = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch, headers: { 'x-extra': '1' } });
    await transport.start();
    await transport.start();
    expect(transport.serviceDid).toBe(SERVICE);
    await exchange(transport, { jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    expect(transport.sessionId).toBe('sess-1');
    transport.setProtocolVersion('2025-06-18');
    expect(await exchange(transport, { jsonrpc: '2.0', method: 'notifications/initialized' })).toEqual([]);
    const [answer] = await exchange(transport, call(2, 'lookup_order'));
    expect(answer).toMatchObject({ id: 2, result: { content: [{ text: 'lookup_order done' }] } });
    const sent = seen.filter((entry) => entry.body?.method === 'tools/call').at(-1)!;
    expect(sent.headers).toMatchObject({ 'mcp-session-id': 'sess-1', 'mcp-protocol-version': '2025-06-18', 'x-extra': '1' });
    expect((sent.body!.params as { _meta: Record<string, unknown> })._meta[REQUEST_PROOF_META_KEY]).toBeDefined();
    // Other methods go unsigned, as they came.
    await exchange(transport, { jsonrpc: '2.0', id: 3, method: 'tools/list', params: {} });
    expect((seen.at(-1)!.body!.params as Record<string, unknown>)['_meta']).toBeUndefined();
    const closed = vi.fn();
    transport.onclose = closed;
    await transport.close();
    await transport.close();
    expect(closed).toHaveBeenCalledTimes(1);
    await expect(transport.send(call(4, 'x'))).rejects.toThrow('closed');
  });

  it('reads event-stream answers too', async () => {
    const { fetch } = service({ stream: true });
    const transport = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch });
    expect((await exchange(transport, call(1, 'lookup_order')))[0]).toMatchObject({ id: 1, result: { content: [{ text: 'lookup_order done' }] } });
    expect(readAnswer('text/event-stream', 'data: {"jsonrpc":"2.0","id":1}\n\n: ping\n\ndata: [{"jsonrpc":"2.0","id":2},{"jsonrpc":"2.0","id":3}]\n\n').map((message) => message.id)).toEqual([1, 2, 3]);
    expect(readAnswer('application/json', ' ')).toEqual([]);
  });

  it('refuses an unsigned answer from a service that says it signs, and takes one from a service that does not', async () => {
    const errors: Error[] = [];
    const strict = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: service({ unsigned: true }).fetch });
    strict.onerror = (error) => void errors.push(error);
    const [refused] = await exchange(strict, call(1, 'lookup_order'));
    expect(refused).toMatchObject({ id: 1, error: { code: -32603, message: expect.stringMatching(/_meta/) } });
    expect(errors).toHaveLength(1);
    const lax = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: service({ unsigned: true, proofs: false }).fetch });
    expect((await exchange(lax, call(1, 'lookup_order')))[0]).toMatchObject({ result: { content: [{ text: 'lookup_order done' }] } });
    // Told explicitly, the transport needs no discovery document for that.
    const told = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, serviceDid: SERVICE, requireSignedAnswers: false, fetch: service({ unsigned: true }).fetch });
    expect((await exchange(told, call(1, 'lookup_order')))[0]).toMatchObject({ result: expect.anything() });
  });

  it('turns a consent request into a tool result with the link, and carries the grant once the user approved', async () => {
    const state: { approved?: unknown } = {};
    const { fetch, seen } = service({ approved: () => state.approved });
    const prompts: unknown[] = [];
    const transport = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch, grants: new consent.ConsentGrants(), appUserId: 'ada', onAuthorizationRequired: (prompt) => void prompts.push(prompt) });
    const [first] = await exchange(transport, call(1, 'refund_order'));
    expect(first).toEqual({ jsonrpc: '2.0', id: 1, result: authorizationRequiredResult({ authorizationUrl: `${HELIX}/consent/req-1`, scopes: ['orders:refund'], expiresAt: expect.any(Number) as never, message: 'refund_order needs the user' }) });
    expect((first!.result as { content: Array<{ text: string }> }).content[0]!.text).toBe(`The user must allow orders:refund first. Ask them to open ${HELIX}/consent/req-1, approve, and then ask again.`);
    expect(prompts).toHaveLength(1);
    state.approved = await grant();
    const [second] = await exchange(transport, call(2, 'refund_order'));
    expect(second).toMatchObject({ id: 2, result: { content: [{ text: 'refund_order done' }] } });
    const carried = seen.filter((entry) => entry.body?.method === 'tools/call').at(-1)!.body!.params as { _meta: Record<string, unknown> };
    expect((carried._meta[DELEGATION_CHAIN_META_KEY] as Array<{ id: string }>)[0]!.id).toBe('urn:zcap:grant-1');
  });

  it('takes the user as appUserId or `user`, its earlier name, and refuses the two naming different people', async () => {
    const { fetch } = service();
    const earlier = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch, grants: new consent.ConsentGrants(), user: 'ada' });
    expect((await exchange(earlier, call(1, 'refund_order')))[0]).toMatchObject({ id: 1, result: { structuredContent: { authorizationUrl: `${HELIX}/consent/req-1` } } });
    const both = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch, grants: new consent.ConsentGrants(), appUserId: 'ada', user: 'grace' });
    both.onerror = () => undefined;
    expect((await exchange(both, call(2, 'refund_order')))[0]).toMatchObject({ id: 2, error: { message: expect.stringMatching(/appUserId and forUser \(its earlier name\) differ/) } });
  });

  it('hands the service\'s own errors on as they came, and HTTP refusals as transport errors', async () => {
    const { fetch } = service();
    const transport = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch });
    expect((await exchange(transport, call(1, 'boom')))[0]).toEqual({ jsonrpc: '2.0', id: 1, error: { code: -32000, message: 'the tool failed' } });
    const broken: TransportFetch = async (url, init) => (url === `${ORIGIN}/mcp` ? response(500, 'not json') : fetch(url, init));
    const failing = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: broken });
    expect((await exchange(failing, call(1, 'lookup_order')))[0]).toMatchObject({ error: { message: 'the service answered 500 with a body that is not JSON-RPC' } });
    const empty: TransportFetch = async (url, init) => (url === `${ORIGIN}/mcp` ? response(502, '') : fetch(url, init));
    const gone = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: empty });
    expect((await exchange(gone, { jsonrpc: '2.0', id: 9, method: 'tools/list' }))[0]).toMatchObject({ id: 9, error: { message: 'the service answered 502' } });
    expect((await exchange(gone, call(1, 'lookup_order')))[0]).toMatchObject({ error: { message: 'the service answered 502 without an answer to the call' } });
    // A refused request that is not a tool call, with a body that is no JSON-RPC message: the request gets an error.
    const listRefused: TransportFetch = async (url, init) => (url === `${ORIGIN}/mcp` ? response(401, JSON.stringify({ error: 'unauthorized' })) : fetch(url, init));
    const unauthorised = helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: listRefused });
    expect(await exchange(unauthorised, { jsonrpc: '2.0', id: 7, method: 'tools/list' })).toEqual([{ jsonrpc: '2.0', id: 7, error: { code: -32603, message: 'the service answered 401' } }]);
    expect(await exchange(unauthorised, { jsonrpc: '2.0', method: 'notifications/initialized' })).toEqual([]);
    const refusing: TransportFetch = async (url, init) => (url === `${ORIGIN}/mcp` ? response(403, JSON.stringify({ error: 'forbidden' })) : fetch(url, init));
    expect((await exchange(helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch: refusing }), call(1, 'lookup_order')))[0]).toMatchObject({ error: { message: 'the service answered 403' } });
  });

  it('takes its identity from the environment, and refuses a service that names another DID', async () => {
    const { fetch } = service();
    const custodial = helixTransport(`${ORIGIN}/mcp`, { resolveDid, fetch, env: { HELIX_AGENT_DID: AGENT, HELIX_API_KEY: 'k' } });
    await custodial.start();
    const own = helixTransport(`${ORIGIN}/mcp`, { resolveDid: async (did) => (did === AGENT ? { id: AGENT, verificationMethod: [{ id: `${AGENT}#key-1`, type: 'JsonWebKey2020', controller: AGENT, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(agentKeys.publicKey, 'hex').toString('base64url') } }] } : resolveDid(did)) as never, fetch, env: { HELIX_AGENT_DID: AGENT, HELIX_SIGNING_KEY: agentKeys.privateKey } });
    await own.start();
    await expect(helixTransport(`${ORIGIN}/mcp`, { resolveDid, fetch, env: {} }).start()).rejects.toThrow(/set HELIX_AGENT_DID/);
    await expect(helixTransport(`${ORIGIN}/mcp`, { signer: agent, resolveDid, fetch, serviceDid: 'did:web:other.example' }).start()).rejects.toThrow('names did:web:orders.example, not did:web:other.example');
    expect(new HelixTransport(`${ORIGIN}/mcp`)).toBeInstanceOf(HelixTransport);
    expect(authorizationRequiredResult({ authorizationUrl: 'u', scopes: [], expiresAt: 1, message: '' })).toMatchObject({ content: [{ text: 'The user must allow this first. Ask them to open u, approve, and then ask again.' }] });
  });
});
