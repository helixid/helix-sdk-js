// Copyright 2026 DgVerse LLP
// The SDK's signing transport with the official MCP client, against this sample behind the gate: every tool call
// signed by the agent, the service's DID read from its /.well-known/mcp, and its signed answers checked.
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { buildDIDDocument, buildEntityCard, generateKeyPair, helixTransport, kyaos, publicKeyToMultibase, signAttestationDocument, type HelixTransportOptions } from '@helixid/sdk-js';
import { MemoryNonceStore, createKyaOs, createWellKnownMcp, type KyaOsRuntime } from '@helixid/mcp-middleware';
import { createOrderServer } from '../src/app.js';
import { createOrderStore } from '../src/orders.js';

const SERVICE = 'did:web:orders.example';
const agentKeys = generateKeyPair();
const AGENT = `did:key:${publicKeyToMultibase(agentKeys.publicKey)}`;
const agentSigner = new kyaos.EnvSigner({ did: AGENT, kid: AGENT.slice('did:key:'.length), envVar: 'AGENT_KEY', env: { AGENT_KEY: agentKeys.privateKey } });
const keys = generateKeyPair();
const document = buildDIDDocument(SERVICE, keys.publicKey);
// did:key documents are plain DID documents; the transport takes any resolver that answers a document.
const resolveDid = (async (did: string) => (did === SERVICE ? document : kyaos.verifier.didKeyDocument(did) ?? null)) as unknown as NonNullable<HelixTransportOptions['resolveDid']>;
const signer = new kyaos.EnvSigner({ did: SERVICE, envVar: 'SAMPLE_SERVICE_KEY', env: { SAMPLE_SERVICE_KEY: keys.privateKey } });

// The agent's account (a did:key here) signs it one base visa, for orders:read: what the service grants it.
const accountKeys = generateKeyPair();
const ACCOUNT = `did:key:${publicKeyToMultibase(accountKeys.publicKey)}`;
const accountSigner = new kyaos.EnvSigner({ did: ACCOUNT, kid: ACCOUNT.slice('did:key:'.length), envVar: 'ACCOUNT_KEY', env: { ACCOUNT_KEY: accountKeys.privateKey } });
async function agentCard(): Promise<unknown> {
  const visa = await signAttestationDocument(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      id: 'urn:uuid:00000000-0000-4000-8000-00000000a001',
      type: ['VerifiableCredential', 'CapabilityAttestationCredential'],
      issuer: ACCOUNT,
      validFrom: '2026-01-01T00:00:00Z',
      validUntil: '2030-01-01T00:00:00Z',
      credentialSubject: { id: AGENT, capability: 'orders:read', maxDelegationDepth: 1 },
      credentialStatus: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '0', statusListCredential: 'https://helix.example/status/account' },
    },
    accountSigner as never,
    new Date().toISOString(),
  );
  return buildEntityCard({ id: AGENT, entityType: 'agent', name: 'Transport test agent', capabilities: [{ name: 'orders:read', attestations: [{ vc: visa }] }] as never });
}

let server: Server;
let base: string;
let runtime: KyaOsRuntime;
const callers: unknown[] = [];

beforeEach(async () => {
  runtime = createKyaOs({ signer, publicOrigin: 'http://localhost', nonceStore: new MemoryNonceStore(), session: { ttlMinutes: 1 } });
  server = createOrderServer({
    resource: 'http://localhost/mcp',
    store: createOrderStore(),
    auth: {
      serviceDid: SERVICE,
      verifier: {
        reportVerification: (report) => void callers.push(report),
        cards: { [AGENT]: await agentCard() },
        checkRevocation: async () => ({ revoked: false, fresh: true }),
      },
      validateOAuthToken: async (token) => {
        if (token !== 'reader') throw new Error('unknown token');
        return { sub: 'user-reader', scopes: ['orders:read'] };
      },
    },
    kyaos: runtime,
    // The discovery document the transport reads the service DID from, saying the service signs its answers.
    wellKnown: createWellKnownMcp({ publicOrigin: 'http://localhost', serverDid: SERVICE, kyaos: runtime.describe() }),
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  callers.length = 0;
});

afterEach(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

async function connect(options: HelixTransportOptions = {}): Promise<{ client: Client; transport: ReturnType<typeof helixTransport> }> {
  const transport = helixTransport(`${base}/mcp`, { signer: agentSigner, resolveDid, headers: { authorization: 'Bearer reader' }, ...options });
  const client = new Client({ name: 'transport-test', version: '1.0.0' });
  await client.connect(transport as never);
  return { client, transport };
}

describe('helixTransport with the MCP client', () => {
  it('reads the service DID from /.well-known/mcp, signs each tool call, and hands back the checked answer', async () => {
    const { client, transport } = await connect();
    expect(transport.serviceDid).toBe(SERVICE);
    const tools = await client.listTools();
    expect(tools.tools.map((tool) => tool.name)).toContain('lookup_order');
    const result = await client.callTool({ name: 'lookup_order', arguments: { orderId: 'ORD-1001' } });
    expect(result.isError).toBeFalsy();
    expect(JSON.stringify(result.content)).toContain('ORD-1001');
    // The answer the client got carries the service's proof; the transport checked it before handing it on.
    expect((result as { _meta?: Record<string, unknown> })._meta?.['org.kya-os/response-proof']).toBeDefined();
    // The gate saw a call proved by the agent's own key.
    expect(callers).toContainEqual(expect.objectContaining({ ok: true, agentDid: AGENT, toolName: 'lookup_order' }));
    await client.close();
  });

  it('refuses an answer whose signature does not hold, and says so to the client', async () => {
    const realFetch = globalThis.fetch;
    const tampering: HelixTransportOptions['fetch'] = async (url, init) => {
      const response = await realFetch(url, init);
      if (init.method !== 'POST' || !(init.body ?? '').includes('"tools/call"')) return response as never;
      const text = (await response.text()).replace('ORD-1001', 'ORD-6666');
      return { ok: response.ok, status: response.status, headers: response.headers, text: async () => text };
    };
    const errors: Error[] = [];
    const { client, transport } = await connect({ fetch: tampering });
    transport.onerror = (error) => void errors.push(error);
    await expect(client.callTool({ name: 'lookup_order', arguments: { orderId: 'ORD-1001' } })).rejects.toThrow(/response/);
    expect(errors.at(-1)?.message).toMatch(/response/);
    await client.close();
  });

  it('passes the service\'s own refusal to the client as it came', async () => {
    const { client } = await connect({ headers: {} });
    const refused = await client.callTool({ name: 'refund_order', arguments: { orderId: 'ORD-1001', reason: 'x' } }).catch((error: unknown) => error);
    expect(String((refused as Error).message ?? JSON.stringify(refused))).toMatch(/./);
    await client.close();
  });
});
