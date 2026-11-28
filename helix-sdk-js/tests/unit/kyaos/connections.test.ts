// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

import { describe, expect, it } from 'vitest';
import { generateKeyPair } from '../../../src/index.js';
import { publicKeyToMultibase } from '../../../src/core/keys.js';
import { EnvSigner, connections, readJwsHeader, verifyJwsByKid } from '../../../src/core/kyaos/index.js';
import { didKeyDocument } from '../../../src/core/kyaos/verifier/resolve.js';

const keys = generateKeyPair();
const signer = new EnvSigner({ did: `did:key:${publicKeyToMultibase(keys.publicKey)}`, envVar: 'K', env: { K: keys.privateKey } });
const HELIX = 'https://api.helix.test';
const NOW = Date.parse('2026-11-28T10:00:00.000Z');

const connection = (overrides: Partial<connections.Connection> = {}): connections.Connection => ({
  id: 'conn_1',
  agentDid: 'did:web:helix.test:agents:a',
  connector: 'github',
  label: 'default',
  userRef: 'user-42',
  status: 'active',
  scopes: ['repo'],
  account: { id: '583231', login: 'octocat' },
  grant: { id: 'urn:uuid:grant-1', userDid: 'did:key:z1', validUntil: '2027-11-28T10:01:00.000Z' },
  createdAt: '2026-11-28T10:00:00.000Z',
  activatedAt: '2026-11-28T10:01:00.000Z',
  revokedAt: null,
  lastUsedAt: null,
  ...overrides,
});

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body?: string;
}

/** A Helix stand-in: records each call and answers from the queue. */
function helix(replies: { status?: number; body?: unknown; throws?: Error; badJson?: boolean }[]) {
  const calls: Call[] = [];
  const fetch: connections.ConnectionsFetch = async (url, init) => {
    calls.push({ url, ...init });
    const reply = replies.shift() ?? { status: 500, body: {} };
    if (reply.throws) throw reply.throws;
    const status = reply.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => {
        if (reply.badJson) throw new SyntaxError('not json');
        return reply.body;
      },
    };
  };
  return { calls, fetch };
}

/** Verifies a request the client signed, as Helix does, and returns its header typ and claims. */
async function signed(jws: string | undefined): Promise<{ typ: unknown; claims: Record<string, unknown> }> {
  await verifyJwsByKid(jws!, async (did) => didKeyDocument(did) as never, { expectedDid: signer.did });
  return { typ: readJwsHeader(jws!).typ, claims: JSON.parse(Buffer.from(jws!.split('.')[1]!, 'base64url').toString()) };
}

function client(replies: Parameters<typeof helix>[0], extra: Partial<connections.ConnectionsClientOptions> = {}) {
  const stand = helix(replies);
  return { stand, connections: connections.createConnectionsClient({ helixUrl: `${HELIX}/`, signer, fetch: stand.fetch, clock: () => NOW, ...extra }) };
}

describe('kyaos.connections', () => {
  it('connect signs a connection request to /v1/connections and returns the consent link', async () => {
    const answer = { connection: connection({ status: 'pending', account: null }), authorizationUrl: `${HELIX}/v1/connections/conn_1/consent?t=x`, expiresAt: 'later' };
    const { stand, connections: c } = client([{ status: 201, body: answer }]);
    expect(await c.connect({ connector: 'github', scopes: ['repo', 'read:user'], userRef: 'user-42', label: 'work' })).toEqual(answer);
    const call = stand.calls[0]!;
    expect(call).toMatchObject({ url: `${HELIX}/v1/connections`, method: 'POST', headers: { 'content-type': 'application/json' } });
    const { typ, claims } = await signed(JSON.parse(call.body!).request);
    expect(typ).toBe('helix-connection-request+jwt');
    expect(claims).toMatchObject({ iss: signer.did, aud: `${HELIX}/v1/connections`, iat: NOW / 1000, connector: 'github', scopes: ['repo', 'read:user'], userRef: 'user-42', label: 'work' });
    expect(claims['jti']).toMatch(/^urn:uuid:/);

    const second = client([{ status: 201, body: answer }]);
    await second.connections.connect({ connector: 'github', scopes: ['repo'], userRef: 'u' });
    expect((await signed(JSON.parse(second.stand.calls[0]!.body!).request)).claims).not.toHaveProperty('label');
  });

  it('status and revoke sign for the connection URL in the X-Helix-Request header', async () => {
    const { stand, connections: c } = client([{ body: connection() }, { body: { connection: connection({ status: 'revoked' }), upstreamRevoked: true } }]);
    expect(await c.status('conn/1')).toEqual(connection());
    expect(stand.calls[0]).toMatchObject({ url: `${HELIX}/v1/connections/conn%2F1`, method: 'GET' });
    const read = await signed(stand.calls[0]!.headers['x-helix-request']);
    expect(read).toMatchObject({ typ: 'helix-connection-read+jwt', claims: { aud: `${HELIX}/v1/connections/conn%2F1` } });

    expect(await c.revoke('conn_1')).toMatchObject({ upstreamRevoked: true, connection: { status: 'revoked' } });
    expect(stand.calls[1]!.method).toBe('DELETE');
    expect((await signed(stand.calls[1]!.headers['x-helix-request'])).typ).toBe('helix-connection-revocation+jwt');
  });

  it('getToken runs an RFC 8693 exchange with the resource signed in', async () => {
    const { stand, connections: c } = client([
      { body: { access_token: 'gho_1', issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', token_type: 'Bearer', scope: 'repo read:user', expires_in: 3600 } },
      { body: { access_token: 'gho_2', token_type: 'Bearer' } },
    ]);
    expect(await c.getToken({ connection: 'conn_1' }, { resource: 'https://api.github.com', scope: ['repo'], grant: 'urn:uuid:grant-1' })).toEqual({
      accessToken: 'gho_1',
      tokenType: 'Bearer',
      expiresIn: 3600,
      scopes: ['repo', 'read:user'],
    });
    const form = Object.fromEntries(new URLSearchParams(stand.calls[0]!.body));
    expect(stand.calls[0]).toMatchObject({ url: `${HELIX}/v1/token`, method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    expect(form).toMatchObject({
      grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
      subject_token_type: 'urn:helixid:params:oauth:token-type:signed-request',
      requested_token_type: 'urn:ietf:params:oauth:token-type:access_token',
      resource: 'https://api.github.com',
      scope: 'repo',
    });
    expect(await signed(form['subject_token'])).toMatchObject({
      typ: 'helix-token-exchange+jwt',
      claims: { aud: `${HELIX}/v1/token`, connection: 'conn_1', resource: 'https://api.github.com', grant: 'urn:uuid:grant-1' },
    });

    // By user and connector: GitHub's resource is the default; no scope means the whole connection.
    expect(await c.getToken({ connector: 'github', userRef: 'user-42', label: 'work' })).toEqual({ accessToken: 'gho_2', tokenType: 'Bearer', expiresIn: null, scopes: [] });
    const second = Object.fromEntries(new URLSearchParams(stand.calls[1]!.body));
    expect(second).not.toHaveProperty('scope');
    const secondClaims = (await signed(second['subject_token'])).claims;
    expect(secondClaims).toMatchObject({ connector: 'github', userRef: 'user-42', label: 'work', resource: 'https://api.github.com' });
    expect(secondClaims).not.toHaveProperty('grant');
  });

  it('getToken needs a resource for a connection id or an unknown connector', async () => {
    const { stand, connections: c } = client([]);
    await expect(c.getToken({ connection: 'conn_1' })).rejects.toMatchObject({ name: 'ConnectionFlowError', reason: 'connection_resource_required' });
    await expect(c.getToken({ connector: 'slack', userRef: 'u' })).rejects.toMatchObject({ reason: 'connection_resource_required' });
    const byUser = client([{ body: { access_token: 't' } }]);
    await byUser.connections.getToken({ connector: 'github', userRef: 'u' });
    expect((await signed(Object.fromEntries(new URLSearchParams(byUser.stand.calls[0]!.body))['subject_token'])).claims).not.toHaveProperty('label');
    expect(stand.calls).toHaveLength(0);
  });

  it("carries Helix's refusal: the token endpoint's RFC 6749 shape and the routes' {error: {code}}", async () => {
    const { connections: c } = client([
      { status: 403, body: { error: 'connection_inactive', error_description: 'The connection is revoked' } },
      { status: 400, body: { error: { code: 'invalid_scope', message: 'GitHub does not allow: admin:org' } } },
      { status: 502, badJson: true },
      { throws: new Error('ECONNREFUSED') },
      { throws: 'boom' as unknown as Error },
    ]);
    await expect(c.getToken({ connection: 'conn_1' }, { resource: 'https://api.github.com' })).rejects.toMatchObject({
      reason: 'connection_refused',
      helixCode: 'connection_inactive',
      message: 'The connection is revoked',
      httpStatus: 403,
    });
    await expect(c.connect({ connector: 'github', scopes: ['admin:org'], userRef: 'u' })).rejects.toMatchObject({ helixCode: 'invalid_scope', message: 'GitHub does not allow: admin:org' });
    await expect(c.status('conn_1')).rejects.toMatchObject({ reason: 'connection_refused', helixCode: undefined, message: 'Helix answered HTTP 502' });
    await expect(c.status('conn_1')).rejects.toMatchObject({ reason: 'connection_unreachable', httpStatus: 503, message: 'Helix could not be reached: ECONNREFUSED' });
    await expect(c.status('conn_1')).rejects.toMatchObject({ reason: 'connection_unreachable', message: 'Helix could not be reached: boom' });
  });

  it('waitUntilActive polls until the user finishes', async () => {
    const slept: number[] = [];
    const { stand, connections: c } = client(
      [{ body: connection({ status: 'pending' }) }, { body: connection({ status: 'authorizing' }) }, { body: connection() }],
      { sleep: async (ms) => void slept.push(ms) },
    );
    expect(await c.waitUntilActive('conn_1', { intervalMs: 500 })).toMatchObject({ status: 'active' });
    expect(slept).toEqual([500, 500]);
    expect(stand.calls).toHaveLength(3);
  });

  it('waitUntilActive stops on a decline and on the timeout', async () => {
    const declined = client([{ body: connection({ status: 'denied' }) }]);
    await expect(declined.connections.waitUntilActive('conn_1')).rejects.toMatchObject({ reason: 'connection_not_active', helixCode: 'denied', message: 'The connection is denied' });

    let now = NOW;
    const slow = client([{ body: connection({ status: 'pending' }) }, { body: connection({ status: 'pending' }) }], {
      clock: () => now,
      sleep: async (ms) => {
        now += ms;
      },
    });
    await expect(slow.connections.waitUntilActive('conn_1', { timeoutMs: 1_000, intervalMs: 1_000 })).rejects.toMatchObject({ reason: 'connection_timeout', httpStatus: 408 });
  });

  it('uses the global fetch and a real timer by default', async () => {
    const original = globalThis.fetch;
    const seen: string[] = [];
    globalThis.fetch = (async (url: string) => {
      seen.push(url);
      return { ok: true, status: 200, json: async () => connection({ status: seen.length === 1 ? 'pending' : 'active' }) };
    }) as unknown as typeof fetch;
    try {
      const c = connections.createConnectionsClient({ helixUrl: HELIX, signer });
      expect(await c.waitUntilActive('conn_1', { intervalMs: 1 })).toMatchObject({ status: 'active' });
      expect(seen).toEqual([`${HELIX}/v1/connections/conn_1`, `${HELIX}/v1/connections/conn_1`]);
    } finally {
      globalThis.fetch = original;
    }
  });
});
