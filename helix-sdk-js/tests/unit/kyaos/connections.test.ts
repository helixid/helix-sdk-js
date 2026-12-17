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
import { CustodyApiError } from '../../../src/core/custody/client.js';

const keys = generateKeyPair();
const signer = new EnvSigner({ did: `did:key:${publicKeyToMultibase(keys.publicKey)}`, envVar: 'K', env: { K: keys.privateKey } });
const HELIX = 'https://api.helix.test';
const NOW = Date.parse('2026-11-28T10:00:00.000Z');

const connection = (overrides: Partial<connections.Connection> = {}): connections.Connection => ({
  id: 'conn_1',
  agentDid: 'did:web:helix.test:agents:a',
  connector: 'github-app',
  label: 'default',
  appUserId: 'user-42',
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
    const answer = { outcome: 'link_created' as const, connection: connection({ status: 'pending', account: null }), authorizationUrl: `${HELIX}/v1/connections/conn_1/consent?t=x`, expiresAt: 'later' };
    const { stand, connections: c } = client([{ status: 201, body: answer }]);
    expect(await c.connect({ connector: 'github-app', scopes: ['repo', 'read:user'], appUserId: 'user-42', label: 'work' })).toEqual(answer);
    const call = stand.calls[0]!;
    expect(call).toMatchObject({ url: `${HELIX}/v1/connections`, method: 'POST', headers: { 'content-type': 'application/json' } });
    const { typ, claims } = await signed(JSON.parse(call.body!).request);
    expect(typ).toBe('helix-connection-request+jwt');
    expect(claims).toMatchObject({ iss: signer.did, aud: `${HELIX}/v1/connections`, iat: NOW / 1000, connector: 'github-app', scopes: ['repo', 'read:user'], appUserId: 'user-42', label: 'work' });
    expect(claims['jti']).toMatch(/^urn:uuid:/);

    const second = client([{ status: 201, body: answer }]);
    await second.connections.connect({ connector: 'github-app', scopes: ['repo'], appUserId: 'u' });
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

    // By user and connector: GitHub's resource is the default; several scopes go space-separated.
    expect(await c.getToken({ connector: 'github-app', appUserId: 'user-42', label: 'work' }, { scope: ['repo:read:o/r', 'repo:read:o/s'] })).toEqual({
      accessToken: 'gho_2',
      tokenType: 'Bearer',
      expiresIn: null,
      scopes: [],
    });
    const second = Object.fromEntries(new URLSearchParams(stand.calls[1]!.body));
    expect(second['scope']).toBe('repo:read:o/r repo:read:o/s');
    const secondClaims = (await signed(second['subject_token'])).claims;
    expect(secondClaims).toMatchObject({ connector: 'github-app', appUserId: 'user-42', label: 'work', resource: 'https://api.github.com' });
    expect(secondClaims).not.toHaveProperty('grant');
  });

  it('getToken by connection id with no resource sends none, so Helix uses the connection\'s connector\'s', async () => {
    const { stand, connections: c } = client([{ body: { access_token: 'gho_1', scope: 'repo' } }]);
    expect(await c.getToken({ connection: 'conn_1' }, { scope: ['repo:read:o/r'] })).toEqual({ accessToken: 'gho_1', tokenType: 'Bearer', expiresIn: null, scopes: ['repo'] });
    const form = Object.fromEntries(new URLSearchParams(stand.calls[0]!.body));
    expect(form).not.toHaveProperty('resource');
    expect(form).toMatchObject({ grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange', requested_token_type: 'urn:ietf:params:oauth:token-type:access_token' });
    const { claims } = await signed(form['subject_token']);
    expect(claims).toMatchObject({ connection: 'conn_1', aud: `${HELIX}/v1/token` });
    expect(claims).not.toHaveProperty('resource');
  });

  it('getToken needs a resource for a connector it does not know, the old `github` binding included', async () => {
    const { stand, connections: c } = client([]);
    await expect(c.getToken({ connector: 'slack', appUserId: 'u' }, { scope: ['repo:read:o/r'] })).rejects.toMatchObject({ name: 'ConnectionFlowError', reason: 'connection_resource_required' });
    await expect(c.getToken({ connector: 'github', appUserId: 'u' }, { scope: ['repo:read:o/r'] })).rejects.toMatchObject({ reason: 'connection_resource_required' });
    expect(connections.CONNECTOR_RESOURCES).toEqual({ 'github-app': 'https://api.github.com' });
    const byUser = client([{ body: { access_token: 't' } }]);
    await byUser.connections.getToken({ connector: 'github-app', appUserId: 'u' }, { scope: ['repo:read:o/r'] });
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
    await expect(c.getToken({ connection: 'conn_1' }, { resource: 'https://api.github.com', scope: ['repo:read:o/r'] })).rejects.toMatchObject({
      reason: 'connection_refused',
      helixCode: 'connection_inactive',
      message: 'The connection is revoked',
      httpStatus: 403,
    });
    await expect(c.connect({ connector: 'github-app', scopes: ['admin:org'], appUserId: 'u' })).rejects.toMatchObject({ helixCode: 'invalid_scope', message: 'GitHub does not allow: admin:org' });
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

  it('list signs a read for /v1/connections with the user (and connector) in the claims', async () => {
    const { stand, connections: c } = client([{ body: { connections: [connection()] } }, { body: { connections: [] } }]);
    expect(await c.list('user-42')).toEqual([connection()]);
    expect(await c.list('user-42', { connector: 'github-app' })).toEqual([]);
    expect(stand.calls[0]).toMatchObject({ method: 'GET', url: `${HELIX}/v1/connections` });
    const first = await signed(stand.calls[0]!.headers[connections.SIGNED_REQUEST_HEADER]);
    expect(first.typ).toBe(connections.CONNECTION_READ_TYP);
    expect(first.claims).toMatchObject({ appUserId: 'user-42', aud: `${HELIX}/v1/connections` });
    expect(first.claims).not.toHaveProperty('connector');
    expect((await signed(stand.calls[1]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ connector: 'github-app' });
  });

  it('disconnect revokes by id, or signs a revocation of connector + user (+ label) for /v1/connections', async () => {
    const revoked = { connection: connection({ status: 'revoked' }), upstreamRevoked: true };
    const { stand, connections: c } = client([{ body: revoked }, { body: revoked }, { body: revoked }]);
    expect(await c.disconnect({ connection: 'conn_1' })).toEqual(revoked);
    expect(stand.calls[0]).toMatchObject({ method: 'DELETE', url: `${HELIX}/v1/connections/conn_1` });
    await c.disconnect({ connector: 'github-app', appUserId: 'user-42' });
    await c.disconnect({ connector: 'github-app', appUserId: 'user-42', label: 'work' });
    expect(stand.calls[1]).toMatchObject({ method: 'DELETE', url: `${HELIX}/v1/connections` });
    const plain = await signed(stand.calls[1]!.headers[connections.SIGNED_REQUEST_HEADER]);
    expect(plain.typ).toBe(connections.CONNECTION_REVOCATION_TYP);
    expect(plain.claims).toMatchObject({ connector: 'github-app', appUserId: 'user-42', aud: `${HELIX}/v1/connections` });
    expect(plain.claims).not.toHaveProperty('label');
    expect((await signed(stand.calls[2]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ label: 'work' });
  });

  it('repoScope builds github-app scopes, and github-app tokens default to the GitHub API', async () => {
    expect(connections.repoScope('read', 'harish/helix-demo')).toBe('repo:read:harish/helix-demo');
    expect(connections.repoScope('write', 'o/r.x')).toBe('repo:write:o/r.x');
    expect(() => connections.repoScope('read', 'not-a-repo')).toThrow('Not an owner/repo name: not-a-repo');
    expect(connections.CONNECTOR_RESOURCES['github-app']).toBe('https://api.github.com');
    const { stand, connections: c } = client([{ body: { access_token: 'ghs_1', expires_in: 3600, scope: 'repo:read:o/r' } }]);
    await c.getToken({ connector: 'github-app', appUserId: 'u' }, { scope: ['repo:read:o/r'] });
    expect(new URLSearchParams(stand.calls[0]!.body).get('resource')).toBe('https://api.github.com');
  });

  it('tools: list_connections and disconnect_connection for one user, refusals returned to the model', async () => {
    const { stand, connections: c } = client([
      { body: { connections: [connection(), connection({ connector: 'github-app', account: null, status: 'pending', label: 'work' })] } },
      { body: { connections: [] } },
      { status: 503, body: { error: { code: 'unavailable', message: 'down' } } },
      { body: { connection: connection({ status: 'revoked', account: { id: '7', login: null } }), upstreamRevoked: true } },
      {
        body: {
          connection: connection({ status: 'revoked', scopes: ['repo'] }),
          connections: [connection({ status: 'revoked', scopes: ['repo'] }), connection({ status: 'revoked', scopes: ['read:user'] })],
          upstreamRevoked: false,
        },
      },
      { status: 404, body: { error: { code: 'connection_not_found', message: 'No active connection matches' } } },
      { throws: new Error('offline') },
    ]);
    const [list, disconnect] = connections.tools(c, { appUserId: 'user-42' });
    expect(disconnect!.inputSchema.required).toEqual([]);
    expect(list!.name).toBe('list_connections');
    expect(list!.inputSchema).toMatchObject({ type: 'object', required: [], additionalProperties: false });
    expect(disconnect!.name).toBe('disconnect_connection');

    expect(await list!.execute({})).toEqual({
      ok: true,
      connections: [
        { connector: 'github-app', label: 'default', account: 'octocat', status: 'active', scopes: ['repo'] },
        { connector: 'github-app', label: 'work', account: null, status: 'pending', scopes: ['repo'] },
      ],
    });
    expect(await list!.execute({ connector: ' github-app ' })).toEqual({ ok: true, connections: [] });
    expect((await signed(stand.calls[1]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ appUserId: 'user-42', connector: 'github-app' });
    expect(await list!.execute({})).toEqual({ ok: false, error: 'unavailable', message: 'down' });

    expect(await disconnect!.execute({ connector: 'github-app', label: '' })).toEqual({
      ok: true,
      disconnected: [{ connector: 'github-app', label: 'default', account: '7', status: 'revoked', scopes: ['repo'] }],
      upstreamRevoked: true,
    });
    expect((await signed(stand.calls[3]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).not.toHaveProperty('label');
    // Several grants at that service: every one revoked, all reported.
    expect(await disconnect!.execute({ connector: 'github-app' })).toMatchObject({
      ok: true,
      disconnected: [{ scopes: ['repo'] }, { scopes: ['read:user'] }],
      upstreamRevoked: false,
    });
    expect(await disconnect!.execute({ connector: 'github-app', label: 'work' })).toEqual({
      ok: false,
      error: 'connection_not_found',
      message: 'No active connection matches',
    });
    // Helix unreachable: no Helix code, the SDK's reason.
    expect(await disconnect!.execute({ connector: 'github-app' })).toMatchObject({ ok: false, error: 'connection_unreachable' });
  });

  it('disconnect_connection with no service named: the only connected account goes, several are listed back', async () => {
    const read = connection({ id: 'conn_r', connector: 'github-app', label: 'default', scopes: ['repo:read:o/r'] });
    const write = connection({ id: 'conn_w', connector: 'github-app', label: 'default', scopes: ['repo:write:o/r'] });
    const { stand, connections: c } = client([
      // One account (a read and a later write grant there, plus one still being linked): disconnected straight away.
      { body: { connections: [write, read, connection({ connector: 'slack', status: 'pending' })] } },
      { body: { connection: { ...write, status: 'revoked' }, connections: [{ ...write, status: 'revoked' }, { ...read, status: 'revoked' }], upstreamRevoked: true } },
      // Two accounts: nothing revoked, the model gets the list to ask from.
      { body: { connections: [read, connection({ connector: 'github-app', label: 'work' })] } },
      // Nothing connected.
      { body: { connections: [connection({ status: 'pending' })] } },
      // Helix unreachable while listing.
      { status: 503, body: { error: { code: 'unavailable', message: 'down' } } },
    ]);
    const [, disconnect] = connections.tools(c, { appUserId: 'user-42' });

    expect(await disconnect!.execute({})).toMatchObject({ ok: true, disconnected: [{ scopes: ['repo:write:o/r'] }, { scopes: ['repo:read:o/r'] }], upstreamRevoked: true });
    expect((await signed(stand.calls[1]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ appUserId: 'user-42', connector: 'github-app', label: 'default' });

    expect(await disconnect!.execute({ connector: '  ' })).toEqual({
      ok: false,
      error: 'connector_required',
      message: 'The user has several connected accounts: ask which one to disconnect',
      connections: [
        { connector: 'github-app', label: 'default', account: 'octocat', status: 'active', scopes: ['repo:read:o/r'] },
        { connector: 'github-app', label: 'work', account: 'octocat', status: 'active', scopes: ['repo'] },
      ],
    });
    expect(await disconnect!.execute({})).toEqual({ ok: false, error: 'connection_not_found', message: 'The user has nothing connected to disconnect' });
    expect(await disconnect!.execute({})).toEqual({ ok: false, error: 'unavailable', message: 'down' });
    // Only lists and the one disconnect went out.
    expect(stand.calls.map((call) => call.method)).toEqual(['GET', 'DELETE', 'GET', 'GET', 'GET']);
  });

  const failingSigner = (error: Error): connections.ConnectionsClientOptions['signer'] => ({
    did: signer.did,
    kid: signer.kid,
    sign: async () => Promise.reject(error),
  });

  it('a signing failure is a connection error, and nothing is sent', async () => {
    const stand = helix([]);
    const refused = connections.createConnectionsClient({ helixUrl: HELIX, signer: failingSigner(new CustodyApiError(401, 'ACCESS_TOKEN_INVALID', 'Invalid API key')), fetch: stand.fetch });
    const error = await refused.getToken({ connector: 'github-app', appUserId: 'u' }, { scope: ['repo:read:o/r'] }).catch((e: unknown) => e);
    expect(error).toBeInstanceOf(connections.ConnectionFlowError);
    expect(error).toMatchObject({ reason: connections.ConnectionReasons.REFUSED, helixCode: 'ACCESS_TOKEN_INVALID', httpStatus: 401 });
    expect((error as Error).message).toContain('Helix would not sign for the agent');

    const down = connections.createConnectionsClient({ helixUrl: HELIX, signer: failingSigner(new TypeError('fetch failed')), fetch: stand.fetch });
    const failed = await down.list('u').catch((e: unknown) => e);
    expect(failed).toMatchObject({ reason: connections.ConnectionReasons.SIGNING_FAILED, httpStatus: 503 });
    expect((failed as Error).message).toContain('could not be signed: fetch failed');
    expect(stand.calls).toHaveLength(0);
  });

  it('tools return a signing failure to the model', async () => {
    const refused = connections.createConnectionsClient({ helixUrl: HELIX, signer: failingSigner(new CustodyApiError(401, 'ACCESS_TOKEN_INVALID', 'Invalid API key')), fetch: helix([]).fetch });
    const [list, disconnect, request] = connections.tools(refused, { appUserId: 'u' });
    const answers = [await list!.execute({}), await disconnect!.execute({ connector: 'github-app' }), await request!.execute({ repository: 'acme/api', access: 'read' })];
    expect(answers.map((a) => [(a as { ok: boolean }).ok, (a as { error: string }).error])).toEqual(Array(3).fill([false, 'ACCESS_TOKEN_INVALID']));

    const down = connections.createConnectionsClient({ helixUrl: HELIX, signer: failingSigner(new Error('network down')), fetch: helix([]).fetch });
    expect(await connections.tools(down, { appUserId: 'u' })[0]!.execute({})).toEqual({
      ok: false,
      error: connections.ConnectionReasons.SIGNING_FAILED,
      message: "The agent's request could not be signed: network down",
    });
  });

  it('tools rethrow what is not a Helix refusal', async () => {
    const broken = {
      list: async () => Promise.reject(new TypeError('bug')),
      disconnect: async () => Promise.reject(new TypeError('bug')),
    } as unknown as connections.ConnectionsClient;
    const [list, disconnect] = connections.tools(broken, { appUserId: 'u' });
    await expect(list!.execute({})).rejects.toThrow('bug');
    await expect(disconnect!.execute({ connector: 'github-app' })).rejects.toThrow('bug');
  });
  it('connect returns the outcome: a new link, the same link again, or already connected (no link)', async () => {
    const link = `${HELIX}/v1/connections/conn_1/consent?t=x`;
    const pending = connection({ status: 'pending', account: null });
    const { stand, connections: c } = client([
      { status: 201, body: { outcome: 'link_created', connection: pending, authorizationUrl: link, expiresAt: '2026-11-28T10:10:00.000Z' } },
      { status: 200, body: { outcome: 'link_reused', connection: pending, authorizationUrl: link, expiresAt: '2026-11-28T10:10:00.000Z' } },
      { status: 200, body: { outcome: 'already_connected', connection: connection() } },
    ]);
    const input = { connector: 'github-app', scopes: [connections.repoScope('read', 'acme/api')], appUserId: 'u_42' };
    expect(await c.connect(input)).toMatchObject({ outcome: connections.ConnectOutcomes.LINK_CREATED, authorizationUrl: link });
    expect(await c.connect(input)).toMatchObject({ outcome: connections.ConnectOutcomes.LINK_REUSED, authorizationUrl: link });
    const already = await c.connect(input);
    expect(already.outcome).toBe('already_connected');
    expect(already.authorizationUrl).toBeUndefined();
    expect(already.connection.status).toBe('active');
    expect(stand.calls).toHaveLength(3);
  });

  it('connect signs the returnUrl when given, and leaves it out otherwise', async () => {
    const answer = { outcome: 'link_created', connection: connection({ status: 'pending' }), authorizationUrl: 'x', expiresAt: 'y' };
    const { stand, connections: c } = client([{ status: 201, body: answer }, { status: 201, body: answer }]);
    await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u', returnUrl: 'https://app.example/connected' });
    expect((await signed(JSON.parse(stand.calls[0]!.body!).request)).claims).toMatchObject({ returnUrl: 'https://app.example/connected', appUserId: 'u' });
    await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u' });
    expect((await signed(JSON.parse(stand.calls[1]!.body!).request)).claims).not.toHaveProperty('returnUrl');
  });

  it('userRef still works as the earlier name of appUserId; both with different values are refused before anything is sent', async () => {
    const answer = { outcome: 'link_created', connection: connection({ status: 'pending' }), authorizationUrl: 'x', expiresAt: 'y' };
    const revoked = { connection: connection({ status: 'revoked' }), upstreamRevoked: true };
    const { stand, connections: c } = client([{ status: 201, body: answer }, { status: 201, body: answer }, { body: { access_token: 't' } }, { body: revoked }]);
    await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], userRef: 'u_42' });
    // userRef goes too, with the same value, for a Helix from before appUserId.
    expect((await signed(JSON.parse(stand.calls[0]!.body!).request)).claims).toMatchObject({ appUserId: 'u_42', userRef: 'u_42' });
    // The same value under both names is fine.
    await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u_42', userRef: 'u_42' });
    await c.getToken({ connector: 'github-app', userRef: 'u_42' }, { scope: ['repo:read:o/r'] });
    expect((await signed(Object.fromEntries(new URLSearchParams(stand.calls[2]!.body))['subject_token'])).claims).toMatchObject({ appUserId: 'u_42' });
    await c.disconnect({ connector: 'github-app', userRef: 'u_42' });
    expect((await signed(stand.calls[3]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ appUserId: 'u_42' });

    const conflict = { reason: 'connection_refused', helixCode: 'invalid_request', httpStatus: 400, message: 'appUserId and userRef (its earlier name) differ: give appUserId only' };
    await expect(c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'a', userRef: 'b' })).rejects.toMatchObject(conflict);
    await expect(c.getToken({ connector: 'github-app', appUserId: 'a', userRef: 'b' }, { scope: ['repo:read:o/r'] })).rejects.toMatchObject(conflict);
    await expect(c.disconnect({ connector: 'github-app', appUserId: 'a', userRef: 'b' })).rejects.toMatchObject(conflict);
    expect(() => connections.tools(c, { appUserId: 'a', userRef: 'b' })).toThrow(conflict.message);
    // No user named at all.
    await expect(c.connect({ connector: 'github-app', scopes: [] } as unknown as connections.ConnectInput)).rejects.toMatchObject({ helixCode: 'invalid_request', message: "Name the user with appUserId: your app's own id for the person" });
    await expect(c.list('')).rejects.toMatchObject({ helixCode: 'invalid_request' });
    expect(stand.calls).toHaveLength(4);
  });

  it('waitUntilActive takes the connect result: already connected returns at once, a link is polled', async () => {
    const { stand, connections: c } = client([{ body: connection({ status: 'pending' }) }, { body: connection() }], { sleep: async () => undefined });
    const active = connection();
    expect(await c.waitUntilActive({ outcome: 'already_connected', connection: active })).toBe(active);
    expect(stand.calls).toHaveLength(0);
    const link: connections.ConnectResult = { outcome: 'link_reused', connection: connection({ id: 'conn_9', status: 'pending' }), authorizationUrl: 'x', expiresAt: 'y' };
    expect(await c.waitUntilActive(link)).toMatchObject({ status: 'active' });
    expect(stand.calls.map((call) => call.url)).toEqual([`${HELIX}/v1/connections/conn_9`, `${HELIX}/v1/connections/conn_9`]);
  });

  it("refusals carry Helix's fix link: error.fixUrl on the routes, error_uri on the token endpoint", async () => {
    const fix = 'https://app.helixid.dev/agents/did%3Aweb%3Ax/connectors?connector=github-app';
    const { connections: c } = client([
      { status: 403, body: { error: { code: 'capability_missing', message: 'The agent needs github:repo:write', fixUrl: fix } } },
      { status: 403, body: { error: 'grant_revoked', error_description: 'The grant is revoked', error_uri: 'https://app.helixid.dev/connections?tab=linked-accounts' } },
      { status: 403, body: { error: 'connection_inactive', error_description: 'x', error_uri: '' } },
      { status: 403, body: { error: { code: 'agent_inactive', message: 'x', fixUrl: 7 } } },
    ]);
    const missing = await c.connect({ connector: 'github-app', scopes: ['repo:write:o/r'], appUserId: 'u' }).catch((error: unknown) => error);
    expect(missing).toMatchObject({ name: 'ConnectionFlowError', helixCode: 'capability_missing', fixUrl: fix, details: { reason: 'connection_refused', helixCode: 'capability_missing', fixUrl: fix } });
    await expect(c.getToken({ connection: 'conn_1' }, { scope: ['repo:read:o/r'] })).rejects.toMatchObject({ helixCode: 'grant_revoked', fixUrl: 'https://app.helixid.dev/connections?tab=linked-accounts' });
    const blank = await c.getToken({ connection: 'conn_1' }, { scope: ['repo:read:o/r'] }).catch((error: unknown) => error);
    expect((blank as connections.ConnectionFlowError).fixUrl).toBeUndefined();
    expect((blank as connections.ConnectionFlowError).details).not.toHaveProperty('fixUrl');
    expect(((await c.status('conn_1').catch((error: unknown) => error)) as connections.ConnectionFlowError).fixUrl).toBeUndefined();
  });

  it('tools hand the fix link to the model with the refusal', async () => {
    const fix = 'https://app.helixid.dev/connections?tab=linked-accounts&agent=did%3Ax';
    const { connections: c } = client([{ status: 403, body: { error: { code: 'connection_inactive', message: 'revoked', fixUrl: fix } } }]);
    const [list] = connections.tools(c, { userRef: 'u' });
    expect(await list!.execute({})).toEqual({ ok: false, error: 'connection_inactive', message: 'revoked', fixUrl: fix });
  });

  it('gitEnv: the token in a per-command header for github.com and GH_TOKEN, never in a URL', () => {
    const env = connections.gitEnv('ghs_abc123');
    expect(env).toEqual({
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'http.https://github.com/.extraheader',
      GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${Buffer.from('x-access-token:ghs_abc123').toString('base64')}`,
      GIT_TERMINAL_PROMPT: '0',
      GH_TOKEN: 'ghs_abc123',
    });
    expect(connections.GIT_EXTRAHEADER_KEY).toBe(env['GIT_CONFIG_KEY_0']);
    for (const bad of ['', 'a b', 'a\nb', 'a\r\nX-Evil: 1', undefined as unknown as string, 5 as unknown as string]) {
      expect(() => connections.gitEnv(bad)).toThrow(TypeError);
    }
  });

  it('every connection route signs userRef equal to appUserId, so a Helix from before appUserId reads the user too', async () => {
    const answer = { outcome: 'link_created', connection: connection({ status: 'pending' }), authorizationUrl: 'x', expiresAt: 'y' };
    const revoked = { connection: connection({ status: 'revoked' }), upstreamRevoked: true };
    const { stand, connections: c } = client([{ status: 201, body: answer }, { body: { access_token: 't' } }, { body: { connections: [] } }, { body: revoked }]);
    await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u_42' });
    await c.getToken({ connector: 'github-app', appUserId: 'u_42' }, { scope: ['repo:read:o/r'] });
    await c.list('u_42');
    await c.disconnect({ connector: 'github-app', appUserId: 'u_42' });
    const both = { appUserId: 'u_42', userRef: 'u_42' };
    expect((await signed(JSON.parse(stand.calls[0]!.body!).request)).claims).toMatchObject(both);
    expect((await signed(Object.fromEntries(new URLSearchParams(stand.calls[1]!.body))['subject_token'])).claims).toMatchObject(both);
    expect((await signed(stand.calls[2]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject(both);
    expect((await signed(stand.calls[3]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject(both);
  });

  it('list takes userRef, the earlier name of appUserId, as Python list takes user_ref', async () => {
    const { stand, connections: c } = client([{ body: { connections: [connection()] } }, { body: { connections: [] } }]);
    expect(await c.list(undefined, { userRef: 'u_42' })).toEqual([connection()]);
    await c.list('u_42', { userRef: 'u_42', connector: 'github-app' });
    expect((await signed(stand.calls[0]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ appUserId: 'u_42', userRef: 'u_42' });
    expect((await signed(stand.calls[1]!.headers[connections.SIGNED_REQUEST_HEADER])).claims).toMatchObject({ appUserId: 'u_42', connector: 'github-app' });
    await expect(c.list('a', { userRef: 'b' })).rejects.toMatchObject({ helixCode: 'invalid_request', message: 'appUserId and userRef (its earlier name) differ: give appUserId only' });
    await expect(c.list(undefined)).rejects.toMatchObject({ helixCode: 'invalid_request' });
    expect(stand.calls).toHaveLength(2);
  });

  it('getToken refuses a token answer with no token, rather than handing back an empty one', async () => {
    const { connections: c } = client([{ body: {} }, { body: { access_token: '' } }, { body: { access_token: 7 } }, { badJson: true }]);
    for (let i = 0; i < 4; i += 1) {
      await expect(c.getToken({ connection: 'conn_1' }, { scope: ['repo:read:o/r'] })).rejects.toMatchObject({
        name: 'ConnectionFlowError',
        reason: 'connection_refused',
        helixCode: undefined,
        httpStatus: 502,
        message: 'Helix answered the token request without an access token',
      });
    }
  });

  it('connect reads an answer with no outcome (a Helix from before outcomes) as link_created', async () => {
    const old = { connection: connection({ status: 'pending' }), authorizationUrl: 'https://helix/consent?t=x', expiresAt: 'y' };
    const { connections: c } = client([{ status: 201, body: old }, { status: 201, body: { connection: connection({ status: 'pending' }) } }, { status: 201, badJson: true }]);
    expect(await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u' })).toEqual({ ...old, outcome: 'link_created' });
    expect((await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u' })).outcome).toBe('link_created');
    expect(await c.connect({ connector: 'github-app', scopes: ['repo:read:o/r'], appUserId: 'u' })).toEqual({ outcome: 'link_created' });
  });

  it('request_connection: the link to show the user, or already connected; never a token', async () => {
    const link = `${HELIX}/v1/connections/conn_1/consent?t=page-token`;
    const { stand, connections: c } = client([
      { status: 201, body: { outcome: 'link_created', connection: connection({ status: 'pending', account: null }), authorizationUrl: link, expiresAt: '2026-11-28T10:10:00.000Z' } },
      { status: 200, body: { outcome: 'link_reused', connection: connection({ id: 'conn_2', status: 'pending' }), authorizationUrl: link, expiresAt: '2026-11-28T10:10:00.000Z' } },
      { status: 200, body: { outcome: 'already_connected', connection: connection({ id: 'conn_3' }) } },
      { status: 403, body: { error: { code: 'capability_missing', message: 'The agent needs github:repo:write', fixUrl: 'https://app.helixid.dev/fix' } } },
    ]);
    const all = connections.tools(c, { appUserId: 'user-42' });
    expect(all.map((tool) => tool.name)).toEqual(['list_connections', 'disconnect_connection', 'request_connection']);
    const request = all[2]!;
    expect(request.inputSchema).toEqual({
      type: 'object',
      properties: {
        repository: { type: 'string', description: 'The GitHub repository, as owner/repo (e.g. "acme/api").' },
        access: { type: 'string', enum: ['read', 'write'], description: '"read" to clone and fetch, "write" to also push.' },
        extras: {
          type: 'array',
          items: { type: 'string', enum: ['pulls', 'issues:read', 'issues:write', 'checks', 'workflows'] },
          description:
            'More permissions in the same repository: "pulls" (open and update pull requests), "issues:read" or "issues:write" (read, or open, edit and comment on issues), "checks" (see CI results), "workflows" (change GitHub Actions workflow files; needs access "write"). Leave out for code only.',
        },
      },
      required: ['repository', 'access'],
      additionalProperties: false,
    });
    // Word for word what helix-sdk-py's tool says.
    expect(request.description).toBe(
      "Connect the user's GitHub to this agent through Helix for one repository: read (clone, fetch) or write (also push). " +
        'Ask for write only when you need to push. ' +
        'Add extras only for what you need: "pulls" to open or update a pull request (with write to push its branch), ' +
        '"issues:read" to read issues or "issues:write" to open, edit or comment on them, ' +
        '"checks" to see CI results (checks and commit statuses), "workflows" to change .github/workflows files (needs write). ' +
        'When the answer has status "link", show authorizationUrl to the user, ask them to open it, approve on Helix and sign in ' +
        'at GitHub, and wait for them to say they are done before you use the repository; the link stops working at expiresAt. ' +
        "When the answer also has missingScopes, the user's current connection does not cover them: show the link the same way; " +
        'approving it replaces the old connection. ' +
        'When the answer has status "already_connected", the user already connected it: carry on, there is nothing for them to do.',
    );

    expect(await request.execute({ repository: 'acme/api', access: 'read' })).toEqual({
      ok: true,
      status: 'link',
      authorizationUrl: link,
      expiresAt: '2026-11-28T10:10:00.000Z',
      connectionId: 'conn_1',
    });
    const sent = (await signed(JSON.parse(stand.calls[0]!.body!).request)).claims;
    expect(sent).toMatchObject({ connector: 'github-app', scopes: ['repo:read:acme/api'], appUserId: 'user-42', userRef: 'user-42' });
    expect(sent).not.toHaveProperty('returnUrl');
    expect(await request.execute({ repository: ' acme/api ', access: 'write' })).toMatchObject({ ok: true, status: 'link', connectionId: 'conn_2' });
    expect((await signed(JSON.parse(stand.calls[1]!.body!).request)).claims).toMatchObject({ scopes: ['repo:write:acme/api'] });
    expect(await request.execute({ repository: 'acme/api', access: 'read' })).toEqual({ ok: true, status: 'already_connected', connectionId: 'conn_3' });
    expect(await request.execute({ repository: 'acme/api', access: 'write' })).toEqual({
      ok: false,
      error: 'capability_missing',
      message: 'The agent needs github:repo:write',
      fixUrl: 'https://app.helixid.dev/fix',
    });
    expect(stand.calls).toHaveLength(4);

    // Refused before anything is sent: no access, another access, no repository, not owner/repo.
    expect(await request.execute({ repository: 'acme/api' })).toEqual({ ok: false, error: 'invalid_request', message: 'access is "read" or "write"' });
    expect(await request.execute({ repository: 'acme/api', access: 'admin' })).toEqual({ ok: false, error: 'invalid_request', message: 'access is "read" or "write"' });
    expect(await request.execute({ access: 'read' })).toEqual({ ok: false, error: 'invalid_scope', message: 'Not an owner/repo name: ' });
    expect(await request.execute({ repository: 'nope', access: 'read' })).toEqual({ ok: false, error: 'invalid_scope', message: 'Not an owner/repo name: nope' });
    expect(stand.calls).toHaveLength(4);

    const broken = { connect: async () => Promise.reject(new TypeError('bug')) } as unknown as connections.ConnectionsClient;
    await expect(connections.tools(broken, { appUserId: 'u' })[2]!.execute({ repository: 'acme/api', access: 'read' })).rejects.toThrow('bug');
  });

  it('getToken needs a scope: without one it throws scope_required and sends nothing', async () => {
    const { stand, connections: c } = client([{ body: { access_token: 't' } }]);
    const refusal = { name: 'ConnectionFlowError', reason: 'scope_required', helixCode: undefined, httpStatus: 400, message: 'Name the scope, e.g. repo:read:owner/repo' };
    const targets: connections.TokenTarget[] = [{ connection: 'conn_1' }, { connector: 'github-app', appUserId: 'u_42' }];
    for (const target of targets) {
      await expect(c.getToken(target, undefined as unknown as connections.TokenOptions)).rejects.toMatchObject(refusal);
      await expect(c.getToken(target, {} as connections.TokenOptions)).rejects.toMatchObject(refusal);
      for (const scope of [[], [''], ['  '], [7], 'repo:read:o/r'] as unknown[]) {
        await expect(c.getToken(target, { scope } as connections.TokenOptions)).rejects.toMatchObject(refusal);
      }
    }
    // Checked before anything else: an unknown connector's resource, a user conflict.
    await expect(c.getToken({ connector: 'slack', appUserId: 'a', userRef: 'b' }, {} as connections.TokenOptions)).rejects.toMatchObject(refusal);
    expect(connections.ConnectionReasons.SCOPE_REQUIRED).toBe('scope_required');
    expect(stand.calls).toHaveLength(0);
    await c.getToken({ connection: 'conn_1' }, { scope: ['repo:read:o/r'] });
    expect(new URLSearchParams(stand.calls[0]!.body).get('scope')).toBe('repo:read:o/r');
  });

  it('githubScope builds every kind at the levels it takes, and refuses the rest as invalid_scope', () => {
    expect(connections.githubScope('repo', 'read', 'acme/api')).toBe('repo:read:acme/api');
    expect(connections.githubScope('repo', 'write', 'acme/api')).toBe('repo:write:acme/api');
    expect(connections.githubScope('pulls', 'write', 'acme/api')).toBe('pulls:write:acme/api');
    expect(connections.githubScope('pulls', 'read', 'acme/api')).toBe('pulls:read:acme/api');
    expect(connections.githubScope('issues', 'read', 'Acme-1/api.js')).toBe('issues:read:Acme-1/api.js');
    expect(connections.githubScope('issues', 'write', 'acme/api')).toBe('issues:write:acme/api');
    expect(connections.githubScope('checks', 'read', 'acme/api')).toBe('checks:read:acme/api');
    expect(connections.githubScope('workflows', 'write', 'acme/api')).toBe('workflows:write:acme/api');
    // The old helper is the repo kind.
    expect(connections.repoScope('write', 'acme/api')).toBe(connections.githubScope('repo', 'write', 'acme/api'));
    expect(connections.GITHUB_SCOPE_LEVELS).toEqual({ repo: ['read', 'write'], pulls: ['read', 'write'], issues: ['read', 'write'], checks: ['read'], workflows: ['write'] });

    const refusal = (message: string) => ({ name: 'ConnectionFlowError', reason: 'connection_refused', helixCode: 'invalid_scope', httpStatus: 400, message });
    const thrown = (build: () => string): unknown => {
      try {
        build();
      } catch (error) {
        return error;
      }
      return undefined;
    };
    const anyScope = connections.githubScope as (kind: string, level: string, repository: unknown) => string;
    expect(thrown(() => anyScope('checks', 'write', 'acme/api'))).toMatchObject(refusal('checks is read only, not write'));
    expect(thrown(() => anyScope('workflows', 'read', 'acme/api'))).toMatchObject(refusal('workflows is write only, not read'));
    expect(thrown(() => anyScope('pulls', 'admin', 'acme/api'))).toMatchObject(refusal('pulls is read or write, not admin'));
    expect(thrown(() => anyScope('actions', 'write', 'acme/api'))).toMatchObject(refusal('Not a GitHub permission: actions (repo, pulls, issues, checks or workflows)'));
    expect(thrown(() => anyScope('toString', 'read', 'acme/api'))).toMatchObject({ helixCode: 'invalid_scope' });
    expect(thrown(() => anyScope('pulls', 'write', 'acme'))).toMatchObject(refusal('Not an owner/repo name: acme'));
    expect(thrown(() => anyScope('pulls', 'write', 'acme/api/x'))).toMatchObject(refusal('Not an owner/repo name: acme/api/x'));
    expect(thrown(() => anyScope('pulls', 'write', 7))).toMatchObject(refusal('Not an owner/repo name: 7'));
  });

  it('describeScope says a scope as the consent page does; anything else comes back as it is', () => {
    expect(['repo:read', 'repo:write', 'pulls:read', 'pulls:write', 'issues:read', 'issues:write', 'checks:read', 'workflows:write'].map((s) => connections.describeScope(`${s}:o/r`))).toEqual([
      'Read code in o/r (clone and fetch, no push)',
      'Read and push code in o/r',
      'Read pull requests in o/r',
      'Open and update pull requests in o/r',
      'Read issues in o/r',
      'Open, edit and comment on issues in o/r',
      'See CI results (checks and commit statuses) in o/r',
      'Change GitHub Actions workflow files in o/r',
    ]);
    for (const other of ['read:user', 'checks:write:o/r', 'repo:read:', 'toString:x:o/r', 'repo', '']) expect(connections.describeScope(other)).toBe(other);
    expect(connections.scopesInWords(['pulls:write:acme/api', 'read:user', 'checks:read:acme/api'])).toBe(
      'open and update pull requests in acme/api; read:user; see CI results (checks and commit statuses) in acme/api',
    );
    expect(connections.scopesInWords([])).toBe('');
  });

  it('connect hands back missingScopes and replaces when the link replaces a connection, and drops them when malformed', async () => {
    const link = { outcome: 'link_created', connection: connection({ id: 'conn_2', status: 'pending' }), authorizationUrl: 'https://helix/consent?t=x', expiresAt: 'y' };
    const { stand, connections: c } = client([
      { status: 201, body: { ...link, missingScopes: ['pulls:write:acme/api'], replaces: 'conn_1' } },
      { status: 200, body: { ...link, outcome: 'link_reused', missingScopes: ['pulls:write:acme/api'], replaces: 'conn_1' } },
      { status: 201, body: { ...link, missingScopes: 'pulls:write:acme/api', replaces: '' } },
      { status: 201, body: { ...link, missingScopes: [7, 'checks:read:acme/api'], replaces: 9 } },
      { status: 201, body: link },
      { status: 200, body: { outcome: 'already_connected', connection: connection(), missingScopes: [], replaces: 'conn_0' } },
    ]);
    const scopes = [connections.repoScope('write', 'acme/api'), connections.githubScope('pulls', 'write', 'acme/api')];
    const first = await c.connect({ connector: 'github-app', scopes, appUserId: 'u' });
    expect(first).toEqual({ ...link, missingScopes: ['pulls:write:acme/api'], replaces: 'conn_1' });
    expect((await signed(JSON.parse(stand.calls[0]!.body!).request)).claims).toMatchObject({ scopes: ['repo:write:acme/api', 'pulls:write:acme/api'] });
    expect(await c.connect({ connector: 'github-app', scopes, appUserId: 'u' })).toMatchObject({ outcome: 'link_reused', replaces: 'conn_1' });
    const malformed = await c.connect({ connector: 'github-app', scopes, appUserId: 'u' });
    expect(malformed).not.toHaveProperty('missingScopes');
    expect(malformed).not.toHaveProperty('replaces');
    // Only the strings of the list are kept.
    const mixed = await c.connect({ connector: 'github-app', scopes, appUserId: 'u' });
    expect(mixed).toMatchObject({ missingScopes: ['checks:read:acme/api'] });
    expect(mixed).not.toHaveProperty('replaces');
    // A Helix from before: a plain link.
    expect(await c.connect({ connector: 'github-app', scopes, appUserId: 'u' })).toEqual(link);
    // Already connected never has them.
    const already = await c.connect({ connector: 'github-app', scopes, appUserId: 'u' });
    expect(already).toEqual({ outcome: 'already_connected', connection: connection() });
  });

  it('getToken takes any kind of scope and passes upstream_permission_missing through with its fix link', async () => {
    const fix = 'https://github.com/organizations/acme/settings/installations/42';
    const { stand, connections: c } = client([
      { body: { access_token: 'ghs_1', scope: 'repo:write:acme/api pulls:write:acme/api' } },
      {
        status: 403,
        body: { error: 'upstream_permission_missing', error_description: 'The HelixID GitHub App on acme has not been given pull_requests yet: the account owner accepts the new permission on GitHub', error_uri: fix },
      },
    ]);
    const scope = [connections.repoScope('write', 'acme/api'), connections.githubScope('pulls', 'write', 'acme/api')];
    expect((await c.getToken({ connection: 'conn_1' }, { scope })).scopes).toEqual(scope);
    expect(new URLSearchParams(stand.calls[0]!.body).get('scope')).toBe('repo:write:acme/api pulls:write:acme/api');
    const error = await c.getToken({ connector: 'github-app', appUserId: 'u' }, { scope }).catch((caught: unknown) => caught);
    expect(error).toMatchObject({ name: 'ConnectionFlowError', reason: 'connection_refused', helixCode: 'upstream_permission_missing', httpStatus: 403, fixUrl: fix });
    expect((error as Error).message).toContain('has not been given pull_requests yet');
  });

  it('request_connection: extras become scopes, the link that replaces a connection says what it lacks', async () => {
    const pending = connection({ id: 'conn_2', status: 'pending', account: null });
    const link = { connection: pending, authorizationUrl: `${HELIX}/consent?t=x`, expiresAt: '2026-11-28T10:10:00.000Z' };
    const { stand, connections: c } = client([
      { status: 201, body: { outcome: 'link_created', ...link, missingScopes: ['pulls:write:acme/api', 'checks:read:acme/api'], replaces: 'conn_1' } },
      { status: 200, body: { outcome: 'link_reused', ...link, replaces: 'conn_1' } },
      { status: 201, body: { outcome: 'link_created', ...link } },
      { status: 200, body: { outcome: 'already_connected', connection: connection() } },
      {
        status: 403,
        body: { error: { code: 'upstream_permission_missing', message: 'The HelixID GitHub App on acme has not been given issues yet', fixUrl: 'https://github.com/settings/installations/42' } },
      },
    ]);
    const request = connections.tools(c, { appUserId: 'user-42' })[2]!;
    const sent = async (i: number): Promise<unknown> => (await signed(JSON.parse(stand.calls[i]!.body!).request)).claims['scopes'];

    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: ['checks', 'pulls'] })).toEqual({
      ok: true,
      status: 'link',
      authorizationUrl: link.authorizationUrl,
      expiresAt: link.expiresAt,
      connectionId: 'conn_2',
      missingScopes: ['pulls:write:acme/api', 'checks:read:acme/api'],
      message:
        'The current connection does not cover: open and update pull requests in acme/api; see CI results (checks and commit statuses) in acme/api. Show the user this link to approve; the old connection is replaced when they do.',
    });
    // The code first, then each extra once, in the order asked.
    expect(await sent(0)).toEqual(['repo:write:acme/api', 'checks:read:acme/api', 'pulls:write:acme/api']);

    // replaces with no missingScopes from Helix: missingScopes is [].
    const replacing = await request.execute({ repository: 'acme/api', access: 'write', extras: ['workflows', 'issues:write', ' pulls ', 'workflows'] });
    expect(replacing).toMatchObject({ missingScopes: [] });
    expect(replacing).not.toHaveProperty('replaces');
    expect(await sent(1)).toEqual(['repo:write:acme/api', 'workflows:write:acme/api', 'issues:write:acme/api', 'pulls:write:acme/api']);

    // No replacement: the plain link, no message.
    const plain = await request.execute({ repository: 'acme/api', access: 'read', extras: ['issues:read'] });
    expect(plain).not.toHaveProperty('message');
    expect(plain).not.toHaveProperty('missingScopes');
    expect(await sent(2)).toEqual(['repo:read:acme/api', 'issues:read:acme/api']);

    expect(await request.execute({ repository: 'acme/api', access: 'read', extras: null })).toEqual({ ok: true, status: 'already_connected', connectionId: 'conn_1' });
    expect(await sent(3)).toEqual(['repo:read:acme/api']);

    // The App's installation lacks the permission: the refusal and where the account owner accepts it.
    expect(await request.execute({ repository: 'acme/api', access: 'read', extras: ['issues:write'] })).toEqual({
      ok: false,
      error: 'upstream_permission_missing',
      message: 'The HelixID GitHub App on acme has not been given issues yet',
      fixUrl: 'https://github.com/settings/installations/42',
    });
    expect(stand.calls).toHaveLength(5);

    // Refused before anything is sent, checked in this order: access, extras, repository.
    const notExtras = (shown: string) => ({ ok: false, error: 'invalid_request', message: `extras is a list of "pulls", "issues:read", "issues:write", "checks", "workflows", not ${shown}` });
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: ['pulls', ' actions '] })).toEqual(notExtras('"actions"'));
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: [7] })).toEqual(notExtras('7'));
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: ['pulls', null] })).toEqual(notExtras('null'));
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: [undefined] })).toEqual(notExtras('undefined'));
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: ['toString'] })).toEqual(notExtras('"toString"'));
    expect(await request.execute({ repository: 'acme/api', access: 'write', extras: 'pulls' })).toEqual(notExtras('"pulls"'));
    expect(await request.execute({ repository: 'nope', access: 'write', extras: { pulls: true } })).toEqual(notExtras('{"pulls":true}'));
    expect(await request.execute({ repository: 'acme/api', access: 'read', extras: ['issues:read', 'issues:write'] })).toEqual({
      ok: false,
      error: 'invalid_request',
      message: 'Ask for "issues:read" or "issues:write", not both',
    });
    expect(await request.execute({ repository: 'nope', access: 'read', extras: ['workflows'] })).toEqual({
      ok: false,
      error: 'invalid_request',
      message: '"workflows" needs access "write": workflow files are pushed as code',
    });
    expect(await request.execute({ repository: 'acme/api', access: 'admin', extras: ['actions'] })).toEqual({ ok: false, error: 'invalid_request', message: 'access is "read" or "write"' });
    expect(await request.execute({ repository: 'nope', access: 'read', extras: ['pulls'] })).toEqual({ ok: false, error: 'invalid_scope', message: 'Not an owner/repo name: nope' });
    expect(stand.calls).toHaveLength(5);
  });
});
