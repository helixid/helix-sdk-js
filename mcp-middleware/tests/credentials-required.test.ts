// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// "Credentials required": a tool that needs a verified agent (KYA-OS or HelixID OAuth) refuses a provider's key or a
// third-party token with 401 insufficient_user_authentication and an upgrade message, after the scope check.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { MemoryAuditSink } from '@helixid/sdk-js';
import {
  CREDENTIALS_REQUIRED_REASON,
  CredentialsRequiredError,
  DEFAULT_UPGRADE_MESSAGE,
  createMcpAuditTrail,
  credentialsRequiredFor,
  helixMcpGate,
  helixOAuth,
  helixidMCPMiddleware,
  toHttpErrorResponse,
  type AuthResult,
  type GatedRequest,
  type HelixMcpGateOptions,
  type LegacyAuthOptions,
  type MCPMiddlewareOptions,
  type ToolAuditEvent,
} from '../src/index.js';
import { fixtureVerifier, makeAgent, proofMeta } from './proof-helpers.js';

const SERVICE = 'did:web:svc.helix.test';
const HELIX = 'https://helix.example';
const AGENT_DID = 'did:web:helix.example:agents:a1';
const toolScopes = { lookup_order: ['orders:read'], refund_order: ['orders:refund'] };
const ALL = ['orders:read', 'orders:refund'];

/** A token validator standing in for both authorization servers: `helix` tokens act for an agent, `third` ones do not. */
const validateOAuthToken = async (token: string): Promise<AuthResult> =>
  token === 'helix'
    ? { sub: 'sha256:u', scopes: ALL, authMethod: 'helix-oauth', actor: AGENT_DID, issuer: HELIX }
    : { sub: 'user-3', scopes: ALL, issuer: 'https://as.example.com' };
const legacy: LegacyAuthOptions = { headers: ['x-api-key'], validate: (credential) => (credential.value === 'key' ? { principalId: 'acct-1', scopes: ALL } : undefined) };

const agent = makeAgent();
const verifier = fixtureVerifier(SERVICE, { documents: { [agent.did]: agent.document } });
const guard = (options: Partial<MCPMiddlewareOptions> = {}) =>
  helixidMCPMiddleware({ verifier, minimumLevel: 'L1', toolScopes, validateOAuthToken, legacy, serviceDid: SERVICE, ...options });

const withKey = (name: string) => ({ name, headers: { 'x-api-key': 'key' } });
const withToken = (name: string, token: string) => ({ name, headers: { authorization: `Bearer ${token}` } });

describe('credentialsRequired in the guard', () => {
  it('refuses a provider key and a third-party token on a marked tool, and lets verified agents through', async () => {
    const events: ToolAuditEvent[] = [];
    const mw = guard({ tools: { refund_order: { credentialsRequired: true } }, auditSink: (event) => void events.push(event) });
    // Unmarked tool: anyone with the scope.
    await expect(mw.authorize(withKey('lookup_order'))).resolves.toMatchObject({ authMethod: 'legacy' });
    await expect(mw.authorize(withToken('lookup_order', 'third'))).resolves.toMatchObject({ authMethod: 'oauth' });

    const refused = await mw.authorize(withKey('refund_order')).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(CredentialsRequiredError);
    expect(refused).toMatchObject({ code: 'CREDENTIALS_REQUIRED', httpStatus: 401, authMethod: 'legacy', message: DEFAULT_UPGRADE_MESSAGE, upgrade: { message: DEFAULT_UPGRADE_MESSAGE } });
    await expect(mw.authorize(withToken('refund_order', 'third'))).rejects.toMatchObject({ code: 'CREDENTIALS_REQUIRED', authMethod: 'oauth' });

    await expect(mw.authorize(withToken('refund_order', 'helix'))).resolves.toMatchObject({ authMethod: 'helix-oauth', principal: { verifiedAgent: true } });
    await expect(mw.authorize({ name: 'refund_order', _meta: await proofMeta(agent.signer, SERVICE, { name: 'refund_order' }) })).rejects.toMatchObject({ code: 'INSUFFICIENT_SCOPE' });

    expect(events.filter((event) => event.reasonCode === CREDENTIALS_REQUIRED_REASON).map((event) => [event.authMethod, event.toolName])).toEqual([
      ['legacy', 'refund_order'],
      ['oauth', 'refund_order'],
    ]);
  });

  it('lets a KYA-OS agent with the scope run a marked tool', async () => {
    const mw = guard({ credentialsRequired: true, toolScopes: { refund_order: [] } });
    await expect(mw.authorize({ name: 'refund_order', _meta: await proofMeta(agent.signer, SERVICE, { name: 'refund_order' }) })).resolves.toMatchObject({ authMethod: 'kyaos' });
  });

  it('applies the global setting to every gated method, with per-tool exemptions', async () => {
    const mw = guard({ credentialsRequired: true, tools: { lookup_order: { credentialsRequired: false } } });
    await expect(mw.authorize(withKey('lookup_order'))).resolves.toMatchObject({ authMethod: 'legacy' });
    await expect(mw.authorize(withKey('refund_order'))).rejects.toMatchObject({ code: 'CREDENTIALS_REQUIRED' });
    await expect(mw.authorize({ method: 'resources/list', headers: { 'x-api-key': 'key' } })).rejects.toMatchObject({ code: 'CREDENTIALS_REQUIRED' });
    expect(credentialsRequiredFor({ credentialsRequired: true, tools: { a: { credentialsRequired: false } } }, 'a')).toBe(false);
    expect(credentialsRequiredFor({ tools: { a: { credentialsRequired: true } } }, 'b')).toBe(false);
    expect(credentialsRequiredFor({}, undefined)).toBe(false);
  });

  it('checks the scopes first: a caller missing one is told that, not to upgrade', async () => {
    const mw = guard({
      credentialsRequired: true,
      legacy: { headers: ['x-api-key'], validate: () => ({ principalId: 'acct-1', scopes: [] }) },
    });
    await expect(mw.authorize(withKey('refund_order'))).rejects.toMatchObject({ code: 'INSUFFICIENT_SCOPE' });
    await expect(mw.authorize(withKey('unlisted'))).rejects.toMatchObject({ code: 'TOOL_NOT_PERMITTED' });
  });

  it('changes nothing when not set', async () => {
    const mw = guard();
    await expect(mw.authorize(withKey('refund_order'))).resolves.toMatchObject({ authMethod: 'legacy' });
  });

  it('takes the operator\'s own message and page, and refuses settings that would be ignored', async () => {
    const mw = guard({ credentialsRequired: true, upgrade: { message: 'Refunds need a HelixID agent. Reconnect your app.', url: 'https://orders.example/agents' } });
    await expect(mw.authorize(withKey('refund_order'))).rejects.toMatchObject({
      message: 'Refunds need a HelixID agent. Reconnect your app.',
      upgrade: { message: 'Refunds need a HelixID agent. Reconnect your app.', url: 'https://orders.example/agents' },
    });
    expect(() => guard({ credentialsRequired: 'yes' as unknown as boolean })).toThrow(/credentialsRequired must be true or false/);
    expect(() => guard({ tools: { refund_order: { credentialsRequired: 1 as unknown as boolean } } })).toThrow(/tools.refund_order.credentialsRequired/);
    expect(() => guard({ upgrade: { message: '' } })).toThrow(/upgrade.message/);
    expect(() => guard({ upgrade: { message: 'x'.repeat(301) } })).toThrow(/upgrade.message/);
    expect(() => guard({ upgrade: { url: 'not a url' } })).toThrow(/upgrade.url is not a URL/);
    expect(() => guard({ upgrade: { url: 'javascript:alert(1)' } })).toThrow(/upgrade.url must be http/);
  });
});

describe('the refusal over HTTP', () => {
  it('is a 401 insufficient_user_authentication challenge with the upgrade, and where to sign in', () => {
    const error = new CredentialsRequiredError({ message: 'Connect through HelixID', url: 'https://orders.example/agents' }, 'legacy');
    const response = toHttpErrorResponse(error, { resourceMetadataUrl: 'https://orders.example/.well-known/oauth-protected-resource/mcp', authorizationServers: [HELIX] });
    expect(response).toEqual({
      status: 401,
      headers: {
        'WWW-Authenticate':
          'Bearer error="insufficient_user_authentication", error_description="Connect through HelixID", resource_metadata="https://orders.example/.well-known/oauth-protected-resource/mcp", ' +
          'KyaOS error="insufficient_user_authentication", error_description="Connect through HelixID", resource_metadata="https://orders.example/.well-known/oauth-protected-resource/mcp"',
      },
      body: {
        error: 'insufficient_user_authentication',
        error_description: 'Connect through HelixID',
        upgrade: { message: 'Connect through HelixID', url: 'https://orders.example/agents', authorization_servers: [HELIX] },
      },
    });
    // No authorization server known: the body says how to upgrade, without one.
    expect(toHttpErrorResponse(new CredentialsRequiredError({ message: 'm' }, 'oauth'), { resourceMetadataUrl: 'https://x/m' })?.body.upgrade).toEqual({ message: 'm' });
  });
});

describe('the gate', () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
  });

  async function serve(options: Partial<HelixMcpGateOptions>) {
    const gate = helixMcpGate({ resource: 'http://127.0.0.1/mcp', audit: false, toolScopes, legacy, ...options });
    const server = createServer((req: GatedRequest, res) => gate(req, res, () => res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')));
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const call = async (name: string, headers: Record<string, string>) => {
      const res = await fetch(`${base}/mcp`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: {} } }) });
      return { status: res.status, challenge: res.headers.get('www-authenticate'), body: (await res.json()) as Record<string, unknown> };
    };
    return { gate, call };
  }

  it('advertises HelixID as the authorization server when it takes HelixID tokens, and names it in the refusal', async () => {
    const { gate, call } = await serve({ oauth: helixOAuth({ helixUrl: `${HELIX}/`, resource: 'http://127.0.0.1/mcp' }), tools: { refund_order: { credentialsRequired: true } } });
    expect(gate.metadata.authorization_servers).toEqual([HELIX]);
    const refused = await call('refund_order', { 'x-api-key': 'key' });
    expect(refused.status).toBe(401);
    expect(refused.challenge).toContain('Bearer error="insufficient_user_authentication"');
    expect(refused.challenge).toContain('resource_metadata="http://127.0.0.1/.well-known/oauth-protected-resource/mcp"');
    expect(refused.body).toMatchObject({ error: 'insufficient_user_authentication', upgrade: { message: DEFAULT_UPGRADE_MESSAGE, authorization_servers: [HELIX] } });
    await expect(call('lookup_order', { 'x-api-key': 'key' })).resolves.toMatchObject({ status: 200 });
  });

  it('keeps the host\'s own authorization servers, and advertises none for a third-party issuer alone', async () => {
    const own = await serve({ oauth: helixOAuth({ helixUrl: HELIX, resource: 'http://127.0.0.1/mcp' }), authorizationServers: ['https://login.example'] });
    expect(own.gate.metadata.authorization_servers).toEqual(['https://login.example']);
    const third = await serve({ oauth: { issuer: 'https://as.example.com', audience: 'http://127.0.0.1/mcp', jwksUri: 'https://as.example.com/jwks' } });
    expect(third.gate.metadata.authorization_servers).toBeUndefined();
  });
});

describe('the audit trail', () => {
  it('records the refusal as authorization.denied with reason credentials_required and how the caller got in', async () => {
    const reporter = new MemoryAuditSink();
    const sink = createMcpAuditTrail({ reporter, serviceDid: SERVICE }).toolAuditSink();
    await sink({
      event: 'AUTHZ_DENIED', result: 'denied', timestamp: 't', authMethod: 'legacy', legacyPrincipal: 'acct-1', toolName: 'refund_order',
      effectiveScopes: ALL, reason: 'credentials required', reasonCode: CREDENTIALS_REQUIRED_REASON,
    });
    expect(reporter.events).toHaveLength(1);
    expect(reporter.events[0]).toMatchObject({
      eventType: 'authorization.denied',
      reason: { code: 'credentials_required' },
      authorization: { source: 'policy', decision: 'denied', verificationCode: 'auth:legacy' },
    });
  });
});
