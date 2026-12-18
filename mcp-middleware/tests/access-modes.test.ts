// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// Three ways in, one principal: HelixID OAuth (helixOAuth), a third-party authorization server, the provider's own
// keys (legacy) — beside KYA-OS — each normalized to a HelixPrincipal and audited with `auth:<method>`.
import { generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { MemoryAuditSink } from '@helixid/sdk-js';
import {
  createMcpAuditTrail,
  createOAuthValidator,
  helixOAuth,
  helixidMCPMiddleware,
  principalOf,
  toHttpErrorResponse,
  type LegacyAuthOptions,
  type MCPMiddlewareOptions,
  type ToolAuditEvent,
} from '../src/index.js';
import { fixtureVerifier, makeAgent, proofMeta } from './proof-helpers.js';

const HELIX = 'https://helix.example';
const RESOURCE = 'https://orders.example/mcp';
const AGENT_DID = 'did:web:helix.example:agents:a1';
const SERVICE = 'did:web:svc.helix.test';
const THIRD_PARTY = 'https://as.example.com';

const b64 = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
const now = (): number => Math.floor(Date.now() / 1000);

/** An Ed25519 key that signs RFC 9068 access tokens, as HelixID's authorization server does. */
function asKey(kid: string): { kid: string; privateKey: KeyObject; jwk: Record<string, unknown> } {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  return { kid, privateKey, jwk: { ...publicKey.export({ format: 'jwk' }), kid, alg: 'EdDSA', use: 'sig' } };
}
function accessToken(key: { kid: string; privateKey: KeyObject }, claims: Record<string, unknown>, typ = 'at+jwt'): string {
  const head = b64({ alg: 'EdDSA', kid: key.kid, typ });
  const body = b64(claims);
  return `${head}.${body}.${cryptoSign(null, Buffer.from(`${head}.${body}`), key.privateKey).toString('base64url')}`;
}
const jwks = (keys: Array<Record<string, unknown>>): typeof fetch => vi.fn(async () => new Response(JSON.stringify({ keys }), { status: 200 })) as unknown as typeof fetch;

const helixKey = asKey(`did:key:z6Mkhelix#oauth-1`);
const helixClaims = (extra: Record<string, unknown> = {}): Record<string, unknown> => ({
  iss: HELIX,
  aud: RESOURCE,
  sub: 'sha256:user-ref',
  act: { sub: AGENT_DID },
  client_id: 'client-1',
  scope: 'orders:read orders:refund',
  helix_grant: 'urn:uuid:grant-1',
  helix_service: SERVICE,
  sid: 'family-1',
  iat: now(),
  exp: now() + 600,
  jti: 'j1',
  ...extra,
});
const helixIssuer = (): ReturnType<typeof helixOAuth> => ({ ...helixOAuth({ helixUrl: `${HELIX}/`, resource: RESOURCE }), fetch: jwks([helixKey.jwk]) });

const thirdKey = asKey('k3');
const thirdIssuer = { issuer: THIRD_PARTY, audience: RESOURCE, jwksUri: `${THIRD_PARTY}/jwks`, fetch: jwks([thirdKey.jwk]) };
const thirdToken = (): string => accessToken(thirdKey, { iss: THIRD_PARTY, aud: RESOURCE, sub: 'user-3', scope: 'orders:read', client_id: 'c3', exp: now() + 300 });

const toolScopes = { lookup_order: ['orders:read'], refund_order: ['orders:refund'] };
const bearer = (token: string): { headers: Record<string, string> } => ({ headers: { authorization: `Bearer ${token}` } });

describe('helixOAuth: the preset for HelixID\'s own authorization server', () => {
  it('turns the Helix URL and resource into an issuer entry that only takes EdDSA access tokens', () => {
    expect(helixOAuth({ helixUrl: `${HELIX}//`, resource: RESOURCE })).toEqual({
      issuer: HELIX,
      audience: RESOURCE,
      jwksUri: `${HELIX}/oauth/jwks.json`,
      algorithms: ['EdDSA'],
      requireAccessTokenType: true,
      scopeClaims: ['scope'],
      authMethod: 'helix-oauth',
    });
    expect(helixOAuth({ helixUrl: HELIX, resource: RESOURCE, introspection: { clientId: SERVICE, clientSecret: 'hak_x' }, introspectJwts: true })).toMatchObject({
      introspection: { clientId: SERVICE, clientSecret: 'hak_x', endpoint: `${HELIX}/oauth/introspect` },
      introspectJwts: true,
    });
  });

  it('has no default Helix URL, and needs the resource', () => {
    expect(() => helixOAuth({ helixUrl: '', resource: RESOURCE })).toThrow(/helixUrl is required/);
    expect(() => helixOAuth({ helixUrl: 'ftp://helix.example', resource: RESOURCE })).toThrow(/http\(s\)/);
    expect(() => helixOAuth({ helixUrl: HELIX, resource: '' })).toThrow(/resource is required/);
    expect(() => helixOAuth({ helixUrl: HELIX, resource: [] })).toThrow(/resource is required/);
  });

  it('validates a Helix token into issuer, actor and grant', async () => {
    const validate = createOAuthValidator(helixIssuer());
    await expect(validate(accessToken(helixKey, helixClaims()))).resolves.toMatchObject({
      sub: 'sha256:user-ref',
      scopes: ['orders:read', 'orders:refund'],
      clientId: 'client-1',
      issuer: HELIX,
      authMethod: 'helix-oauth',
      actor: AGENT_DID,
      credentialId: 'urn:uuid:grant-1',
    });
    // Not an access token: an ID token or anything else with the same audience is refused.
    await expect(validate(accessToken(helixKey, helixClaims(), 'JWT'))).rejects.toMatchObject({ code: 'OAUTH_TOKEN_INVALID' });
  });

  it('makes a helix-oauth caller: the agent acting for the provider\'s user, a verified agent', async () => {
    const events: ToolAuditEvent[] = [];
    const guard = helixidMCPMiddleware({ oauth: helixIssuer(), toolScopes, serviceDid: SERVICE, auditSink: (event) => void events.push(event) });
    const caller = await guard.authorize({ name: 'refund_order', ...bearer(accessToken(helixKey, helixClaims())) });
    expect(caller).toMatchObject({ authMethod: 'helix-oauth', agentDid: AGENT_DID, oauthSubject: 'sha256:user-ref', oauthIssuer: HELIX, clientId: 'client-1', credentialId: 'urn:uuid:grant-1' });
    expect(caller.principal).toEqual({
      authMethod: 'helix-oauth',
      id: AGENT_DID,
      verifiedAgent: true,
      scopes: ['orders:read', 'orders:refund'],
      agentDid: AGENT_DID,
      subject: 'sha256:user-ref',
      issuer: HELIX,
      clientId: 'client-1',
      credentialId: 'urn:uuid:grant-1',
    });
    expect(events[0]).toMatchObject({ event: 'AUTHZ_GRANTED', authMethod: 'helix-oauth', agentDid: AGENT_DID, clientId: 'client-1', credentialId: 'urn:uuid:grant-1' });
  });

  it('refuses a Helix token that names no agent, and the same issuer configured plainly gives an ordinary OAuth caller', async () => {
    const guard = helixidMCPMiddleware({ oauth: helixIssuer(), toolScopes });
    await expect(guard.authorize({ name: 'lookup_order', ...bearer(accessToken(helixKey, helixClaims({ act: undefined }))) })).rejects.toMatchObject({ code: 'OAUTH_TOKEN_INVALID' });
    await expect(guard.authorize({ name: 'lookup_order', ...bearer(accessToken(helixKey, helixClaims({ act: { sub: 'not-a-did' } }))) })).rejects.toMatchObject({ code: 'OAUTH_TOKEN_INVALID' });
    const { authMethod: _ignored, ...plain } = helixIssuer();
    const plainGuard = helixidMCPMiddleware({ oauth: plain, toolScopes });
    const caller = await plainGuard.authorize({ name: 'lookup_order', ...bearer(accessToken(helixKey, helixClaims())) });
    expect(caller).toMatchObject({ authMethod: 'oauth', oauthSubject: 'sha256:user-ref' });
    expect(caller.agentDid).toBeUndefined();
    expect(caller.principal).toMatchObject({ id: `oauth:${HELIX}#sha256:user-ref`, verifiedAgent: false });
  });

  it('answers a missing scope with the plain OAuth step-up, never the KYA-OS consent challenge', async () => {
    const challenge = vi.fn();
    const needsAuthorization = { readRetry: () => undefined, challenge } as unknown as NonNullable<MCPMiddlewareOptions['needsAuthorization']>;
    const guard = helixidMCPMiddleware({ oauth: helixIssuer(), toolScopes, needsAuthorization });
    const refused = await guard.authorize({ name: 'refund_order', ...bearer(accessToken(helixKey, helixClaims({ scope: 'orders:read' }))) }).catch((error: unknown) => error);
    expect(refused).toMatchObject({ code: 'INSUFFICIENT_SCOPE', requiredScopes: ['orders:refund'] });
    expect(challenge).not.toHaveBeenCalled();
  });
});

describe('legacy: the provider\'s own keys', () => {
  const keys: Record<string, { principalId: string; scopes?: string[]; label?: string }> = {
    'key-read': { principalId: 'acct-1', scopes: ['orders:read'], label: 'acme read key' },
    'key-default': { principalId: 'acct-2' },
  };
  const legacy = (overrides: Partial<LegacyAuthOptions> = {}): LegacyAuthOptions => ({
    validate: vi.fn(async (credential) => keys[credential.value]),
    defaultScopes: ['orders:read'],
    ...overrides,
  });

  it('accepts a key in its own header, with its scopes or the default ones, as a legacy caller', async () => {
    const guard = helixidMCPMiddleware({ legacy: legacy({ headers: ['X-API-Key'] }), toolScopes });
    const caller = await guard.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'key-read' } });
    expect(caller).toMatchObject({ authMethod: 'legacy', scopes: ['orders:read'], legacyPrincipal: 'acct-1', legacyLabel: 'acme read key' });
    expect(caller.principal).toEqual({ authMethod: 'legacy', id: 'legacy:acct-1', verifiedAgent: false, scopes: ['orders:read'], legacy: { principalId: 'acct-1', label: 'acme read key' } });
    await expect(guard.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'key-default' } })).resolves.toMatchObject({ scopes: ['orders:read'], legacyPrincipal: 'acct-2' });
    // Scopes are enforced as for anyone else: deny by default, and no refund scope here.
    await expect(guard.authorize({ name: 'refund_order', headers: { 'x-api-key': 'key-read' } })).rejects.toMatchObject({ code: 'INSUFFICIENT_SCOPE' });
    await expect(guard.authorize({ name: 'delete_all', headers: { 'x-api-key': 'key-read' } })).rejects.toMatchObject({ code: 'TOOL_NOT_PERMITTED' });
  });

  it('refuses a key its validator does not know, audited as an unidentified caller', async () => {
    const events: ToolAuditEvent[] = [];
    const guard = helixidMCPMiddleware({ legacy: legacy({ headers: ['x-api-key'] }), toolScopes, auditSink: (event) => void events.push(event) });
    const refused = await guard.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'stolen' } }).catch((error: unknown) => error);
    expect(refused).toMatchObject({ code: 'LEGACY_KEY_INVALID', httpStatus: 401 });
    expect(events).toEqual([expect.objectContaining({ event: 'AUTHZ_DENIED', authMethod: 'none', reasonCode: 'legacy_key_invalid' })]);
    expect(JSON.stringify(events)).not.toContain('stolen');
    expect(toHttpErrorResponse(refused, { resourceMetadataUrl: 'https://x/m' })).toMatchObject({ status: 401, body: { error: 'invalid_token' } });
  });

  it('offers Authorization values to the validator by default: Bearer, another scheme, or a bare key', async () => {
    const validate = vi.fn(async (credential: { value: string }) => keys[credential.value]);
    const guard = helixidMCPMiddleware({ legacy: { validate }, toolScopes });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'Bearer key-read' } })).resolves.toMatchObject({ authMethod: 'legacy' });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'ApiKey key-read' } })).resolves.toMatchObject({ authMethod: 'legacy' });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'key-read' } })).resolves.toMatchObject({ authMethod: 'legacy' });
    expect(validate.mock.calls.map(([credential]) => credential)).toEqual([
      { header: 'authorization', scheme: 'Bearer', value: 'key-read' },
      { header: 'authorization', scheme: 'ApiKey', value: 'key-read' },
      { header: 'authorization', value: 'key-read' },
    ]);
    // Without OAuth an unknown bearer is a rejected key; "Bearer" alone is still malformed.
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'Bearer nope' } })).rejects.toMatchObject({ code: 'LEGACY_KEY_INVALID' });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'Bearer' } })).rejects.toMatchObject({ code: 'CREDENTIAL_CONFLICT' });
  });

  it('routes a bearer between the provider\'s keys and OAuth: a configured issuer\'s JWT is OAuth, the rest tries the keys first', async () => {
    const validate = vi.fn(async (credential: { value: string }) => keys[credential.value]);
    const guard = helixidMCPMiddleware({ legacy: { validate }, oauth: [helixIssuer(), thirdIssuer], toolScopes });
    await expect(guard.authorize({ name: 'lookup_order', ...bearer(thirdToken()) })).resolves.toMatchObject({ authMethod: 'oauth', oauthSubject: 'user-3', oauthIssuer: THIRD_PARTY, clientId: 'c3' });
    await expect(guard.authorize({ name: 'lookup_order', ...bearer(accessToken(helixKey, helixClaims())) })).resolves.toMatchObject({ authMethod: 'helix-oauth' });
    expect(validate).not.toHaveBeenCalled();
    await expect(guard.authorize({ name: 'lookup_order', ...bearer('key-read') })).resolves.toMatchObject({ authMethod: 'legacy' });
    // Not one of the provider's keys: it goes on to OAuth, which refuses an opaque token it cannot introspect.
    await expect(guard.authorize({ name: 'lookup_order', ...bearer('opaque') })).rejects.toMatchObject({ code: 'OAUTH_TOKEN_INVALID' });
    expect(validate).toHaveBeenCalledTimes(2);
  });

  it('refuses ambiguity: a key beside another credential, two values, two key headers', async () => {
    const agent = makeAgent();
    const guard = helixidMCPMiddleware({
      legacy: legacy({ headers: ['x-api-key', 'x-other-key', 'authorization'] }),
      verifier: fixtureVerifier(SERVICE, { documents: { [agent.did]: agent.document } }),
      minimumLevel: 'L1',
      toolScopes: { t: [] },
    });
    const meta = await proofMeta(agent.signer, SERVICE, { name: 't' });
    for (const call of [
      { name: 't', headers: { 'x-api-key': 'key-read', authorization: 'Bearer x' } },
      { name: 't', headers: { 'x-api-key': 'key-read' }, _meta: meta },
      { name: 't', headers: { authorization: 'ApiKey key-read' }, _meta: meta },
      { name: 't', headers: { 'x-api-key': ['key-read', 'key-default'] } },
      { name: 't', headers: { 'x-api-key': 'key-read', 'x-other-key': 'key-default' } },
    ]) {
      await expect(guard.authorize(call)).rejects.toMatchObject({ code: 'CREDENTIAL_CONFLICT' });
    }
    // A proof beside a Bearer stays the KYA-OS sender constraint (no OAuth here, so the bearer is refused as before).
    await expect(guard.authorize({ name: 't', headers: { authorization: 'Bearer x' }, _meta: meta })).rejects.toMatchObject({ code: 'OAUTH_TOKEN_INVALID' });
  });

  it('changes nothing without the option: other headers and schemes are not credentials', async () => {
    const guard = helixidMCPMiddleware({ toolScopes, validateOAuthToken: async () => ({ sub: 'u', scopes: ['orders:read'] }) });
    await expect(guard.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'key-read' } })).rejects.toMatchObject({ code: 'PROOF_MISSING' });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'ApiKey key-read' } })).rejects.toMatchObject({ code: 'PROOF_MISSING' });
    await expect(guard.authorize({ name: 'lookup_order', headers: { authorization: 'key-read' } })).rejects.toMatchObject({ code: 'CREDENTIAL_CONFLICT' });
    await expect(guard.authorize({ name: 'lookup_order', ...bearer('opaque') })).resolves.toMatchObject({ authMethod: 'oauth' });
  });

  it('treats a failing validator as a server fault, and checks its answer and the settings', async () => {
    const events: ToolAuditEvent[] = [];
    const broken = helixidMCPMiddleware({ legacy: { headers: ['x-api-key'], validate: async () => { throw new Error('db down'); } }, toolScopes, auditSink: (event) => void events.push(event) });
    await expect(broken.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'k' } })).rejects.toThrow('db down');
    expect(events).toEqual([]);
    const sloppy = helixidMCPMiddleware({ legacy: { headers: ['x-api-key'], validate: async () => ({ principalId: '' }) }, toolScopes });
    await expect(sloppy.authorize({ name: 'lookup_order', headers: { 'x-api-key': 'k' } })).rejects.toThrow(/principalId/);
    expect(() => helixidMCPMiddleware({ legacy: { headers: [], validate: async () => undefined } })).toThrow(/legacy.headers/);
    expect(() => helixidMCPMiddleware({ legacy: { headers: ['bad header'], validate: async () => undefined } })).toThrow(/legacy.headers/);
    expect(() => helixidMCPMiddleware({ legacy: {} as LegacyAuthOptions })).toThrow(/legacy.validate/);
  });

  it('says in the missing-credential refusal that an API key is accepted', async () => {
    const guard = helixidMCPMiddleware({ legacy: legacy({ headers: ['x-api-key'] }), toolScopes });
    await expect(guard.authorize({ name: 'lookup_order' })).rejects.toThrow(/an API key \(x-api-key\)/);
  });
});

describe('audit: how each caller got in, in the decision', () => {
  const recording = (): { sink: ReturnType<ReturnType<typeof createMcpAuditTrail>['toolAuditSink']>; reporter: MemoryAuditSink } => {
    const reporter = new MemoryAuditSink();
    return { sink: createMcpAuditTrail({ reporter, serviceDid: SERVICE }).toolAuditSink(), reporter };
  };
  const base = { timestamp: '2026-12-18T00:00:00.000Z', effectiveScopes: [] as string[] };

  it('records a HelixID OAuth caller as its agent, under the consent grant, with no proof event', async () => {
    const { sink, reporter } = recording();
    await sink({ ...base, event: 'AUTHZ_GRANTED', result: 'allowed', authMethod: 'helix-oauth', agentDid: AGENT_DID, oauthSubject: 'sha256:u', clientId: 'client-1', credentialId: 'urn:uuid:grant-1' });
    expect(reporter.events.map((event) => event.eventType)).toEqual(['authorization.approved']);
    expect(reporter.events[0]).toMatchObject({
      actor: { kind: 'pairwise_did', did: AGENT_DID },
      resource: { kind: 'public_did', did: SERVICE },
      authorization: { source: 'grant', decision: 'allowed', grantRef: 'urn:uuid:grant-1', verificationCode: 'auth:helix-oauth' },
    });
    expect(reporter.entries[0]!.canonical).not.toContain('sha256:u');
    expect(reporter.entries[0]!.canonical).not.toContain('client-1');
  });

  it('records a legacy caller as a keyed commitment of its owner, never the owner or the key', async () => {
    const { sink, reporter } = recording();
    await sink({ ...base, event: 'AUTHZ_DENIED', result: 'denied', authMethod: 'legacy', legacyPrincipal: 'acct-1', toolName: 'refund_order', requiredScope: 'orders:refund' });
    expect(reporter.events[0]).toMatchObject({
      eventType: 'authorization.denied',
      reason: { code: 'insufficient_scope' },
      actor: { kind: 'keyed_commitment', keyId: 'legacy-principal-v1' },
      authorization: { source: 'policy', decision: 'denied', scopeId: 'orders:refund', verificationCode: 'auth:legacy' },
    });
    expect(reporter.entries[0]!.canonical).not.toContain('acct-1');
  });

  it('records a third-party OAuth and a KYA-OS caller with their methods, and an unidentified one with none', async () => {
    const { sink, reporter } = recording();
    await sink({ ...base, event: 'AUTHZ_GRANTED', result: 'allowed', authMethod: 'oauth', oauthSubject: 'user-3' });
    await sink({ ...base, event: 'AUTHZ_GRANTED', result: 'allowed', authMethod: 'kyaos', agentDid: AGENT_DID, level: 'L3', fresh: true });
    await sink({ ...base, event: 'AUTHZ_DENIED', result: 'denied', authMethod: 'none', reasonCode: 'legacy_key_invalid' });
    const bodies = reporter.events;
    expect(bodies.map((body) => body.eventType)).toEqual(['authorization.approved', 'proof.verified', 'authorization.approved', 'authorization.denied']);
    expect(bodies[0]).toMatchObject({ actor: { kind: 'keyed_commitment', keyId: 'oauth-subject-v1' }, authorization: { source: 'policy', verificationCode: 'auth:oauth' } });
    expect(bodies[2]).toMatchObject({ authorization: { source: 'delegation', verificationCode: 'auth:kyaos' } });
    expect(bodies[3]).toMatchObject({ reason: { code: 'legacy_key_invalid' } });
    expect(bodies[3]!.authorization).toBeUndefined();
    expect(bodies[3]!.actor).toBeUndefined();
  });

  it('commits the same legacy owner to the same value within a trail, and apart from an OAuth subject of the same name', () => {
    const trail = createMcpAuditTrail({ reporter: new MemoryAuditSink(), serviceDid: SERVICE });
    expect(trail.legacyActor('acct-1')).toEqual(trail.legacyActor('acct-1'));
    expect((trail.legacyActor('acct-1') as { value: string }).value).not.toBe((trail.oauthActor('acct-1') as { value: string }).value);
  });
});

describe('principalOf', () => {
  it('names a KYA-OS caller by its DID, with its chain\'s root as the credential', () => {
    expect(principalOf({ authMethod: 'kyaos', scopes: ['a'], agentDid: AGENT_DID, level: 'L2', chain: [{ id: 'urn:uuid:root' }, {}] })).toEqual({
      authMethod: 'kyaos',
      id: AGENT_DID,
      verifiedAgent: true,
      scopes: ['a'],
      agentDid: AGENT_DID,
      credentialId: 'urn:uuid:root',
      level: 'L2',
    });
    expect(principalOf({ authMethod: 'kyaos', scopes: [], chain: [{}] })).toEqual({ authMethod: 'kyaos', id: 'kyaos:unknown', verifiedAgent: true, scopes: [] });
    expect(principalOf({ authMethod: 'legacy', scopes: [] })).toMatchObject({ id: 'legacy:', legacy: { principalId: '' } });
    expect(principalOf({ authMethod: 'none', scopes: [] })).toBeUndefined();
  });
});
