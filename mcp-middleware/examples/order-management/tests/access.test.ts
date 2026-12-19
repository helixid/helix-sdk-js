// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The three ways in beside KYA-OS: HelixID OAuth (and this service's /oauth/login), this service's own API keys,
// and the tools only verified agents may call — from the environment, and over real HTTP.
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { buildDIDDocument, generateKeyPair, kyaos } from '@helixid/sdk-js';
import { HELIX_AUTHORIZATION_PARAM, createHelixOAuthLogin, type AuthResult } from '@helixid/mcp-middleware';
import { ACCESS_VARIABLES, OAUTH_LOGIN_PATH, credentialsRequiredOptions, describeAccess, legacyFromSettings, readAccessSettings } from '../src/access-env.js';
import { createConsentLogin } from '../src/consent-login.js';
import { createOrderServer } from '../src/app.js';
import { TOOL_SCOPES, createOrderStore } from '../src/orders.js';

const TOOLS = Object.keys(TOOL_SCOPES);
const KEY = 'demo-legacy-key-0123456789';
const KEYS = JSON.stringify({ [KEY]: { principal: 'acme', scopes: ['orders:read', 'orders:admin'], label: 'Acme prod' } });

describe('readAccessSettings', () => {
  it('reads nothing when nothing is set', () => {
    expect(readAccessSettings({}, TOOLS)).toEqual({});
    expect(ACCESS_VARIABLES).toContain('HELIX_OAUTH_URL');
  });

  it('reads HelixID OAuth, its sign-in users and branding', () => {
    expect(readAccessSettings({ HELIX_OAUTH_URL: 'http://127.0.0.1:3680/', HELIX_OAUTH_LOGIN_USERS: 'ada:pw-a, bob:pw:b', HELIX_OAUTH_SERVICE_NAME: 'Orders' }, TOOLS)).toEqual({
      helixOAuth: { helixUrl: 'http://127.0.0.1:3680', users: new Map([['ada', 'pw-a'], ['bob', 'pw:b']]), serviceName: 'Orders' },
    });
    expect(readAccessSettings({ HELIX_OAUTH_URL: 'https://helix.example' }, TOOLS)).toEqual({ helixOAuth: { helixUrl: 'https://helix.example' } });
  });

  it('reads the keys as digests, and the tools only verified agents may call', () => {
    const settings = readAccessSettings({ LEGACY_API_KEYS: KEYS, LEGACY_API_KEY_HEADER: 'Authorization', CREDENTIALS_REQUIRED_TOOLS: 'refund_order', UPGRADE_MESSAGE: 'Use HelixID', UPGRADE_URL: 'https://orders.example/agents' }, TOOLS);
    expect(settings.legacy?.header).toBe('authorization');
    expect([...settings.legacy!.keys.keys()][0]).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify([...settings.legacy!.keys.entries()])).not.toContain(KEY);
    expect(settings.credentialsRequired).toEqual({ all: false, tools: ['refund_order'] });
    expect(settings.upgrade).toEqual({ message: 'Use HelixID', url: 'https://orders.example/agents' });
    expect(readAccessSettings({ CREDENTIALS_REQUIRED_TOOLS: '*' }, TOOLS).credentialsRequired).toEqual({ all: true });
    expect(readAccessSettings({ LEGACY_API_KEYS: KEYS }, TOOLS).legacy?.header).toBe('x-api-key');
  });

  it.each([
    [{ HELIX_OAUTH_URL: 'not a url' }, /HELIX_OAUTH_URL: not a url is not a URL/],
    [{ HELIX_OAUTH_URL: 'ftp://helix.example' }, /must be http/],
    [{ HELIX_OAUTH_LOGIN_USERS: 'ada:pw' }, /HELIX_OAUTH_LOGIN_USERS needs HELIX_OAUTH_URL/],
    [{ HELIX_OAUTH_SERVICE_NAME: 'Orders' }, /needs HELIX_OAUTH_URL/],
    [{ HELIX_OAUTH_URL: 'https://helix.example', HELIX_OAUTH_LOGIN_USERS: 'ada' }, /ada is not name:password/],
    [{ HELIX_OAUTH_URL: 'https://helix.example', HELIX_OAUTH_LOGIN_USERS: ' , ' }, /names no user/],
    [{ LEGACY_API_KEYS: '{' }, /not valid JSON/],
    [{ LEGACY_API_KEYS: '[]' }, /must be a JSON object/],
    [{ LEGACY_API_KEYS: '{}' }, /names no key/],
    [{ LEGACY_API_KEYS: JSON.stringify({ short: { principal: 'a' } }) }, /at least 16 characters/],
    [{ LEGACY_API_KEYS: JSON.stringify({ [KEY]: 'acme' }) }, /expected \{ principal/],
    [{ LEGACY_API_KEYS: JSON.stringify({ [KEY]: { principal: '' } }) }, /principal must be/],
    [{ LEGACY_API_KEYS: JSON.stringify({ [KEY]: { principal: 'a', scopes: 'orders:read' } }) }, /scopes must be a list/],
    [{ LEGACY_API_KEYS: JSON.stringify({ [KEY]: { principal: 'a', label: 1 } }) }, /label must be text/],
    [{ LEGACY_API_KEYS: JSON.stringify({ [KEY]: { principal: 'a', role: 'x' } }) }, /unknown key\(s\) role/],
    [{ LEGACY_API_KEYS: KEYS, LEGACY_API_KEY_HEADER: 'x api key' }, /not a header name/],
    [{ LEGACY_API_KEY_HEADER: 'x-api-key' }, /needs LEGACY_API_KEYS/],
    [{ CREDENTIALS_REQUIRED_TOOLS: 'refund_order,delete_everything' }, /no such tool delete_everything/],
    [{ UPGRADE_MESSAGE: 'x' }, /UPGRADE_MESSAGE needs CREDENTIALS_REQUIRED_TOOLS/],
    [{ CREDENTIALS_REQUIRED_TOOLS: '*', UPGRADE_URL: 'mailto:x@example.com' }, /UPGRADE_URL must be http/],
  ])('refuses %j', (env, message) => {
    expect(() => readAccessSettings(env, TOOLS)).toThrow(message);
  });

  it('builds the guard options: keys looked up by digest, marked tools merged into the per-tool settings', async () => {
    const settings = readAccessSettings({ LEGACY_API_KEYS: KEYS, CREDENTIALS_REQUIRED_TOOLS: 'refund_order', UPGRADE_MESSAGE: 'Use HelixID' }, TOOLS);
    const legacy = legacyFromSettings(settings.legacy!);
    expect(legacy.headers).toEqual(['x-api-key']);
    expect(await legacy.validate({ header: 'x-api-key', value: KEY })).toEqual({ principalId: 'acme', scopes: ['orders:read', 'orders:admin'], label: 'Acme prod' });
    expect(await legacy.validate({ header: 'x-api-key', value: `${KEY}x` })).toBeUndefined();
    expect(credentialsRequiredOptions({ lookup_order: { minimumLevel: 'L2' } }, settings)).toEqual({
      tools: { lookup_order: { minimumLevel: 'L2' }, refund_order: { credentialsRequired: true } },
      upgrade: { message: 'Use HelixID' },
    });
    expect(credentialsRequiredOptions(undefined, { credentialsRequired: { all: true } })).toEqual({ credentialsRequired: true });
    expect(credentialsRequiredOptions({ a: {} }, {})).toEqual({ tools: { a: {} } });
    expect(credentialsRequiredOptions(undefined, {})).toEqual({});
  });

  it('describes what is on', () => {
    expect(describeAccess({})).toEqual({
      helixOAuth: 'off (set HELIX_OAUTH_URL)',
      legacy: 'off (set LEGACY_API_KEYS)',
      credentialsRequired: 'off (set CREDENTIALS_REQUIRED_TOOLS)',
    });
    const on = readAccessSettings({ HELIX_OAUTH_URL: 'https://helix.example', HELIX_OAUTH_LOGIN_USERS: 'ada:pw', LEGACY_API_KEYS: KEYS, CREDENTIALS_REQUIRED_TOOLS: 'refund_order' }, TOOLS);
    expect(describeAccess(on)).toEqual({
      helixOAuth: `tokens from https://helix.example, sign-in at ${OAUTH_LOGIN_PATH} for 1 demo user`,
      legacy: '1 key in x-api-key',
      credentialsRequired: 'refund_order: verified agents only',
    });
    expect(describeAccess({ helixOAuth: { helixUrl: 'https://h' }, credentialsRequired: { all: true } })).toMatchObject({
      helixOAuth: 'tokens from https://h, no sign-in page (set HELIX_OAUTH_LOGIN_USERS)',
      credentialsRequired: 'every tool: verified agents only',
    });
  });
});

const servers: Server[] = [];
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))));
});
const listen = async (server: Server): Promise<string> => {
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};

describe('/oauth/login: this service signs its user in for HelixID OAuth', () => {
  const HELIX = 'http://127.0.0.1:3680';
  const SERVICE = 'did:web:orders.example';
  const keys = generateKeyPair();
  const signer = new kyaos.EnvSigner({ did: SERVICE, envVar: 'K', env: { K: keys.privateKey } });

  async function serve(): Promise<string> {
    const helixLogin = createHelixOAuthLogin({ helixUrl: HELIX, serviceDid: SERVICE, signer });
    const login = createConsentLogin({
      users: new Map([['ada', 'pw-a']]),
      start: async (authorizationId, username) => (await helixLogin.complete(authorizationId, username)).url,
      path: OAUTH_LOGIN_PATH,
      postPath: OAUTH_LOGIN_PATH,
      param: HELIX_AUTHORIZATION_PARAM,
      cookie: 'order_oauth_session',
      intro: 'Sign in to connect your app to your orders.',
    });
    expect(login.paths).toEqual([OAUTH_LOGIN_PATH]);
    return listen(createServer((req, res) => void login.handle(req, res).then((handled) => (handled ? undefined : res.writeHead(404).end()))));
  }

  it('shows the sign-in for the authorization Helix named, then sends the browser back to Helix with a signed assertion', async () => {
    const base = await serve();
    const form = await (await fetch(`${base}${OAUTH_LOGIN_PATH}?helix_authorization=az-1`)).text();
    expect(form).toContain('Sign in to connect your app to your orders.');
    expect(form).toContain(`action="${OAUTH_LOGIN_PATH}"`);
    expect(form).toContain('name="start" value="az-1"');

    const signedIn = await fetch(`${base}${OAUTH_LOGIN_PATH}`, {
      method: 'POST',
      redirect: 'manual',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ start: 'az-1', username: 'ada', password: 'pw-a' }).toString(),
    });
    expect(signedIn.status).toBe(303);
    expect(signedIn.headers.get('set-cookie')).toMatch(/^order_oauth_session=/);
    const target = new URL(signedIn.headers.get('location')!);
    expect(`${target.origin}${target.pathname}`).toBe(`${HELIX}/oauth/authorize/login`);
    const assertion = target.searchParams.get('assertion')!;
    const document = buildDIDDocument(SERVICE, keys.publicKey);
    const { payload } = await kyaos.verifyJwsByKid(assertion, async (did: string) => (did === SERVICE ? document : null) as never, { expectedDid: SERVICE });
    expect(payload).toMatchObject({ iss: SERVICE, aud: `${HELIX}/oauth/authorize/login`, authorizationId: 'az-1', serviceUserId: 'ada' });

    // Signed in already: the next authorization goes straight back to Helix.
    const again = await fetch(`${base}${OAUTH_LOGIN_PATH}?helix_authorization=az-2`, { redirect: 'manual', headers: { cookie: signedIn.headers.get('set-cookie')!.split(';')[0]! } });
    expect(again.status).toBe(303);
    expect(again.headers.get('location')).toContain(`${HELIX}/oauth/authorize/login?assertion=`);
  });

  it('refuses a wrong password, and a link that names no authorization', async () => {
    const base = await serve();
    const post = (fields: Record<string, string>): Promise<Response> =>
      fetch(`${base}${OAUTH_LOGIN_PATH}`, { method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() });
    expect((await post({ start: 'az-1', username: 'ada', password: 'nope' })).status).toBe(401);
    expect((await post({ start: '', username: 'ada', password: 'pw-a' })).status).toBe(410);
  });
});

describe('the order server with every way in', () => {
  const HELIX = 'https://helix.example';
  const AGENT_DID = 'did:web:helix.example:agents:a1';
  /** Stands in for both authorization servers: `helix` acts for a Helix-held agent, `third` does not. */
  const validateOAuthToken = async (token: string): Promise<AuthResult> =>
    token === 'helix'
      ? { sub: 'sha256:u', scopes: ['orders:read', 'orders:admin'], authMethod: 'helix-oauth', actor: AGENT_DID, issuer: HELIX }
      : { sub: 'user-3', scopes: ['orders:read', 'orders:admin'] };

  async function serve(): Promise<string> {
    const settings = readAccessSettings({ LEGACY_API_KEYS: KEYS, CREDENTIALS_REQUIRED_TOOLS: 'refund_order', UPGRADE_MESSAGE: 'Refunds need a HelixID agent' }, TOOLS);
    return listen(
      createOrderServer({
        resource: 'http://localhost/mcp',
        authorizationServers: [HELIX],
        store: createOrderStore(),
        auth: { validateOAuthToken, legacy: legacyFromSettings(settings.legacy!), ...credentialsRequiredOptions(undefined, settings) },
      }),
    );
  }

  const call = async (base: string, name: string, headers: Record<string, string>): Promise<{ status: number; challenge: string | null; body: Record<string, unknown> }> => {
    const res = await fetch(`${base}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: { orderId: 'ORD-1001', reason: 'damaged' } } }),
    });
    return { status: res.status, challenge: res.headers.get('www-authenticate'), body: (await res.json()) as Record<string, unknown> };
  };

  it('lets the legacy key look an order up, and sends it to HelixID for a refund', async () => {
    const base = await serve();
    expect((await call(base, 'lookup_order', { 'x-api-key': KEY })).status).toBe(200);
    const refused = await call(base, 'refund_order', { 'x-api-key': KEY });
    expect(refused.status).toBe(401);
    expect(refused.challenge).toContain('error="insufficient_user_authentication"');
    expect(refused.body).toMatchObject({ error: 'insufficient_user_authentication', upgrade: { message: 'Refunds need a HelixID agent', authorization_servers: [HELIX] } });
    expect((await call(base, 'lookup_order', { 'x-api-key': 'not-a-key-at-all-0000' })).status).toBe(401);
  });

  it('refunds for a HelixID OAuth agent, not for a third-party token', async () => {
    const base = await serve();
    expect((await call(base, 'refund_order', { authorization: 'Bearer helix' })).status).toBe(200);
    expect((await call(base, 'refund_order', { authorization: 'Bearer third' })).status).toBe(401);
  });
});
