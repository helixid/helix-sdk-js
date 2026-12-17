// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

import { afterEach, describe, expect, it, vi } from 'vitest';
import { EnvSigner, HelixCustodialSigner, generateKeyPair, kyaos } from '@helixid/sdk-js';
import { publicKeyToMultibase } from '../src/core/keys.js';
import {
  DEFAULT_CONNECT_API_URL,
  connectorId,
  connectorName,
  describeRefusal,
  parseTimeoutSeconds,
  runConnect,
  runConnectionsDisconnect,
  runConnectionsList,
  signerFromEnv,
  parseWith,
  type GitHubFetch,
} from '../src/commands/connect.js';

const keys = generateKeyPair();
const DID = `did:key:${publicKeyToMultibase(keys.publicKey)}`;
const signer = new EnvSigner({ did: DID, envVar: 'K', env: { K: keys.privateKey } });
const HELIX = 'https://api.helix.test';
const TOKEN = 'ghs_secret_token_value';
const LINK = `${HELIX}/v1/connections/conn_1/consent?t=page`;

const connection = (overrides: Partial<kyaos.connections.Connection> = {}): kyaos.connections.Connection => ({
  id: 'conn_1',
  agentDid: DID,
  connector: 'github-app',
  label: 'default',
  appUserId: 'u_42',
  userRef: 'u_42',
  status: 'active',
  scopes: ['repo:read:acme/api'],
  account: { id: '583231', login: 'octocat' },
  grant: { id: 'urn:uuid:grant-1', userDid: 'did:key:z1', validUntil: null },
  createdAt: '2026-12-14T10:00:00.000Z',
  activatedAt: '2026-12-14T10:01:00.000Z',
  revokedAt: null,
  lastUsedAt: null,
  ...overrides,
});

interface Reply {
  status?: number;
  body?: unknown;
}

/** A Helix stand-in answering from a queue, recording what was asked. */
function helix(replies: Reply[]) {
  const calls: Array<{ url: string; method: string; headers: Record<string, string>; body?: string }> = [];
  const fetch: kyaos.connections.ConnectionsFetch = async (url, init) => {
    calls.push({ url, ...init });
    const reply = replies.shift() ?? { status: 500, body: {} };
    const status = reply.status ?? 200;
    return { ok: status < 300, status, json: async () => reply.body };
  };
  return { calls, fetch };
}

const claims = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString()) as Record<string, unknown>;

function github(status = 200, body: unknown = { full_name: 'acme/api' }) {
  const seen: Array<{ url: string; headers: Record<string, string> }> = [];
  const fetch: GitHubFetch = async (url, init) => {
    seen.push({ url, headers: init.headers });
    return { ok: status < 300, status, json: async () => body };
  };
  return { seen, fetch };
}

function run(replies: Reply[], gh = github()) {
  const lines: string[] = [];
  const stand = helix(replies);
  const deps = { signer, fetch: stand.fetch, githubFetch: gh.fetch, sleep: async () => undefined, log: (line: string) => void lines.push(line), env: { HELIX_API_URL: HELIX } };
  return { lines, stand, gh, deps };
}

afterEach(() => vi.restoreAllMocks());

describe('helix connect', () => {
  it('prints the link, waits, gets a token and makes one GitHub call with it, never printing it', async () => {
    const { lines, stand, gh, deps } = run([
      { status: 201, body: { outcome: 'link_created', connection: connection({ status: 'pending', account: null }), authorizationUrl: LINK, expiresAt: '2026-12-14T10:10:00.000Z' } },
      { body: connection({ status: 'pending', account: null }) },
      { body: connection() },
      { body: { access_token: TOKEN, scope: 'repo:read:acme/api', expires_in: 3600 } },
    ]);
    const result = await runConnect({ connector: 'github', repo: 'acme/api', access: 'read', appUserId: 'u_42' }, deps);
    expect(result).toMatchObject({ outcome: 'link_created', connection: { id: 'conn_1' }, github: { status: 200, repository: 'acme/api' } });
    expect(lines[0]).toBe('Ask the user to open this link to let this agent read acme/api (it expires at 2026-12-14T10:10:00.000Z):');
    expect(lines[1]).toBe(`  ${LINK}`);
    expect(lines).toContain('Connected: octocat.');
    expect(lines.at(-1)).toMatch(/The connection works: GitHub answered for acme\/api with a read-only token Helix minted for octocat \(repo:read:acme\/api\)/);
    expect(lines.join('\n')).not.toContain(TOKEN);

    const connect = claims(JSON.parse(stand.calls[0]!.body!).request as string);
    expect(connect).toMatchObject({ connector: 'github-app', scopes: ['repo:read:acme/api'], appUserId: 'u_42', aud: `${HELIX}/v1/connections` });
    const form = Object.fromEntries(new URLSearchParams(stand.calls[3]!.body));
    expect(form['scope']).toBe('repo:read:acme/api');
    expect(claims(form['subject_token']!)).toMatchObject({ connection: 'conn_1' });
    expect(gh.seen).toEqual([{ url: 'https://api.github.com/repos/acme/api', headers: expect.objectContaining({ authorization: `Bearer ${TOKEN}`, 'user-agent': 'helix-cli' }) }]);
  });

  it('says "already connected" and asks the user for nothing when the connection covers it', async () => {
    const { lines, stand, deps } = run([
      { body: { outcome: 'already_connected', connection: connection({ scopes: ['repo:write:acme/api'] }) } },
      { body: { access_token: TOKEN, scope: 'repo:write:acme/api' } },
    ]);
    const result = await runConnect({ connector: 'github-app', repo: 'acme/api', access: 'write', appUserId: 'u_42', label: 'work', returnUrl: 'https://app.example/back' }, deps);
    expect(result.outcome).toBe('already_connected');
    expect(lines[0]).toBe('Already connected: u_42 already lets this agent read and write acme/api. No link needed.');
    expect(lines.some((line) => line.includes('Connected:'))).toBe(false);
    expect(stand.calls.map((call) => call.url)).toEqual([`${HELIX}/v1/connections`, `${HELIX}/v1/token`]);
    expect(claims(JSON.parse(stand.calls[0]!.body!).request as string)).toMatchObject({ label: 'work', returnUrl: 'https://app.example/back', scopes: ['repo:write:acme/api'] });
  });

  it('asks for write but checks with a read-only token: its one GET needs no more', async () => {
    const { lines, stand, deps } = run([
      { body: { outcome: 'already_connected', connection: connection({ scopes: ['repo:write:acme/api'] }) } },
      { body: { access_token: TOKEN, scope: 'repo:read:acme/api' } },
    ]);
    await runConnect({ connector: 'github', repo: 'acme/api', access: 'write', appUserId: 'u_42' }, deps);
    expect(claims(JSON.parse(stand.calls[0]!.body!).request as string)).toMatchObject({ scopes: ['repo:write:acme/api'] });
    expect(Object.fromEntries(new URLSearchParams(stand.calls[1]!.body))['scope']).toBe('repo:read:acme/api');
    expect(lines.at(-1)).toContain('with a read-only token Helix minted for octocat (repo:read:acme/api)');
  });

  it('refuses a timeout that is not a whole number of seconds above 0, before asking Helix anything', async () => {
    expect(parseTimeoutSeconds('30')).toBe(30);
    expect(parseTimeoutSeconds(' 600 ')).toBe(600);
    for (const bad of ['abc', '', '0', '-5', '1.5', '1e3', '30s', '99999999999999999999']) {
      expect(() => parseTimeoutSeconds(bad)).toThrow(`--timeout is a whole number of seconds above 0, not "${bad}"`);
    }
    const { stand, deps } = run([]);
    for (const bad of [Number.NaN, 0, -1, 1.5, Number.POSITIVE_INFINITY]) {
      await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u', timeout: bad }, deps)).rejects.toThrow('--timeout is a whole number of seconds above 0');
    }
    expect(stand.calls).toHaveLength(0);
  });

  it('says when the link is the one from before, and names the account by id when GitHub gave no login', async () => {
    const { lines, deps } = run(
      [
        { body: { outcome: 'link_reused', connection: connection({ status: 'pending' }), authorizationUrl: LINK, expiresAt: 'soon' } },
        { body: connection({ account: { id: '7', login: null } }) },
        { body: { access_token: TOKEN } },
      ],
      github(200, 'not an object'),
    );
    const result = await runConnect({ connector: 'GitHub', repo: 'acme/api', appUserId: 'u_42' }, deps);
    expect(lines[0]).toBe('The link from before is still waiting to let this agent read acme/api (it expires at soon):');
    expect(lines).toContain('Connected: 7.');
    expect(result.github.repository).toBe('acme/api');
  });

  it("prints Helix's exact refusal with its fix link", async () => {
    const fixUrl = 'https://app.helixid.dev/agents/did%3Akey%3Az/connectors?connector=github-app';
    const { deps } = run([{ status: 403, body: { error: { code: 'capability_missing', message: 'The agent needs github:repo:write', fixUrl } } }]);
    const error = await runConnect({ connector: 'github', repo: 'acme/api', access: 'write', appUserId: 'u_42' }, deps).catch((caught: unknown) => caught as Error);
    expect(error.message).toBe(`Helix refused: The agent needs github:repo:write (capability_missing)\nFix it here: ${fixUrl}`);
    expect(error.cause).toBeInstanceOf(kyaos.connections.ConnectionFlowError);
  });

  it('a declined link and a token refusal are reported, the token never', async () => {
    const declined = run([{ status: 201, body: { outcome: 'link_created', connection: connection({ status: 'pending' }), authorizationUrl: LINK, expiresAt: 'x' } }, { body: connection({ status: 'denied' }) }]);
    await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, declined.deps)).rejects.toThrow('Helix refused: The connection is denied (denied)');

    const revoked = run([
      { body: { outcome: 'already_connected', connection: connection() } },
      { status: 403, body: { error: 'connection_inactive', error_description: 'The connection is revoked', error_uri: 'https://app.helixid.dev/connections?tab=linked-accounts' } },
    ]);
    await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, revoked.deps)).rejects.toThrow(
      'Helix refused: The connection is revoked (connection_inactive)\nFix it here: https://app.helixid.dev/connections?tab=linked-accounts',
    );
  });

  it("reports GitHub's refusal without the token", async () => {
    const replies = (): Reply[] => [{ body: { outcome: 'already_connected', connection: connection() } }, { body: { access_token: TOKEN } }];
    const notFound = run(replies(), github(404, { message: 'Not Found' }));
    const error = await runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, notFound.deps).catch((caught: unknown) => caught as Error);
    expect(error.message).toBe('GitHub refused the token for acme/api: HTTP 404 Not Found');
    expect(error.message).not.toContain(TOKEN);
    const bare = run(replies(), github(401, undefined));
    await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, bare.deps)).rejects.toThrow(/^GitHub refused the token for acme\/api: HTTP 401$/);
  });

  it('copes with a GitHub answer that is not JSON, and does not call a signing failure a Helix refusal', async () => {
    const replies = (): Reply[] => [{ body: { outcome: 'already_connected', connection: connection() } }, { body: { access_token: TOKEN } }];
    const notJson: GitHubFetch = async () => ({ ok: true, status: 200, json: async () => Promise.reject(new SyntaxError('html')) });
    expect((await runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, { ...run(replies()).deps, githubFetch: notJson })).github.repository).toBe('acme/api');
    const failing: GitHubFetch = async () => ({ ok: false, status: 502, json: async () => Promise.reject(new SyntaxError('html')) });
    await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, { ...run(replies()).deps, githubFetch: failing })).rejects.toThrow(/^GitHub refused the token for acme\/api: HTTP 502$/);
    const broken = { did: DID, kid: 'key-1', sign: async () => Promise.reject(new TypeError('no key')) } as unknown as typeof signer;
    await expect(runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, { ...run([]).deps, signer: broken })).rejects.toThrow(/^The agent's request could not be signed: no key$/);
  });

  it('refuses what it cannot check before asking Helix anything', async () => {
    const { stand, deps } = run([]);
    await expect(runConnect({ connector: 'slack', repo: 'acme/api', appUserId: 'u' }, deps)).rejects.toThrow('helix connect checks GitHub only: use "helix connect github", not "slack"');
    await expect(runConnect({ connector: 'github', repo: 'acme/api', access: 'admin', appUserId: 'u' }, deps)).rejects.toThrow('--access is read or write, not "admin"');
    await expect(runConnect({ connector: 'github', repo: 'not-a-repo', appUserId: 'u' }, deps)).rejects.toThrow('Not an owner/repo name: not-a-repo');
    expect(stand.calls).toHaveLength(0);
  });

  it('--with adds pull requests, issues, CI results and workflow files to what it asks for; the check stays one read-only GET', async () => {
    const { lines, stand, gh, deps } = run([
      { status: 201, body: { outcome: 'link_created', connection: connection({ status: 'pending' }), authorizationUrl: LINK, expiresAt: 'x' } },
      { body: connection() },
      { body: { access_token: TOKEN, scope: 'repo:read:acme/api' } },
    ]);
    await runConnect({ connector: 'github', repo: 'acme/api', access: 'write', with: 'pulls, Checks,workflows', appUserId: 'u_42' }, deps);
    expect(claims(JSON.parse(stand.calls[0]!.body!).request as string)).toMatchObject({
      scopes: ['repo:write:acme/api', 'pulls:write:acme/api', 'checks:read:acme/api', 'workflows:write:acme/api'],
    });
    expect(lines[0]).toBe('Ask the user to open this link to let this agent read and write acme/api and open pull requests, see CI results, change workflow files there (it expires at x):');
    expect(Object.fromEntries(new URLSearchParams(stand.calls[2]!.body))['scope']).toBe('repo:read:acme/api');
    expect(gh.seen).toHaveLength(1);
    expect(lines.join('\n')).not.toContain(TOKEN);
  });

  it('--with: issues is issues write; names are case-insensitive and repeats dropped; the rest is refused before anything is sent', async () => {
    expect(parseWith(undefined, 'read')).toEqual([]);
    expect(parseWith('issues', 'read')).toEqual([{ kind: 'issues', level: 'write', words: 'work on issues' }]);
    expect(parseWith(' Issues:Read , PULLS,pulls', 'read').map((extra) => `${extra.kind}:${extra.level}`)).toEqual(['issues:read', 'pulls:write']);
    expect(parseWith('workflows', 'write')).toEqual([{ kind: 'workflows', level: 'write', words: 'change workflow files' }]);
    const takes = '--with takes pulls, issues, issues:read, checks, workflows (comma-separated), not';
    expect(() => parseWith('', 'read')).toThrow(`${takes} ""`);
    expect(() => parseWith(' , ', 'write')).toThrow(`${takes} " , "`);
    expect(() => parseWith('issues:write', 'write')).toThrow(`${takes} "issues:write"`);
    expect(() => parseWith('constructor', 'write')).toThrow(`${takes} "constructor"`);
    expect(() => parseWith('issues,issues:read', 'write')).toThrow('--with takes issues (read and write) or issues:read, not both');

    const { stand, deps } = run([]);
    await expect(runConnect({ connector: 'github', repo: 'acme/api', with: 'workflows', appUserId: 'u' }, deps)).rejects.toThrow(
      '--with workflows needs --access write: workflow files are pushed as code',
    );
    await expect(runConnect({ connector: 'github', repo: 'acme/api', access: 'write', with: 'pulls,Actions', appUserId: 'u' }, deps)).rejects.toThrow(`${takes} "actions"`);
    expect(stand.calls).toHaveLength(0);
  });

  it('says when the new link replaces a connection that does not cover what was asked', async () => {
    const { lines, stand, deps } = run([
      {
        status: 201,
        body: { outcome: 'link_created', connection: connection({ id: 'conn_2', status: 'pending' }), authorizationUrl: LINK, expiresAt: 'x', missingScopes: ['pulls:write:acme/api'], replaces: 'conn_1' },
      },
      { body: connection({ id: 'conn_2' }) },
      { body: { access_token: TOKEN } },
      { status: 200, body: { outcome: 'link_reused', connection: connection({ id: 'conn_2', status: 'pending' }), authorizationUrl: LINK, expiresAt: 'x', replaces: 'conn_1' } },
      { body: connection({ id: 'conn_2' }) },
      { body: { access_token: TOKEN } },
    ]);
    await runConnect({ connector: 'github', repo: 'acme/api', access: 'write', with: 'pulls', appUserId: 'u_42' }, deps);
    expect(lines[0]).toBe('Your current connection does not cover: open and update pull requests in acme/api; approve the new link (it replaces the old connection)');
    expect(lines[1]).toMatch(/^Ask the user to open this link/);
    expect(stand.calls[1]!.url).toBe(`${HELIX}/v1/connections/conn_2`);
    lines.length = 0;
    await runConnect({ connector: 'github', repo: 'acme/api', access: 'write', with: 'pulls', appUserId: 'u_42' }, deps);
    expect(lines[0]).toBe('Your current connection does not cover: ; approve the new link (it replaces the old connection)');
  });

  it("prints the GitHub App's missing permission with the page where the account owner accepts it", async () => {
    const fixUrl = 'https://github.com/settings/installations/42';
    const { deps } = run([
      { body: { outcome: 'already_connected', connection: connection() } },
      { status: 403, body: { error: 'upstream_permission_missing', error_description: 'The HelixID GitHub App on octocat has not been given pull_requests yet', error_uri: fixUrl } },
    ]);
    await expect(runConnect({ connector: 'github', repo: 'acme/api', access: 'write', with: 'pulls', appUserId: 'u_42' }, deps)).rejects.toThrow(
      `Helix refused: The HelixID GitHub App on octocat has not been given pull_requests yet (upstream_permission_missing)\nFix it here: ${fixUrl}`,
    );
  });

  it('uses the global fetch for GitHub and console.log by default, and the hosted API when nothing names one', async () => {
    const stand = helix([{ body: { outcome: 'already_connected', connection: connection() } }, { body: { access_token: TOKEN } }]);
    const printed: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => void printed.push(line));
    const fetched = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ full_name: 'acme/api' }), { status: 200 }));
    await runConnect({ connector: 'github', repo: 'acme/api', appUserId: 'u_42' }, { signer, fetch: stand.fetch, env: {} });
    expect(stand.calls[0]!.url).toBe(`${DEFAULT_CONNECT_API_URL}/v1/connections`);
    expect(fetched).toHaveBeenCalledWith('https://api.github.com/repos/acme/api', expect.anything());
    expect(printed.join('\n')).toContain('Already connected');
    expect(printed.join('\n')).not.toContain(TOKEN);
  });
});

describe('helix connections', () => {
  it('list prints each connection, or that there are none', async () => {
    const { lines, stand, deps } = run([
      { body: { connections: [connection(), connection({ id: 'conn_2', connector: 'slack', status: 'pending', account: null, scopes: ['chat:write'] })] } },
      { body: { connections: [] } },
    ]);
    expect(await runConnectionsList({ appUserId: 'u_42' }, deps)).toHaveLength(2);
    expect(lines).toEqual(['conn_1  GitHub  default  octocat  active  repo:read:acme/api', 'conn_2  slack  default  (not signed in yet)  pending  chat:write']);
    expect(await runConnectionsList({ appUserId: 'u_42', connector: 'github', apiUrl: 'https://other.helix.test' }, deps)).toEqual([]);
    expect(lines.at(-1)).toBe('No connections for u_42.');
    expect(stand.calls[1]!.url).toBe('https://other.helix.test/v1/connections');
    expect(claims(stand.calls[1]!.headers['x-helix-request']!)).toMatchObject({ appUserId: 'u_42', connector: 'github-app' });
    expect(claims(stand.calls[0]!.headers['x-helix-request']!)).not.toHaveProperty('connector');
  });

  it('disconnect by connector and user, or by id; refusals carry the fix link', async () => {
    const { lines, stand, deps } = run([
      { body: { connection: connection({ status: 'revoked' }), connections: [connection({ status: 'revoked' }), connection({ id: 'conn_0', status: 'revoked', account: null })], upstreamRevoked: true } },
      { body: { connection: connection({ status: 'revoked', account: { id: '9', login: null } }), upstreamRevoked: false } },
      { status: 404, body: { error: { code: 'connection_not_found', message: 'No active connection matches' } } },
    ]);
    await runConnectionsDisconnect({ appUserId: 'u_42', connector: 'github', label: 'work' }, deps);
    expect(lines.splice(0)).toEqual(['Disconnected conn_1 (GitHub, octocat).', 'Disconnected conn_0 (GitHub, no account).', 'The upstream tokens were revoked too.']);
    expect(claims(stand.calls[0]!.headers['x-helix-request']!)).toMatchObject({ connector: 'github-app', appUserId: 'u_42', label: 'work' });
    await runConnectionsDisconnect({ connection: 'conn_1' }, deps);
    expect(lines.splice(0)).toEqual(['Disconnected conn_1 (GitHub, 9).', 'The upstream did not confirm it revoked its tokens.']);
    expect(stand.calls[1]).toMatchObject({ method: 'DELETE', url: `${HELIX}/v1/connections/conn_1` });
    await expect(runConnectionsDisconnect({ appUserId: 'u_42', connector: 'github' }, deps)).rejects.toThrow('Helix refused: No active connection matches (connection_not_found)');
    await expect(runConnectionsDisconnect({ appUserId: 'u_42' }, deps)).rejects.toThrow('Name what to disconnect: --connection <id>, or --app-user-id with --connector');
  });
});

describe('the agent from the environment', () => {
  it('needs the DID, and a key: Helix-held (HELIX_API_KEY) or its own (HELIX_SIGNING_KEY)', async () => {
    await expect(signerFromEnv({})).rejects.toThrow("Set HELIX_AGENT_DID to the agent's DID (from the console)");
    await expect(signerFromEnv({ HELIX_AGENT_DID: DID })).rejects.toThrow(/Set HELIX_API_KEY/);
    expect(await signerFromEnv({ HELIX_AGENT_DID: 'did:web:helix.test:agents:a', HELIX_API_KEY: 'hx_key' })).toBeInstanceOf(HelixCustodialSigner);
    const own = await signerFromEnv({ HELIX_AGENT_DID: DID, HELIX_SIGNING_KEY: keys.privateKey });
    expect(own.did).toBe(DID);
  });

  it('reads the agent from process.env when the command is given no signer', async () => {
    const stand = helix([{ body: { connections: [] } }]);
    vi.stubEnv('HELIX_AGENT_DID', 'did:web:helix.test:agents:a');
    vi.stubEnv('HELIX_API_KEY', '');
    vi.stubEnv('HELIX_SIGNING_KEY', '');
    try {
      await expect(runConnectionsList({ appUserId: 'u' }, { fetch: stand.fetch, log: () => undefined })).rejects.toThrow(/Set HELIX_API_KEY/);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('names connectors and describes refusals', () => {
    expect(connectorId(' GitHub ')).toBe('github-app');
    expect(connectorId('slack')).toBe('slack');
    expect(connectorName('github-app')).toBe('GitHub');
    expect(connectorName('slack')).toBe('slack');
    expect(describeRefusal(new Error('plain'))).toBe('plain');
    expect(describeRefusal('text')).toBe('text');
    expect(describeRefusal(new kyaos.connections.ConnectionFlowError('connection_timeout', 'slow', 408))).toBe('Helix refused: slow (connection_timeout)');
  });
});
