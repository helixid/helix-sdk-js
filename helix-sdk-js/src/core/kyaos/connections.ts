// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * S3 flow 1, agent side: link a user's upstream account (GitHub first) through
 * Helix, then get that user's upstream token whenever the agent needs it.
 *
 * ```ts
 * const connections = kyaos.connections.createConnectionsClient({ helixUrl, signer });
 * const scope = kyaos.connections.repoScope('read', 'acme/api');
 * const started = await connections.connect({ connector: 'github-app', scopes: [scope], appUserId: 'u_42' });
 * if (started.outcome !== 'already_connected') {
 *   // link_created or link_reused: show started.authorizationUrl to the user;
 *   // they approve on Helix, then sign in at GitHub
 * }
 * await connections.waitUntilActive(started);
 * const { accessToken } = await connections.getToken({ connection: started.connection.id }, { scope: [scope] });
 * // git clone with env: { ...process.env, ...kyaos.connections.gitEnv(accessToken) }
 * // later, when the user asks: what is linked, and unlink it
 * await connections.list('u_42');
 * await connections.disconnect({ connector: 'github-app', appUserId: 'u_42' });
 * ```
 *
 * `appUserId` is the app's own id for the person: Helix creates no account
 * for them, it only remembers which upstream account they linked. Its
 * earlier name, `userRef`, still works.
 *
 * `tools(client, { appUserId })` gives chat tools for the agent's LLM
 * (`list_connections`, `disconnect_connection`, `request_connection`), so a
 * user can say "connect my GitHub" or "disconnect my GitHub" without the
 * developer writing that path.
 * Nothing in here is connector-specific: every connector Helix runs works the same way.
 *
 * GitHub is the `github-app` connector (Helix's GitHub App; per-repository
 * scopes from `repoScope('read' | 'write', 'owner/repo')`, and every token
 * GitHub narrows to the asked repositories and access).
 *
 * Every call is a request the agent signs with its DID key (a compact EdDSA
 * JWS with a typ per kind, the route's URL as audience and a single-use jti),
 * the same shape as the consent and revocation requests. The token call is an
 * RFC 8693 token exchange whose subject token is that signed request. The
 * agent never holds Helix's client secret, and it never stores the user's
 * upstream token: ask again for each use.
 *
 * Self-custody invariant (rule 7): every request carries a JWS, never key
 * material; signing goes through the Signer.
 */

import { CustodyApiError } from '../custody/client.js';
import { HelixError } from '../HelixError.js';
import { signJws } from './jws.js';
import type { Signer } from './signer.js';

export const CONNECTION_REQUEST_TYP = 'helix-connection-request+jwt';
export const CONNECTION_READ_TYP = 'helix-connection-read+jwt';
export const CONNECTION_REVOCATION_TYP = 'helix-connection-revocation+jwt';
export const TOKEN_EXCHANGE_TYP = 'helix-token-exchange+jwt';
export const TOKEN_EXCHANGE_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';
export const SIGNED_REQUEST_TOKEN_TYPE = 'urn:helixid:params:oauth:token-type:signed-request';
export const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
/** Header carrying the signed request on reads and revocations. */
export const SIGNED_REQUEST_HEADER = 'x-helix-request';

/** The `resource` each built-in connector's tokens are for. GitHub is `github-app` (Helix's GitHub App). */
export const CONNECTOR_RESOURCES: Readonly<Record<string, string>> = { 'github-app': 'https://api.github.com' };

/**
 * A `github-app` scope: one repository, read (clone, fetch) or write (also
 * push). Helix mints each token from its GitHub App narrowed to exactly the
 * repositories and access asked, so GitHub itself refuses anything else.
 */
export function repoScope(access: 'read' | 'write', repository: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,38}\/[A-Za-z0-9._-]{1,100}$/.test(repository)) {
    throw new ConnectionFlowError(ConnectionReasons.REFUSED, `Not an owner/repo name: ${repository}`, 400, 'invalid_scope');
  }
  return `repo:${access}:${repository}`;
}

/** The git config key `gitEnv` sets: an extra HTTP header for https://github.com only. */
export const GIT_EXTRAHEADER_KEY = 'http.https://github.com/.extraheader';

/**
 * The environment for one `git` or `gh` command with a GitHub token from
 * `getToken`. Merge it over your own (`{ ...process.env, ...gitEnv(token) }`)
 * and pass it to the command:
 *
 * - `git`: the token goes in a per-command HTTP header for https://github.com
 *   (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0`), never in
 *   the remote URL or `.git/config`, so nothing is left on disk;
 *   `GIT_TERMINAL_PROMPT=0` makes a refused token fail instead of prompting.
 * - `gh`: `GH_TOKEN`.
 *
 * One `getToken` per action: the token is short-lived, so don't keep it.
 *
 * It sets `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_0` and `GIT_CONFIG_VALUE_0`, so
 * merged over an environment that already passes git config through those
 * variables, it replaces them.
 */
export function gitEnv(token: string): Record<string, string> {
  if (typeof token !== 'string' || token.length === 0 || /\s/.test(token)) {
    throw new TypeError('gitEnv needs the access token from getToken: a non-empty string with no spaces or line breaks');
  }
  const basic = Buffer.from(`x-access-token:${token}`, 'utf8').toString('base64');
  return {
    GIT_CONFIG_COUNT: '1',
    GIT_CONFIG_KEY_0: GIT_EXTRAHEADER_KEY,
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`,
    GIT_TERMINAL_PROMPT: '0',
    GH_TOKEN: token,
  };
}

export type ConnectionStatus = 'pending' | 'authorizing' | 'active' | 'denied' | 'expired' | 'revoked';

export interface Connection {
  id: string;
  agentDid: string;
  connector: string;
  label: string;
  /** Your app's own id for the person, as the agent connected them. */
  appUserId: string;
  /** @deprecated The same as `appUserId` (its earlier name). */
  userRef: string;
  status: ConnectionStatus;
  scopes: string[];
  account: { id: string; login: string | null } | null;
  /** The grant VC the user's consent produced (a root delegation signed by the user's did:key). */
  grant: { id: string; userDid: string | null; validUntil: string | null } | null;
  createdAt: string;
  activatedAt: string | null;
  revokedAt: string | null;
  lastUsedAt: string | null;
}

/**
 * Who the user is: `appUserId`, your app's own id for the person. Helix
 * doesn't create an account for them, it only remembers which upstream
 * account they linked. `userRef` is its earlier name and still works; given
 * both, they must be the same.
 */
export type AppUser =
  | { appUserId: string; /** @deprecated Use `appUserId`. */ userRef?: string | undefined }
  | { /** @deprecated Use `appUserId`. */ userRef: string; appUserId?: string | undefined };

export type ConnectInput = {
  /** Connector id: `github-app` for GitHub. */
  connector: string;
  scopes: readonly string[];
  /** Tells apart several accounts of one user at one connector; default `default`. */
  label?: string | undefined;
  /**
   * Where Helix sends the user after they approve or decline, with
   * `?connection=<id>&status=active|denied`. It must be one of the agent's
   * allowed return URLs (set in the console on the agent's page). Confirm
   * with `status()`: don't trust the query string. Without one, poll with
   * `waitUntilActive`.
   */
  returnUrl?: string | undefined;
} & AppUser;

/** What `connect` did: made a new link, handed back the still-valid one for the same request, or found the user already connected. */
export type ConnectOutcome = 'link_created' | 'link_reused' | 'already_connected';

export const ConnectOutcomes = {
  LINK_CREATED: 'link_created',
  LINK_REUSED: 'link_reused',
  ALREADY_CONNECTED: 'already_connected',
} as const satisfies Record<string, ConnectOutcome>;

/** A link for the user: new (`link_created`), or the one still waiting for the same request (`link_reused`, the same URL). */
export interface ConnectLink {
  outcome: 'link_created' | 'link_reused';
  connection: Connection;
  /** Show this to the user: the Helix consent page, then the upstream's own sign-in. */
  authorizationUrl: string;
  /** When the link stops working (10 minutes after it was made). */
  expiresAt: string;
}

/** An active connection already covers everything asked: no link, nothing for the user to do. */
export interface AlreadyConnected {
  outcome: 'already_connected';
  connection: Connection;
  authorizationUrl?: undefined;
  expiresAt?: undefined;
}

export type ConnectResult = ConnectLink | AlreadyConnected;

/** A connection by id, or the user's connection at a connector (`appUserId`, plus `label` when they linked several accounts there). */
export type TokenTarget = { connection: string } | ({ connector: string; label?: string | undefined } & AppUser);

export interface TokenOptions {
  /**
   * The API the token is for. Given, it is signed into the request and sent,
   * and Helix refuses it unless it is exactly the connection's connector's.
   * Left out with a `{ connector, appUserId }` target, the connector's entry
   * in `CONNECTOR_RESOURCES` is used (`https://api.github.com` for
   * `github-app`); a connector not listed there throws
   * `connection_resource_required`. Left out with a `{ connection }` target,
   * none is sent and Helix uses the connection's connector's own.
   */
  resource?: string;
  /**
   * The scopes the token is for: some or all of the connection's, e.g.
   * `[repoScope('read', 'acme/api')]`. Required: a token always names its
   * scope, and Helix refuses a request without one. Left out or empty,
   * `getToken` throws `scope_required` before anything is sent.
   */
  scope: readonly string[];
  /** The grant VC id the agent acts under (`connection.grant.id`); Helix refuses the exchange if it is not the connection's. */
  grant?: string;
}

export interface UpstreamToken {
  accessToken: string;
  tokenType: 'Bearer';
  /** Seconds until it expires, when the upstream says. */
  expiresIn: number | null;
  scopes: string[];
}

export type ConnectionsFetch = (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

export interface ConnectionsClientOptions {
  /** Helix API base URL, e.g. `https://api.helixid.dev`. */
  helixUrl: string;
  signer: Signer;
  fetch?: ConnectionsFetch;
  clock?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

export const ConnectionReasons = {
  /** Helix refused the request; `helixCode` says why, and `fixUrl`, when set, where the owner fixes it. */
  REFUSED: 'connection_refused',
  /** The user declined, the link expired, or the connection was revoked while waiting. */
  NOT_ACTIVE: 'connection_not_active',
  TIMEOUT: 'connection_timeout',
  /** Helix could not be reached. */
  UNREACHABLE: 'connection_unreachable',
  /** A `{ connector, appUserId }` token target names a connector with no known resource and none was given. */
  RESOURCE_REQUIRED: 'connection_resource_required',
  /** A token request named no scope: every token names its scope. Nothing was sent. */
  SCOPE_REQUIRED: 'scope_required',
  /**
   * The agent's signer could not sign the request (its key, or, for a Helix-held key, Helix's signing call
   * failed for a reason other than a refusal). Nothing was sent to the connections API.
   */
  SIGNING_FAILED: 'signing_failed',
} as const;
export type ConnectionReason = (typeof ConnectionReasons)[keyof typeof ConnectionReasons];

export class ConnectionFlowError extends HelixError {
  public readonly reason: ConnectionReason;
  /** Helix's own code (`connection_inactive`, `invalid_scope`, ...), when it answered with one. */
  public readonly helixCode: string | undefined;
  /**
   * The console page where the refusal is fixed, when Helix sent one: the
   * agent's Connectors section for a missing scope, the agent's page when it
   * is revoked, Linked accounts when the connection is revoked, the verify
   * page for an unverified email. Show it to the agent's owner.
   */
  public readonly fixUrl: string | undefined;
  constructor(reason: ConnectionReason, message: string, status = 400, helixCode?: string, fixUrl?: string) {
    super('CONNECTION_FLOW_FAILED', message, status, {
      reason,
      ...(helixCode === undefined ? {} : { helixCode }),
      ...(fixUrl === undefined ? {} : { fixUrl }),
    });
    this.name = 'ConnectionFlowError';
    this.reason = reason;
    this.helixCode = helixCode;
    this.fixUrl = fixUrl;
  }
}

const defaultFetch: ConnectionsFetch = (url, init) => globalThis.fetch(url, init as RequestInit) as unknown as ReturnType<ConnectionsFetch>;
const defaultSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

/** The user's id from `appUserId` or its earlier name `userRef`; both given, they must agree. */
function appUserIdOf(user: { appUserId?: unknown; userRef?: unknown }): string {
  const { appUserId, userRef } = user;
  if (appUserId !== undefined && userRef !== undefined && appUserId !== userRef) {
    throw new ConnectionFlowError(ConnectionReasons.REFUSED, 'appUserId and userRef (its earlier name) differ: give appUserId only', 400, 'invalid_request');
  }
  const value = appUserId ?? userRef;
  if (typeof value !== 'string' || value.length === 0) {
    throw new ConnectionFlowError(ConnectionReasons.REFUSED, "Name the user with appUserId: your app's own id for the person", 400, 'invalid_request');
  }
  return value;
}

/**
 * The signed claims naming the person: `appUserId`, and `userRef` with the
 * same value, its earlier name, so a Helix from before `appUserId` reads it too.
 */
function personClaims(appUserId: string): { appUserId: string; userRef: string } {
  return { appUserId, userRef: appUserId };
}

/** Helix's link to the fix: `error.fixUrl` on the connection routes, `error_uri` on the token endpoint (RFC 6749). */
function fixUrlOf(body: unknown): string | undefined {
  const uri = (body as { error_uri?: unknown } | undefined)?.error_uri;
  if (typeof uri === 'string' && uri.length > 0) return uri;
  const fix = ((body as { error?: unknown } | undefined)?.error as { fixUrl?: unknown } | undefined)?.fixUrl;
  return typeof fix === 'string' && fix.length > 0 ? fix : undefined;
}

export interface ListOptions {
  /** Only this connector's connections. */
  connector?: string;
  /** @deprecated The earlier name of `appUserId`, given here in its place (`list(undefined, { userRef })`); both given, they must be the same. */
  userRef?: string;
}

export interface RevokeResult {
  /** The connection revoked (the newest one, when a disconnect by connector + user revoked several). */
  connection: Connection;
  /** A disconnect by connector + user: every connection it revoked. */
  connections?: Connection[];
  /** Whether the upstream (GitHub, ...) confirmed it dropped its tokens too. */
  upstreamRevoked: boolean;
}

export interface ConnectionsClient {
  /**
   * Asks Helix to link the user's account. `outcome` says what happened:
   * - `link_created`: a new link; show `authorizationUrl` to the user.
   * - `link_reused`: a link for the same request (connector, user, label,
   *   scopes and return URL) is still waiting; the same `authorizationUrl` again.
   * - `already_connected`: an active connection already covers everything
   *   asked; no link, and the user does nothing. A write connection covers read.
   *
   * A link nobody finishes expires after 10 minutes, and any token it picked
   * up is revoked and deleted.
   */
  connect(input: ConnectInput): Promise<ConnectResult>;
  status(connectionId: string): Promise<Connection>;
  /** The user's live connections held by this agent (active, or still being linked), newest first. */
  list(appUserId: string | undefined, options?: ListOptions): Promise<Connection[]>;
  /**
   * Polls until the user finished (active), or throws when they declined, the
   * link expired, or `timeoutMs` passed. Pass `connect`'s result to return at
   * once when it was `already_connected`, or a connection id.
   */
  waitUntilActive(connection: string | ConnectResult, options?: { timeoutMs?: number; intervalMs?: number }): Promise<Connection>;
  /**
   * The user's upstream token for one call, for `options.scope` (required:
   * without it, `scope_required` is thrown and nothing is sent). By
   * connector + appUserId, Helix uses the newest of the user's connections
   * whose grant covers `options.scope` (a read grant and a later write grant
   * can both be live; a read request gets a read-only token).
   */
  getToken(target: TokenTarget, options: TokenOptions): Promise<UpstreamToken>;
  revoke(connectionId: string): Promise<RevokeResult>;
  /**
   * Revokes connections named like a token target: one by id, or every active
   * connection of connector + appUserId (+ label) - each a grant VC the user
   * gave this agent there. Helix revokes the grants and the upstream tokens.
   * Throws `connection_not_found` when nothing active matches.
   */
  disconnect(target: TokenTarget): Promise<RevokeResult>;
}

export function createConnectionsClient(options: ConnectionsClientOptions): ConnectionsClient {
  const base = options.helixUrl.replace(/\/+$/, '');
  const fetch = options.fetch ?? defaultFetch;
  const clock = options.clock ?? Date.now;
  const sleep = options.sleep ?? defaultSleep;

  const sign = async (body: Record<string, unknown>, typ: string, audience: string): Promise<string> => {
    try {
      return await signJws({ ...body, iss: options.signer.did, aud: audience, iat: Math.floor(clock() / 1000), jti: `urn:uuid:${globalThis.crypto.randomUUID()}` }, options.signer, {
        header: { typ },
      });
    } catch (error) {
      // A Helix-held key: Helix refused to sign (a wrong API key, say).
      if (error instanceof CustodyApiError) throw new ConnectionFlowError(ConnectionReasons.REFUSED, `Helix would not sign for the agent: ${error.message}`, error.status, error.code);
      // The signer failed: Helix unreachable, or a broken key.
      throw new ConnectionFlowError(ConnectionReasons.SIGNING_FAILED, `The agent's request could not be signed: ${error instanceof Error ? error.message : String(error)}`, 503);
    }
  };

  const call = async (url: string, init: { method: string; headers: Record<string, string>; body?: string }): Promise<unknown> => {
    let response: Awaited<ReturnType<ConnectionsFetch>>;
    try {
      response = await fetch(url, init);
    } catch (error) {
      throw new ConnectionFlowError(ConnectionReasons.UNREACHABLE, `Helix could not be reached: ${error instanceof Error ? error.message : String(error)}`, 503);
    }
    let body: unknown;
    try {
      body = await response.json();
    } catch {
      body = undefined;
    }
    if (!response.ok) {
      // Connection routes answer {error: {code, message, fixUrl?}}; the token endpoint answers RFC 6749 {error, error_description, error_uri?}.
      const error = (body as { error?: unknown; error_description?: unknown } | undefined)?.error;
      const code = typeof error === 'string' ? error : typeof (error as { code?: unknown })?.code === 'string' ? (error as { code: string }).code : undefined;
      const message =
        typeof (body as { error_description?: unknown })?.error_description === 'string'
          ? (body as { error_description: string }).error_description
          : typeof (error as { message?: unknown })?.message === 'string'
            ? (error as { message: string }).message
            : `Helix answered HTTP ${response.status}`;
      throw new ConnectionFlowError(ConnectionReasons.REFUSED, message, response.status, code, fixUrlOf(body));
    }
    return body;
  };

  const connectionUrl = (id: string): string => `${base}/v1/connections/${encodeURIComponent(id)}`;
  const collectionUrl = `${base}/v1/connections`;
  /** The signed claims naming a connector's connection for one user. */
  const userClaims = (target: { connector: string; label?: string | undefined } & AppUser): Record<string, unknown> => ({
    connector: target.connector,
    ...personClaims(appUserIdOf(target)),
    ...(target.label === undefined ? {} : { label: target.label }),
  });

  const client: ConnectionsClient = {
    async connect(input) {
      const request = await sign(
        { ...userClaims(input), scopes: [...input.scopes], ...(input.returnUrl === undefined ? {} : { returnUrl: input.returnUrl }) },
        CONNECTION_REQUEST_TYP,
        collectionUrl,
      );
      const body = await call(collectionUrl, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request }) });
      const answer = (body !== null && typeof body === 'object' && !Array.isArray(body) ? body : {}) as { outcome?: ConnectOutcome };
      // A Helix from before connect outcomes answers a new link with no outcome.
      return (answer.outcome === undefined ? { ...answer, outcome: ConnectOutcomes.LINK_CREATED } : answer) as ConnectResult;
    },

    async status(connectionId) {
      const url = connectionUrl(connectionId);
      return (await call(url, { method: 'GET', headers: { [SIGNED_REQUEST_HEADER]: await sign({}, CONNECTION_READ_TYP, url) } })) as Connection;
    },

    async list(appUserId, listOptions = {}) {
      const claims = {
        ...personClaims(appUserIdOf({ appUserId, userRef: listOptions.userRef })),
        ...(listOptions.connector === undefined ? {} : { connector: listOptions.connector }),
      };
      const body = (await call(collectionUrl, { method: 'GET', headers: { [SIGNED_REQUEST_HEADER]: await sign(claims, CONNECTION_READ_TYP, collectionUrl) } })) as {
        connections: Connection[];
      };
      return body.connections;
    },

    async waitUntilActive(target, wait = {}) {
      // Already connected: the connection is active and there is nothing to wait for.
      if (typeof target !== 'string' && target.outcome === ConnectOutcomes.ALREADY_CONNECTED) return target.connection;
      const connectionId = typeof target === 'string' ? target : target.connection.id;
      const deadline = clock() + (wait.timeoutMs ?? 600_000);
      const interval = wait.intervalMs ?? 2_000;
      for (;;) {
        const connection = await client.status(connectionId);
        if (connection.status === 'active') return connection;
        if (connection.status !== 'pending' && connection.status !== 'authorizing') {
          throw new ConnectionFlowError(ConnectionReasons.NOT_ACTIVE, `The connection is ${connection.status}`, 409, connection.status);
        }
        if (clock() >= deadline) throw new ConnectionFlowError(ConnectionReasons.TIMEOUT, 'The user did not finish connecting in time', 408);
        await sleep(interval);
      }
    },

    async getToken(target, tokenOptions) {
      // A token always names its scope; Helix refuses a request without one, so none is sent.
      const scope: unknown = (tokenOptions as Partial<TokenOptions> | undefined)?.scope;
      if (!Array.isArray(scope) || scope.length === 0 || !scope.every((entry) => typeof entry === 'string' && entry.trim().length > 0)) {
        throw new ConnectionFlowError(ConnectionReasons.SCOPE_REQUIRED, 'Name the scope, e.g. repo:read:owner/repo', 400);
      }
      // By connection id with no resource named, none is sent: Helix knows the connection's connector and uses its resource.
      const resource = tokenOptions.resource ?? ('connector' in target ? CONNECTOR_RESOURCES[target.connector] : undefined);
      if (!resource && 'connector' in target) throw new ConnectionFlowError(ConnectionReasons.RESOURCE_REQUIRED, 'Name the resource the token is for', 400);
      const claims: Record<string, unknown> = 'connection' in target ? { connection: target.connection } : userClaims(target);
      // The resource is signed too, so a captured request cannot be spent on another API.
      const subjectToken = await sign(
        { ...claims, ...(resource ? { resource } : {}), ...(tokenOptions.grant === undefined ? {} : { grant: tokenOptions.grant }) },
        TOKEN_EXCHANGE_TYP,
        `${base}/v1/token`,
      );
      const form = new URLSearchParams({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: SIGNED_REQUEST_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TYPE,
      });
      if (resource) form.set('resource', resource);
      form.set('scope', tokenOptions.scope.join(' '));
      const body = (await call(`${base}/v1/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: form.toString(),
      })) as { access_token?: unknown; expires_in?: number; scope?: string } | undefined;
      if (typeof body?.access_token !== 'string' || body.access_token.length === 0) {
        throw new ConnectionFlowError(ConnectionReasons.REFUSED, 'Helix answered the token request without an access token', 502);
      }
      return {
        accessToken: body.access_token,
        tokenType: 'Bearer',
        expiresIn: typeof body.expires_in === 'number' ? body.expires_in : null,
        scopes: typeof body.scope === 'string' ? body.scope.split(' ').filter(Boolean) : [],
      };
    },

    async revoke(connectionId) {
      const url = connectionUrl(connectionId);
      return (await call(url, { method: 'DELETE', headers: { [SIGNED_REQUEST_HEADER]: await sign({}, CONNECTION_REVOCATION_TYP, url) } })) as RevokeResult;
    },

    async disconnect(target) {
      if ('connection' in target) return client.revoke(target.connection);
      return (await call(collectionUrl, {
        method: 'DELETE',
        headers: { [SIGNED_REQUEST_HEADER]: await sign(userClaims(target), CONNECTION_REVOCATION_TYP, collectionUrl) },
      })) as RevokeResult;
    },
  };
  return client;
}

/**
 * A chat tool for the agent's LLM: a name, what it does, a JSON Schema for its
 * input, and `execute`. The shape maps directly onto MCP tools, Anthropic and
 * OpenAI tool definitions, or a LangChain tool.
 */
export interface ConnectionTool {
  name: 'list_connections' | 'disconnect_connection' | 'request_connection';
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, { type: 'string'; description: string; enum?: string[] }>;
    required: string[];
    additionalProperties: false;
  };
  /**
   * Never throws for something Helix refused, or a request the signer could not sign: returns `{ ok: false, error,
   * message, fixUrl? }` so the model can tell the user, give the owner the
   * fix link, or ask which one.
   */
  execute(input: Record<string, unknown>): Promise<unknown>;
}

/** The user the conversation is with: the same `appUserId` (or `userRef`, its earlier name) the agent connected them under. */
export type ConnectionToolsOptions = AppUser;

interface ToolConnection {
  connector: string;
  label: string;
  account: string | null;
  status: ConnectionStatus;
  scopes: string[];
}

const toolConnection = (connection: Connection): ToolConnection => ({
  connector: connection.connector,
  label: connection.label,
  account: connection.account?.login ?? connection.account?.id ?? null,
  status: connection.status,
  scopes: connection.scopes,
});

const optionalText = (input: Record<string, unknown>, key: string): string | undefined => {
  const value = input[key];
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
};

const refused = (error: unknown): { ok: false; error: string; message: string; fixUrl?: string } => {
  if (error instanceof ConnectionFlowError) {
    return { ok: false, error: error.helixCode ?? error.reason, message: error.message, ...(error.fixUrl === undefined ? {} : { fixUrl: error.fixUrl }) };
  }
  throw error;
};

/** What `request_connection` answers: the link to show the user, or already connected. Never a token. */
export type RequestConnectionAnswer =
  | { ok: true; status: 'link'; authorizationUrl: string; expiresAt: string; connectionId: string }
  | { ok: true; status: 'already_connected'; connectionId: string }
  | { ok: false; error: string; message: string; fixUrl?: string };

/**
 * Three chat tools over `client` for one user, in this order:
 * `list_connections` (what the user has linked through this agent),
 * `disconnect_connection` (unlink one; Helix revokes the grant and the
 * upstream token) and `request_connection` (connect the user's GitHub for one
 * repository: a link to show them, or already connected). Pass them to the
 * agent's LLM. No tool ever returns a token: when the agent acts, it gets one
 * with `getToken`, naming the scope (`repoScope(access, repository)`, the
 * same the tool asked for).
 */
export function tools(client: ConnectionsClient, options: ConnectionToolsOptions): ConnectionTool[] {
  const appUserId = appUserIdOf(options);
  return [
    {
      name: 'list_connections',
      description:
        'List the accounts the user has connected to this agent through Helix (for example GitHub, connector "github-app"), with the account name, status and scopes. Use it when the user asks what is connected, or before disconnecting.',
      inputSchema: {
        type: 'object',
        properties: { connector: { type: 'string', description: 'Only this service, e.g. "github-app" for GitHub. Leave out for all.' } },
        required: [],
        additionalProperties: false,
      },
      async execute(input): Promise<unknown> {
        try {
          const connector = optionalText(input, 'connector');
          const connections = await client.list(appUserId, connector === undefined ? {} : { connector });
          return { ok: true, connections: connections.map(toolConnection) };
        } catch (error) {
          return refused(error);
        }
      },
    },
    {
      name: 'disconnect_connection',
      description:
        'Disconnect the user\'s connected account at one service (for example their GitHub) from this agent: every access the user gave this agent there. Helix revokes the agent\'s access and the service\'s tokens; the user must connect again to use it. Only call this when the user asks to disconnect. When the user does not say which service, leave connector out: with only one connected account it is disconnected; with several, the answer lists them so you can ask which one.',
      inputSchema: {
        type: 'object',
        properties: {
          connector: { type: 'string', description: 'The service to disconnect, e.g. "github-app" for GitHub (from list_connections). Leave out when the user did not say.' },
          label: { type: 'string', description: 'Which account, when the user connected several at that service (from list_connections).' },
        },
        required: [],
        additionalProperties: false,
      },
      async execute(input): Promise<unknown> {
        let connector = optionalText(input, 'connector');
        let label = optionalText(input, 'label');
        try {
          if (connector === undefined) {
            // No service named: unambiguous only when the user has one connected
            // account (one connector + label; a read and a later write grant
            // there are the same account and go together).
            const active = (await client.list(appUserId)).filter((connection) => connection.status === 'active');
            const accounts = new Map(active.map((connection) => [`${connection.connector}\u0000${connection.label}`, connection]));
            if (accounts.size === 0) return { ok: false, error: 'connection_not_found', message: 'The user has nothing connected to disconnect' };
            if (accounts.size > 1) {
              return { ok: false, error: 'connector_required', message: 'The user has several connected accounts: ask which one to disconnect', connections: active.map(toolConnection) };
            }
            const [only] = [...accounts.values()] as [Connection];
            connector = only.connector;
            label = only.label;
          }
          const { connection, connections, upstreamRevoked } = await client.disconnect({ connector, appUserId, ...(label === undefined ? {} : { label }) });
          return { ok: true, disconnected: (connections ?? [connection]).map(toolConnection), upstreamRevoked };
        } catch (error) {
          return refused(error);
        }
      },
    },
    {
      name: 'request_connection',
      description:
        'Connect the user\'s GitHub to this agent through Helix for one repository: read (clone, fetch) or write (also push). Ask for write only when you need to push. ' +
        'When the answer has status "link", show authorizationUrl to the user, ask them to open it, approve on Helix and sign in at GitHub, and wait for them to say they are done before you use the repository; the link stops working at expiresAt. ' +
        'When the answer has status "already_connected", the user already connected it: carry on, there is nothing for them to do.',
      inputSchema: {
        type: 'object',
        properties: {
          repository: { type: 'string', description: 'The GitHub repository, as owner/repo (e.g. "acme/api").' },
          access: { type: 'string', enum: ['read', 'write'], description: '"read" to clone and fetch, "write" to also push.' },
        },
        required: ['repository', 'access'],
        additionalProperties: false,
      },
      async execute(input): Promise<RequestConnectionAnswer> {
        const access = optionalText(input, 'access');
        if (access !== 'read' && access !== 'write') return { ok: false, error: 'invalid_request', message: 'access is "read" or "write"' };
        try {
          const scope = repoScope(access, optionalText(input, 'repository') ?? '');
          const started = await client.connect({ connector: 'github-app', scopes: [scope], appUserId });
          if (started.outcome === ConnectOutcomes.ALREADY_CONNECTED) return { ok: true, status: 'already_connected', connectionId: started.connection.id };
          return { ok: true, status: 'link', authorizationUrl: started.authorizationUrl, expiresAt: started.expiresAt, connectionId: started.connection.id };
        } catch (error) {
          return refused(error);
        }
      },
    },
  ];
}
