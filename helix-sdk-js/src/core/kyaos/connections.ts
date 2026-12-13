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
 * const { connection, authorizationUrl } = await connections.connect({ connector: 'github', scopes: ['repo'], userRef: 'user-42' });
 * // show authorizationUrl to the user; they approve on Helix, then sign in at GitHub
 * await connections.waitUntilActive(connection.id);
 * const { accessToken } = await connections.getToken({ connection: connection.id });
 * // later, when the user asks: what is linked, and unlink it
 * await connections.list('user-42');
 * await connections.disconnect({ connector: 'github', userRef: 'user-42' });
 * ```
 *
 * `tools(client, { userRef })` gives the same two as chat tools
 * (`list_connections`, `disconnect_connection`) for the agent's LLM, so a user
 * can say "disconnect my GitHub" without the developer writing that path.
 * Nothing in here is connector-specific: every connector Helix runs works the same way.
 *
 * Connectors: `github` (GitHub OAuth App; GitHub's own scopes such as `repo`)
 * and `github-app` (Helix's GitHub App; per-repository scopes from
 * `repoScope('read' | 'write', 'owner/repo')`, and every token GitHub narrows
 * to the asked repositories and access).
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

/** The `resource` each built-in connector's tokens are for. */
export const CONNECTOR_RESOURCES: Readonly<Record<string, string>> = { github: 'https://api.github.com', 'github-app': 'https://api.github.com' };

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

export type ConnectionStatus = 'pending' | 'authorizing' | 'active' | 'denied' | 'expired' | 'revoked';

export interface Connection {
  id: string;
  agentDid: string;
  connector: string;
  label: string;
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

export interface ConnectInput {
  /** Connector id, e.g. `github`. */
  connector: string;
  scopes: readonly string[];
  /** Your own id for the user (Helix keeps no account for them). */
  userRef: string;
  /** Tells apart several accounts of one user at one connector; default `default`. */
  label?: string;
}

export interface ConnectResult {
  connection: Connection;
  /** Show this to the user: the Helix consent page, then the upstream's own sign-in. */
  authorizationUrl: string;
  expiresAt: string;
}

export type TokenTarget = { connection: string } | { connector: string; userRef: string; label?: string };

export interface TokenOptions {
  /**
   * The API the token is for. Given, it is signed into the request and sent,
   * and Helix refuses it unless it is exactly the connection's connector's.
   * Left out with a `{ connector, userRef }` target, the connector's entry in
   * `CONNECTOR_RESOURCES` is used (`https://api.github.com` for `github` and
   * `github-app`); a connector not listed there throws
   * `connection_resource_required`. Left out with a `{ connection }` target,
   * none is sent and Helix uses the connection's connector's own.
   */
  resource?: string;
  /** Narrow to some of the connection's scopes. */
  scope?: readonly string[];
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
  /** Helix refused the request; `helixCode` says why. */
  REFUSED: 'connection_refused',
  /** The user declined, the link expired, or the connection was revoked while waiting. */
  NOT_ACTIVE: 'connection_not_active',
  TIMEOUT: 'connection_timeout',
  /** Helix could not be reached. */
  UNREACHABLE: 'connection_unreachable',
  /** A `{ connector, userRef }` token target names a connector with no known resource and none was given. */
  RESOURCE_REQUIRED: 'connection_resource_required',
} as const;
export type ConnectionReason = (typeof ConnectionReasons)[keyof typeof ConnectionReasons];

export class ConnectionFlowError extends HelixError {
  public readonly reason: ConnectionReason;
  /** Helix's own code (`connection_inactive`, `invalid_scope`, ...), when it answered with one. */
  public readonly helixCode: string | undefined;
  constructor(reason: ConnectionReason, message: string, status = 400, helixCode?: string) {
    super('CONNECTION_FLOW_FAILED', message, status, { reason, ...(helixCode === undefined ? {} : { helixCode }) });
    this.name = 'ConnectionFlowError';
    this.reason = reason;
    this.helixCode = helixCode;
  }
}

const defaultFetch: ConnectionsFetch = (url, init) => globalThis.fetch(url, init as RequestInit) as unknown as ReturnType<ConnectionsFetch>;
const defaultSleep = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));

export interface ListOptions {
  /** Only this connector's connections. */
  connector?: string;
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
  connect(input: ConnectInput): Promise<ConnectResult>;
  status(connectionId: string): Promise<Connection>;
  /** The user's live connections held by this agent (active, or still being linked), newest first. */
  list(userRef: string, options?: ListOptions): Promise<Connection[]>;
  /** Polls until the user finished (active), or throws when they declined, the link expired, or `timeoutMs` passed. */
  waitUntilActive(connectionId: string, options?: { timeoutMs?: number; intervalMs?: number }): Promise<Connection>;
  /**
   * The user's upstream token for one call. By connector + userRef, Helix uses
   * the newest of the user's connections whose grant covers `options.scope`
   * (a read grant and a later write grant can both be live).
   */
  getToken(target: TokenTarget, options?: TokenOptions): Promise<UpstreamToken>;
  revoke(connectionId: string): Promise<RevokeResult>;
  /**
   * Revokes connections named like a token target: one by id, or every active
   * connection of connector + userRef (+ label) - each a grant VC the user gave
   * this agent there. Helix revokes the grants and the upstream tokens. Throws
   * `connection_not_found` when nothing active matches.
   */
  disconnect(target: TokenTarget): Promise<RevokeResult>;
}

export function createConnectionsClient(options: ConnectionsClientOptions): ConnectionsClient {
  const base = options.helixUrl.replace(/\/+$/, '');
  const fetch = options.fetch ?? defaultFetch;
  const clock = options.clock ?? Date.now;
  const sleep = options.sleep ?? defaultSleep;

  const sign = (body: Record<string, unknown>, typ: string, audience: string): Promise<string> =>
    signJws({ ...body, iss: options.signer.did, aud: audience, iat: Math.floor(clock() / 1000), jti: `urn:uuid:${globalThis.crypto.randomUUID()}` }, options.signer, {
      header: { typ },
    });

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
      // Connection routes answer {error: {code, message}}; the token endpoint answers RFC 6749 {error, error_description}.
      const error = (body as { error?: unknown; error_description?: unknown } | undefined)?.error;
      const code = typeof error === 'string' ? error : typeof (error as { code?: unknown })?.code === 'string' ? (error as { code: string }).code : undefined;
      const message =
        typeof (body as { error_description?: unknown })?.error_description === 'string'
          ? (body as { error_description: string }).error_description
          : typeof (error as { message?: unknown })?.message === 'string'
            ? (error as { message: string }).message
            : `Helix answered HTTP ${response.status}`;
      throw new ConnectionFlowError(ConnectionReasons.REFUSED, message, response.status, code);
    }
    return body;
  };

  const connectionUrl = (id: string): string => `${base}/v1/connections/${encodeURIComponent(id)}`;
  const collectionUrl = `${base}/v1/connections`;

  const client: ConnectionsClient = {
    async connect(input) {
      const request = await sign(
        { connector: input.connector, scopes: [...input.scopes], userRef: input.userRef, ...(input.label === undefined ? {} : { label: input.label }) },
        CONNECTION_REQUEST_TYP,
        `${base}/v1/connections`,
      );
      return (await call(`${base}/v1/connections`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request }) })) as ConnectResult;
    },

    async status(connectionId) {
      const url = connectionUrl(connectionId);
      return (await call(url, { method: 'GET', headers: { [SIGNED_REQUEST_HEADER]: await sign({}, CONNECTION_READ_TYP, url) } })) as Connection;
    },

    async list(userRef, listOptions = {}) {
      const claims = { userRef, ...(listOptions.connector === undefined ? {} : { connector: listOptions.connector }) };
      const body = (await call(collectionUrl, { method: 'GET', headers: { [SIGNED_REQUEST_HEADER]: await sign(claims, CONNECTION_READ_TYP, collectionUrl) } })) as {
        connections: Connection[];
      };
      return body.connections;
    },

    async waitUntilActive(connectionId, wait = {}) {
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

    async getToken(target, tokenOptions = {}) {
      // By connection id with no resource named, none is sent: Helix knows the connection's connector and uses its resource.
      const resource = tokenOptions.resource ?? ('connector' in target ? CONNECTOR_RESOURCES[target.connector] : undefined);
      if (!resource && 'connector' in target) throw new ConnectionFlowError(ConnectionReasons.RESOURCE_REQUIRED, 'Name the resource the token is for', 400);
      const claims: Record<string, unknown> =
        'connection' in target
          ? { connection: target.connection }
          : { connector: target.connector, userRef: target.userRef, ...(target.label === undefined ? {} : { label: target.label }) };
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
      if (tokenOptions.scope && tokenOptions.scope.length > 0) form.set('scope', tokenOptions.scope.join(' '));
      const body = (await call(`${base}/v1/token`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: form.toString(),
      })) as { access_token: string; expires_in?: number; scope?: string };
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
      const claims = { connector: target.connector, userRef: target.userRef, ...(target.label === undefined ? {} : { label: target.label }) };
      return (await call(collectionUrl, {
        method: 'DELETE',
        headers: { [SIGNED_REQUEST_HEADER]: await sign(claims, CONNECTION_REVOCATION_TYP, collectionUrl) },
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
  name: 'list_connections' | 'disconnect_connection';
  description: string;
  inputSchema: {
    type: 'object';
    properties: Record<string, { type: 'string'; description: string }>;
    required: string[];
    additionalProperties: false;
  };
  /** Never throws for something Helix refused: returns `{ ok: false, error, message }` so the model can tell the user or ask which one. */
  execute(input: Record<string, unknown>): Promise<unknown>;
}

export interface ConnectionToolsOptions {
  /** The user the conversation is with: the same `userRef` the agent connected them under. */
  userRef: string;
}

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

const refused = (error: unknown): { ok: false; error: string; message: string } => {
  if (error instanceof ConnectionFlowError) return { ok: false, error: error.helixCode ?? error.reason, message: error.message };
  throw error;
};

/**
 * Two chat tools over `client` for one user: `list_connections` (what the user
 * has linked through this agent) and `disconnect_connection` (unlink one; Helix
 * revokes the grant and the upstream token). Pass them to the agent's LLM.
 */
export function tools(client: ConnectionsClient, options: ConnectionToolsOptions): ConnectionTool[] {
  const { userRef } = options;
  return [
    {
      name: 'list_connections',
      description:
        'List the accounts the user has connected to this agent through Helix (for example GitHub), with the account name, status and scopes. Use it when the user asks what is connected, or before disconnecting.',
      inputSchema: {
        type: 'object',
        properties: { connector: { type: 'string', description: 'Only this service, e.g. "github". Leave out for all.' } },
        required: [],
        additionalProperties: false,
      },
      async execute(input): Promise<unknown> {
        try {
          const connector = optionalText(input, 'connector');
          const connections = await client.list(userRef, connector === undefined ? {} : { connector });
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
          connector: { type: 'string', description: 'The service to disconnect, e.g. "github". Leave out when the user did not say.' },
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
            const active = (await client.list(userRef)).filter((connection) => connection.status === 'active');
            const accounts = new Map(active.map((connection) => [`${connection.connector}\u0000${connection.label}`, connection]));
            if (accounts.size === 0) return { ok: false, error: 'connection_not_found', message: 'The user has nothing connected to disconnect' };
            if (accounts.size > 1) {
              return { ok: false, error: 'connector_required', message: 'The user has several connected accounts: ask which one to disconnect', connections: active.map(toolConnection) };
            }
            const [only] = [...accounts.values()] as [Connection];
            connector = only.connector;
            label = only.label;
          }
          const { connection, connections, upstreamRevoked } = await client.disconnect({ connector, userRef, ...(label === undefined ? {} : { label }) });
          return { ok: true, disconnected: (connections ?? [connection]).map(toolConnection), upstreamRevoked };
        } catch (error) {
          return refused(error);
        }
      },
    },
  ];
}
