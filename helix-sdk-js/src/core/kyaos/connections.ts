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
 * const { accessToken } = await connections.getToken({ connection: connection.id }, { resource: 'https://api.github.com' });
 * ```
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
export const CONNECTOR_RESOURCES: Readonly<Record<string, string>> = { github: 'https://api.github.com' };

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
  /** The API the token is for. Defaults to the connector's (`https://api.github.com` for `github`). */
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
  /** A token target names a connector with no known resource and none was given. */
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

export interface ConnectionsClient {
  connect(input: ConnectInput): Promise<ConnectResult>;
  status(connectionId: string): Promise<Connection>;
  /** Polls until the user finished (active), or throws when they declined, the link expired, or `timeoutMs` passed. */
  waitUntilActive(connectionId: string, options?: { timeoutMs?: number; intervalMs?: number }): Promise<Connection>;
  getToken(target: TokenTarget, options?: TokenOptions): Promise<UpstreamToken>;
  revoke(connectionId: string): Promise<{ connection: Connection; upstreamRevoked: boolean }>;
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
      const resource = tokenOptions.resource ?? ('connector' in target ? CONNECTOR_RESOURCES[target.connector] : undefined);
      if (!resource) throw new ConnectionFlowError(ConnectionReasons.RESOURCE_REQUIRED, 'Name the resource the token is for', 400);
      const claims: Record<string, unknown> =
        'connection' in target
          ? { connection: target.connection }
          : { connector: target.connector, userRef: target.userRef, ...(target.label === undefined ? {} : { label: target.label }) };
      // The resource is signed too, so a captured request cannot be spent on another API.
      const subjectToken = await sign({ ...claims, resource, ...(tokenOptions.grant === undefined ? {} : { grant: tokenOptions.grant }) }, TOKEN_EXCHANGE_TYP, `${base}/v1/token`);
      const form = new URLSearchParams({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: SIGNED_REQUEST_TOKEN_TYPE,
        requested_token_type: ACCESS_TOKEN_TYPE,
        resource,
      });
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
      return (await call(url, { method: 'DELETE', headers: { [SIGNED_REQUEST_HEADER]: await sign({}, CONNECTION_REVOCATION_TYP, url) } })) as {
        connection: Connection;
        upstreamRevoked: boolean;
      };
    },
  };
  return client;
}
