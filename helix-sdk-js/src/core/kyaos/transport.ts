// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * A transport for the official MCP client that signs every tool call
 * (Harish, 2026-11-28). An agent written in code connects through it and
 * writes nothing else for HelixID:
 *
 * ```ts
 * import { Client } from '@modelcontextprotocol/sdk/client/index.js';
 * import { helixTransport } from '@helixid/sdk-js';
 *
 * const client = new Client({ name: 'travel-agent', version: '1.0.0' });
 * await client.connect(helixTransport('https://orders.example/mcp'));
 * const result = await client.callTool({ name: 'lookup_order', arguments: { orderId: 'o-1' } });
 * ```
 *
 * - **Who the agent is** comes from the environment: `HELIX_AGENT_DID` with
 *   `HELIX_SIGNING_KEY` (its own key) or `HELIX_API_KEY` (a key Helix holds).
 * - **Which service** it talks to is read from the service's
 *   `/.well-known/mcp`: the DID every proof is addressed to. No
 *   `TARGET_SERVICE` to set.
 * - **The service's answers** are checked when the service says it signs
 *   them (`capabilities.proofs`): an answer whose signature does not hold is
 *   an error, never handed to the client.
 * - **A user's consent** is handled inside. When the service asks for it,
 *   the call returns a normal tool result telling the user to approve at the
 *   link and then ask again; a chat agent's model shows it. The next call
 *   picks up the grant. Grants live in memory, per user and service, and are
 *   read back from Helix after a restart.
 *
 * Frameworks that only take a URL cannot use it (they never hand over a
 * transport).
 *
 * It speaks MCP's Streamable HTTP: one POST per message, answered with JSON
 * or with an event stream, and the server's session id carried on.
 */

import { HelixCustodialSigner } from '../custody/custodial-signer.js';
import { EnvSigner } from '../custody/signer.js';
import type { IDidResolver } from '../../resolver/IDidResolver.js';
import { ConsentGrants, callWithConsent, type ConsentFetch, type ConsentPrompt } from './consent.js';
import { fetchWellKnownMcp, type WellKnownMcp } from './discovery.js';
import type { DidResolver } from './jws.js';
import type { ToolCallParams } from './needs-authorization.js';
import type { ProofRequest } from './request-proof.js';
import { verifyResponseProof } from './response-proof.js';
import type { Signer } from './signer.js';
import { createDidResolver } from './verifier/resolve.js';

/** A JSON-RPC message, as the MCP client hands it to a transport. */
export type JsonRpcMessage = {
  jsonrpc: '2.0';
  id?: string | number;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
};

export type TransportFetch = (
  url: string,
  init: { method: string; headers: Record<string, string>; body?: string },
) => Promise<{ ok: boolean; status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

export interface HelixTransportOptions {
  /** The agent's Signer. Default: from the environment (`HELIX_AGENT_DID` with `HELIX_SIGNING_KEY` or `HELIX_API_KEY`). */
  signer?: Signer | undefined;
  /** The service's DID, when known already; default read from the service's `/.well-known/mcp`. */
  serviceDid?: string | undefined;
  /**
   * Your app's own id for the user the agent acts for: the grant is filed and found under it. Calls the service
   * accepts without consent need none; once it asks for user consent, a call without one fails (`for_user_required`).
   */
  appUserId?: string | undefined;
  /** @deprecated Use `appUserId` (this is its earlier name). Given with `appUserId`, they must be the same. */
  user?: string | undefined;
  /** Where grants are kept; default one store per Signer. */
  grants?: ConsentGrants | undefined;
  /** Called with the consent link, besides the tool result that carries it. */
  onAuthorizationRequired?: ((prompt: ConsentPrompt) => void | Promise<void>) | undefined;
  /**
   * Whether the service's answers must carry a signature that holds. Default:
   * when the service's `/.well-known/mcp` says it signs them.
   */
  requireSignedAnswers?: boolean | undefined;
  /** Resolves DID documents (the service's, the agent's). Default the built-in did:key and did:web resolver. */
  resolveDid?: DidResolver | IDidResolver | undefined;
  /** Where the environment is read. Default `process.env`. */
  env?: Readonly<Record<string, string | undefined>> | undefined;
  /** Extra headers on every request (an OAuth bearer token, say). */
  headers?: Record<string, string> | undefined;
  fetch?: TransportFetch | undefined;
  clock?: (() => number) | undefined;
}

/** A JSON-RPC error the transport hands the client: the service's answer was not what it claims, or HelixID could not act. */
export const TRANSPORT_ERROR_CODE = -32603;

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value);

/** The JSON-RPC messages of an answer: a JSON body (one message or a batch) or an event stream of `data:` lines. */
export function readAnswer(contentType: string | null, body: string): JsonRpcMessage[] {
  if (body.trim() === '') return [];
  if ((contentType ?? '').includes('text/event-stream')) {
    const messages: JsonRpcMessage[] = [];
    for (const event of body.split(/\r?\n\r?\n/)) {
      const data = event
        .split(/\r?\n/)
        .filter((line) => line.startsWith('data:'))
        .map((line) => line.slice(5).replace(/^ /, ''))
        .join('\n');
      if (data !== '') messages.push(...[JSON.parse(data) as JsonRpcMessage | JsonRpcMessage[]].flat());
    }
    return messages;
  }
  return [JSON.parse(body) as JsonRpcMessage | JsonRpcMessage[]].flat();
}

/** The Signer the environment names: own key first, else the key Helix holds. */
async function signerFromEnv(env: Readonly<Record<string, string | undefined>>, resolveDid: DidResolver): Promise<Signer> {
  if (env['HELIX_SIGNING_KEY']?.trim()) return EnvSigner.fromEnv({ env, resolveDid: resolveDid as never });
  if (env['HELIX_API_KEY']?.trim()) return new HelixCustodialSigner({ env });
  throw new Error('helixTransport: set HELIX_AGENT_DID with HELIX_SIGNING_KEY (own key) or HELIX_API_KEY (key Helix holds), or pass signer');
}

/** An error `send` throws for an HTTP refusal, with its status, so the consent loop can tell a refused grant. */
class RefusedCall extends Error {
  readonly status: number;
  readonly answer: JsonRpcMessage | undefined;
  constructor(status: number, answer: JsonRpcMessage | undefined) {
    super(answer?.error?.message ?? `the service answered ${status}`);
    this.name = 'RefusedCall';
    this.status = status;
    this.answer = answer;
  }
}

/** The tool result a call returns when the user must approve first: plain text a model can show, and the link in structured form. */
export function authorizationRequiredResult(prompt: ConsentPrompt): Record<string, unknown> {
  const what = prompt.scopes.length === 0 ? 'this' : prompt.scopes.join(', ');
  return {
    content: [
      {
        type: 'text',
        text: `The user must allow ${what} first. Ask them to open ${prompt.authorizationUrl}, approve, and then ask again.`,
      },
    ],
    structuredContent: { authorizationRequired: true, authorizationUrl: prompt.authorizationUrl, scopes: prompt.scopes, expiresAt: prompt.expiresAt },
    isError: false,
  };
}

/**
 * The transport. `start` reads the service's discovery document and the
 * agent's identity; `send` posts each message, signing tool calls; answers go
 * to `onmessage`.
 */
export class HelixTransport {
  onmessage?: (message: JsonRpcMessage) => void;
  onerror?: (error: Error) => void;
  onclose?: () => void;
  sessionId?: string;

  readonly #url: string;
  readonly #options: HelixTransportOptions;
  readonly #fetch: TransportFetch;
  readonly #resolveDid: DidResolver | IDidResolver;
  #protocolVersion: string | undefined;
  #signer: Signer | undefined;
  #serviceDid: string | undefined;
  #requireSigned = false;
  #skewSeconds: number | undefined;
  #started: Promise<void> | undefined;
  #closed = false;

  constructor(url: string, options: HelixTransportOptions = {}) {
    this.#url = url;
    this.#options = options;
    this.#fetch = options.fetch ?? ((target, init): ReturnType<TransportFetch> => globalThis.fetch(target, init) as never);
    this.#resolveDid = options.resolveDid ?? createDidResolver({ fetch: (target) => globalThis.fetch(target) });
  }

  /** The service's DID, once started. */
  get serviceDid(): string | undefined {
    return this.#serviceDid;
  }

  setProtocolVersion(version: string): void {
    this.#protocolVersion = version;
  }

  async start(): Promise<void> {
    this.#started ??= this.#prepare();
    await this.#started;
  }

  async #prepare(): Promise<void> {
    let discovery: WellKnownMcp | undefined;
    if (this.#options.serviceDid === undefined || this.#options.requireSignedAnswers === undefined) {
      // Discovery reads JSON; this transport's fetch hands back text.
      const asJson = async (url: string, init?: { method?: string; headers?: Record<string, string> }): Promise<unknown> => {
        const answer = await this.#fetch(url, { method: init?.method ?? 'GET', headers: init?.headers ?? {} });
        const text = await answer.text();
        return { ok: answer.ok, status: answer.status, json: async () => JSON.parse(text) };
      };
      discovery = await fetchWellKnownMcp(new URL(this.#url).origin, { fetch: asJson as never });
    }
    this.#serviceDid = this.#options.serviceDid ?? discovery!.serverDid;
    if (discovery !== undefined && this.#options.serviceDid !== undefined && discovery.serverDid !== this.#options.serviceDid) {
      throw new Error(`helixTransport: ${new URL(this.#url).origin}/.well-known/mcp names ${discovery.serverDid}, not ${this.#options.serviceDid}`);
    }
    this.#requireSigned = this.#options.requireSignedAnswers ?? discovery?.capabilities.proofs === true;
    this.#skewSeconds = discovery?.clockSkewSeconds;
    this.#signer = this.#options.signer ?? (await signerFromEnv(this.#options.env ?? process.env, this.#resolveDid as DidResolver));
  }

  async close(): Promise<void> {
    if (this.#closed) return;
    this.#closed = true;
    this.onclose?.();
  }

  /** POSTs one message; resolves the HTTP status and the answer's messages. */
  async #post(message: JsonRpcMessage | ProofRequest): Promise<{ status: number; messages: JsonRpcMessage[] }> {
    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(this.sessionId === undefined ? {} : { 'mcp-session-id': this.sessionId }),
      ...(this.#protocolVersion === undefined ? {} : { 'mcp-protocol-version': this.#protocolVersion }),
      ...(this.#options.headers ?? {}),
    };
    const response = await this.#fetch(this.#url, { method: 'POST', headers, body: JSON.stringify(message) });
    const session = response.headers.get('mcp-session-id');
    if (session !== null) this.sessionId = session;
    const body = await response.text();
    let messages: JsonRpcMessage[];
    try {
      messages = readAnswer(response.headers.get('content-type'), body);
    } catch {
      throw new Error(`the service answered ${response.status} with a body that is not JSON-RPC`);
    }
    return { status: response.status, messages };
  }

  async send(message: JsonRpcMessage): Promise<void> {
    if (this.#closed) throw new Error('helixTransport: closed');
    await this.start();
    try {
      if (message.method === 'tools/call' && message.id !== undefined) {
        this.#deliver(await this.#toolCall(message));
        return;
      }
      const { status, messages } = await this.#post(message);
      // Only JSON-RPC messages go to the client. A refusal whose body is not one (the gate's 401 or 403 JSON) answers the
      // request with an error, so the client is never left waiting for it.
      const rpc = messages.filter((answer) => answer !== null && typeof answer === 'object' && answer.jsonrpc === '2.0');
      const answered = message.id === undefined || rpc.some((answer) => answer.id === message.id);
      if (!answered && status >= 400) throw new Error(`the service answered ${status}`);
      for (const answer of rpc) this.#deliver(answer);
    } catch (error) {
      const failure = error instanceof Error ? error : new Error(String(error));
      if (message.id !== undefined) {
        this.#deliver({ jsonrpc: '2.0', id: message.id, error: { code: TRANSPORT_ERROR_CODE, message: failure.message } });
      }
      this.onerror?.(failure);
    }
  }

  #deliver(message: JsonRpcMessage): void {
    this.onmessage?.(message);
  }

  /** One tool call: signed, with the consent loop inside, its answer checked. */
  async #toolCall(message: JsonRpcMessage): Promise<JsonRpcMessage> {
    const id = message.id!;
    const params = (message.params ?? {}) as unknown as ToolCallParams;
    const send = async (request: ProofRequest): Promise<unknown> => {
      const { status, messages } = await this.#post({ jsonrpc: '2.0', id, ...request });
      const answer = messages.find((candidate) => candidate.id === id);
      if (status === 401 || status === 403) throw new RefusedCall(status, answer);
      if (answer === undefined) throw new Error(`the service answered ${status} without an answer to the call`);
      if (answer.error !== undefined) throw Object.assign(new RefusedCall(status, answer), { status: undefined });
      const result = answer.result;
      // A consent challenge is checked by the loop itself; any other answer here.
      const challenge = isRecord(result) && (result['error'] === 'needs_authorization' || (isRecord(result['structuredContent']) && result['structuredContent']['error'] === 'needs_authorization'));
      if (this.#requireSigned && !challenge) {
        await verifyResponseProof(result, this.#serviceDid!, this.#resolveDid, {
          request: request as { method: string; params: Record<string, unknown> },
          now: (this.#options.clock ?? Date.now)(),
          ...(this.#skewSeconds === undefined ? {} : { skewSeconds: this.#skewSeconds }),
        });
      }
      return result;
    };
    try {
      const outcome = await callWithConsent(params, {
        signer: this.#signer!,
        serviceDid: this.#serviceDid!,
        send,
        resolveDid: this.#resolveDid,
        waitForUser: false,
        fetch: this.#consentFetch(),
        ...(this.#options.grants === undefined ? {} : { grants: this.#options.grants }),
        ...(this.#options.appUserId === undefined ? {} : { appUserId: this.#options.appUserId }),
        ...(this.#options.user === undefined ? {} : { user: this.#options.user }),
        ...(this.#options.onAuthorizationRequired === undefined ? {} : { onAuthorizationRequired: this.#options.onAuthorizationRequired }),
        ...(this.#options.clock === undefined ? {} : { clock: this.#options.clock }),
      });
      if (outcome.status === 'ok') return { jsonrpc: '2.0', id, result: outcome.response };
      return { jsonrpc: '2.0', id, result: authorizationRequiredResult(outcome) };
    } catch (error) {
      // The service's own refusal goes to the client as it came.
      if (error instanceof RefusedCall && error.answer?.error !== undefined) return { jsonrpc: '2.0', id, error: error.answer.error };
      throw error;
    }
  }

  /** Helix's consent API over the same fetch (JSON only). */
  #consentFetch(): ConsentFetch {
    return async (url, init) => {
      const response = await this.#fetch(url, { method: init?.method ?? 'GET', headers: init?.headers ?? {}, ...(init?.body === undefined ? {} : { body: init.body }) });
      const text = await response.text();
      return { ok: response.ok, status: response.status, json: async () => (text === '' ? undefined : JSON.parse(text)) };
    };
  }
}

/** The transport for `client.connect(...)`: every tool call to `url` signed, as {@link HelixTransport} describes. */
export function helixTransport(url: string, options: HelixTransportOptions = {}): HelixTransport {
  return new HelixTransport(url, options);
}
