// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * An agent hands work to another agent (Harish, 2026-11-28 and 29). The
 * agent signs the link itself, with its own Signer; Helix signs nothing.
 *
 * 1. The agent asks Helix for a revocation entry on its own list, in a
 *    request it signs (`helix-status-entry+jwt`).
 * 2. It signs the link: a first link of its own (a hand-off it starts), or a
 *    link under a chain it holds (it passes on a user's consent).
 * 3. When it holds its own key it signs its own list too, so the list is
 *    served; Helix signs it for a key Helix holds.
 * 4. It hands Helix the copy of the link (`helix-link-copy+jwt`), which Helix
 *    checks and keeps like every credential it signs itself.
 *
 * The chain then travels inside the request (`withRequestProof({chain})`).
 */

import { HelixCustodialSigner } from '../custody/custodial-signer.js';
import { signDataIntegrity } from '../custody/reissue.js';
import { buildDelegationHop, firstLinkInput, type BuildDelegationHopInput } from './delegation-link.js';
import { signJws } from './jws.js';
import type { Signer } from './signer.js';
import type { Caveat, SignedDelegationHop } from './verifier/credentials.js';

export const STATUS_ENTRY_REQUEST_TYP = 'helix-status-entry+jwt';
export const LINK_COPY_REQUEST_TYP = 'helix-link-copy+jwt';

export type HandOffFetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

/** A step of a hand-off that Helix refused or could not be reached for. `step` says which. */
export class HandOffError extends Error {
  readonly step: 'entry' | 'list' | 'copy';
  readonly status: number | undefined;
  constructor(step: HandOffError['step'], message: string, status?: number) {
    super(message);
    this.name = 'HandOffError';
    this.step = step;
    this.status = status;
  }
}

export interface HandOffOptions {
  /** Helix's API base URL, where the agent's list is hosted. */
  helixUrl: string;
  /** The Signer of the agent handing on: it signs the requests, the link and (with its own key) its own list. */
  signer: Signer;
  /** The agent the work goes to. */
  invoker: string;
  /** The scopes handed on: never more than the agent holds itself, nor more than the chain allows. */
  scopes: readonly string[];
  /** The chain the agent holds, root first, to pass on (a user's consent); omitted, the agent starts a hand-off of its own. */
  chain?: readonly SignedDelegationHop[] | undefined;
  /** The service the chain is for; required when the agent starts a hand-off (no `chain`). */
  serviceDid?: string | undefined;
  /** RFC 3339; default the end of the parent link, or one hour for a hand-off of its own. */
  validUntil?: string | undefined;
  caveats?: readonly Caveat[] | undefined;
  /**
   * Whether the agent signs its own list after taking an entry. Default:
   * when the agent holds its own key (any Signer but `HelixCustodialSigner`).
   */
  signOwnList?: boolean | undefined;
  fetch?: HandOffFetch | undefined;
  /** Milliseconds since the epoch; default `Date.now`. */
  now?: number | undefined;
}

export interface HandedOff {
  /** The link the agent signed. */
  link: SignedDelegationHop;
  /** What the receiving agent carries: the chain passed on with the new link last. */
  chain: SignedDelegationHop[];
}

const defaultFetch: HandOffFetch = (url, init) => globalThis.fetch(url, init as RequestInit) as unknown as ReturnType<HandOffFetch>;
const trimSlash = (url: string): string => url.replace(/\/+$/, '');

interface Context {
  base: string;
  fetch: HandOffFetch;
  signer: Signer;
  now: number;
}

async function send(context: Context, step: HandOffError['step'], method: string, path: string, body?: unknown): Promise<unknown> {
  let response: Awaited<ReturnType<HandOffFetch>>;
  try {
    response = await context.fetch(`${context.base}${path}`, {
      method,
      headers: { 'content-type': 'application/json' },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch (error) {
    throw new HandOffError(step, `Helix could not be reached: ${error instanceof Error ? error.message : String(error)}`);
  }
  const answer = await response.json().catch(() => undefined);
  if (!response.ok) {
    const error = (answer as { error?: { code?: string; message?: string } } | undefined)?.error;
    throw new HandOffError(step, `Helix refused ${method} ${path}: ${error?.code ?? response.status}${error?.message === undefined ? '' : ` ${error.message}`}`, response.status);
  }
  return answer;
}

/** A request the agent signs for `path`, carrying `claims`. */
async function signed(context: Context, typ: string, path: string, claims: Record<string, unknown>): Promise<{ request: string }> {
  const payload = { ...claims, iss: context.signer.did, aud: `${context.base}${path}`, iat: Math.floor(context.now / 1000), jti: `urn:uuid:${globalThis.crypto.randomUUID()}` };
  return { request: await signJws(payload, context.signer, { header: { typ } }) };
}

/**
 * Signs a link to `invoker` and has Helix keep its copy: a hand-off of the
 * agent's own when no `chain` is given, else a link under the last link of
 * `chain` (which must have been given to this agent). Throws HandOffError
 * naming the step Helix refused, or the link builder's error for an input
 * the link schema refuses.
 */
export async function handOff(options: HandOffOptions): Promise<HandedOff> {
  const context: Context = { base: trimSlash(options.helixUrl), fetch: options.fetch ?? defaultFetch, signer: options.signer, now: options.now ?? Date.now() };
  const chain = [...(options.chain ?? [])];
  const parent = chain.at(-1);
  if (parent === undefined && options.serviceDid === undefined) throw new TypeError('handOff: serviceDid is required to start a hand-off of your own');
  if (parent !== undefined && parent.credentialSubject.invoker !== options.signer.did) {
    throw new TypeError(`handOff: the last link of the chain was given to ${String(parent.credentialSubject.invoker)}, not ${options.signer.did}`);
  }

  // 1. An entry on the agent's own list.
  const entry = (await send(context, 'entry', 'POST', '/v1/status-list/entries', await signed(context, STATUS_ENTRY_REQUEST_TYP, '/v1/status-list/entries', {}))) as BuildDelegationHopInput['statusEntry'];

  // 2. The link.
  const common = {
    invoker: options.invoker,
    allowedAction: options.scopes,
    statusEntry: entry,
    ...(options.caveats === undefined ? {} : { caveats: options.caveats }),
  };
  let input: BuildDelegationHopInput;
  if (parent === undefined) {
    input = firstLinkInput({ ...common, invocationTarget: options.serviceDid!, validUntil: options.validUntil ?? new Date(context.now + 3_600_000).toISOString() }, options.signer.did);
  } else {
    const root = chain[0]!;
    input = {
      ...common,
      parentCapability: parent.credentialSubject.id,
      invocationTarget: parent.credentialSubject.invocationTarget,
      validUntil: options.validUntil ?? parent.validUntil,
      onBehalfOf: root.credentialSubject.onBehalfOf ?? root.issuer,
      issuerType: 'agent',
    };
  }
  const link = await buildDelegationHop(input, options.signer);

  // 3. With its own key the agent signs its own list; Helix serves nothing for it until it has.
  if (options.signOwnList ?? !(options.signer instanceof HelixCustodialSigner)) {
    const path = `/v1/status-list/${String(entry.statusListCredential).split('/').pop()}`;
    const unsigned = (await send(context, 'list', 'GET', `${path}/unsigned`)) as Record<string, unknown>;
    await send(context, 'list', 'PUT', path, await signDataIntegrity(unsigned, options.signer, new Date(context.now).toISOString()));
  }

  // 4. Helix keeps the copy.
  await send(context, 'copy', 'POST', '/v1/status-list/links', await signed(context, LINK_COPY_REQUEST_TYP, '/v1/status-list/links', { link }));
  return { link, chain: [...chain, link] };
}
