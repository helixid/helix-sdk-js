// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

import { kyaos, type HeadersLike } from '@helixid/sdk-js';
import { MCPAuthError } from './errors.js';

/**
 * What a tool call carries to identify its caller: KYA-OS material in
 * `params._meta` (a request proof, a delegation chain, or both), or an
 * OAuth bearer token in the `Authorization` header. A request proof may
 * come with a bearer token: the token is then not the caller's identity but
 * the sender constraint whose `cnf.jkt` the proof fuses with for Card L3
 * (story C-C, SPEC-ENTITY-CARD.md §8.6). Story F-2 retired the Helix VP
 * (`X-Helix-VP`, `_meta["x-helix-vp"]`) with no backward compatibility:
 * those are no longer read.
 */
export type ExtractedCredential =
  | { kind: 'proof'; proof: unknown; chain: unknown; bearer?: string }
  | { kind: 'oauth'; token: string }
  | { kind: 'legacy'; header: string; scheme?: string; value: string };

/**
 * KYA-OS story C-B: which issuers' capability attestations a verifier counts.
 * `'*'` trusts every issuer; a list trusts exactly those DIDs. Shipped as
 * allow-all (stories rule 9); the setting stays so a service can set a list.
 * The one definition is the local verifier's (`kyaos.verifier.TrustedIssuers`,
 * story F-2); see `isTrustedIssuer` in ./trusted-issuers.ts.
 */
export type TrustedIssuers = kyaos.verifier.TrustedIssuers;
export const DEFAULT_TRUSTED_ISSUERS: TrustedIssuers = '*';

const BEARER_SCHEME = 'bearer';

/** All values of a header, case-insensitively; empty values are dropped. */
function readHeaderValues(headers: HeadersLike | undefined, name: string): string[] {
  if (!headers) return [];
  const out: string[] = [];
  if (typeof (headers as Headers).get === 'function') {
    const value = (headers as Headers).get(name);
    if (value !== null) out.push(value);
  } else {
    for (const [key, value] of Object.entries(headers as Record<string, string | string[] | undefined>)) {
      if (key.toLowerCase() !== name || value === undefined) continue;
      out.push(...(Array.isArray(value) ? value : [value]));
    }
  }
  return out.map((v) => v.trim()).filter((v) => v.length > 0);
}

/**
 * Finds the caller's credential: the request proof at
 * `_meta["org.kya-os/request-proof"]` (or the legacy `org.kya-os/proof@1`
 * key, the canonical one winning when both are present) and the carried
 * chain at `_meta["org.kya-os/delegation-chain"]`, either of them alone or
 * both, with any bearer token as the proof's sender constraint; or
 * `Authorization: Bearer <token>` alone for OAuth. Tool arguments are never
 * read.
 *
 * With `legacyHeaders` (the `legacy` option's headers), a provider's own key
 * is found too: in one of those headers, or, when they include
 * `authorization`, as an `Authorization` value in another scheme (or none).
 * A bearer token stays `oauth` here; the guard decides whether it is a legacy
 * key or an OAuth token.
 *
 * Ambiguity is rejected, never resolved by picking one: two Authorization
 * headers, a chain without a proof together with a bearer token (two
 * unrelated callers), two values of a legacy header, two legacy headers, or
 * a legacy key beside any other credential throw CREDENTIAL_CONFLICT.
 */
export function extractCredential(
  input: {
    headers?: HeadersLike | undefined;
    _meta?: Record<string, unknown> | undefined;
  },
  options: { legacyHeaders?: readonly string[] | undefined } = {},
): ExtractedCredential | undefined {
  const legacyHeaders = (options.legacyHeaders ?? []).map((name) => name.toLowerCase());
  const legacyAuthorization = legacyHeaders.includes('authorization');
  let bearer: string | undefined;
  let legacy: Extract<ExtractedCredential, { kind: 'legacy' }> | undefined;

  const authorization = readHeaderValues(input.headers, 'authorization');
  if (authorization.length > 1) {
    throw new MCPAuthError('CREDENTIAL_CONFLICT', 'Multiple Authorization headers were provided');
  }
  const authValue = authorization[0];
  if (authValue !== undefined) {
    const match = /^(\S+)\s+(\S+)$/.exec(authValue);
    if (match && (match[1] as string).toLowerCase() === BEARER_SCHEME) {
      bearer = match[2] as string;
    } else if (legacyAuthorization && match) {
      legacy = { kind: 'legacy', header: 'authorization', scheme: match[1] as string, value: match[2] as string };
    } else if (legacyAuthorization && /^\S+$/.test(authValue) && authValue.toLowerCase() !== BEARER_SCHEME) {
      // A bare key with no scheme, as some providers' clients send it.
      legacy = { kind: 'legacy', header: 'authorization', value: authValue };
    } else if (!match) {
      throw new MCPAuthError('CREDENTIAL_CONFLICT', 'Malformed Authorization header');
    }
    // Any other scheme is not ours; treated as no credential.
  }

  for (const name of legacyHeaders) {
    if (name === 'authorization') continue;
    const values = readHeaderValues(input.headers, name);
    if (values.length === 0) continue;
    if (values.length > 1) throw new MCPAuthError('CREDENTIAL_CONFLICT', `Multiple ${name} headers were provided`);
    if (legacy !== undefined || bearer !== undefined) {
      throw new MCPAuthError('CREDENTIAL_CONFLICT', `An API key in ${name} and another credential were both provided; send one`);
    }
    legacy = { kind: 'legacy', header: name, value: values[0] as string };
  }

  const proof = kyaos.verifier.readRequestProof(input._meta);
  const chain = kyaos.verifier.readCarriedChain(input._meta);
  if (proof === undefined && chain !== undefined && bearer !== undefined) {
    throw new MCPAuthError('CREDENTIAL_CONFLICT', 'A delegation chain without a request proof and an OAuth bearer token were both provided; send one');
  }
  if (proof !== undefined || chain !== undefined) {
    if (legacy !== undefined) {
      throw new MCPAuthError('CREDENTIAL_CONFLICT', 'An API key and a KYA-OS request proof or chain were both provided; send one');
    }
    return { kind: 'proof', proof, chain, ...(bearer === undefined ? {} : { bearer }) };
  }
  if (bearer !== undefined) return { kind: 'oauth', token: bearer };
  return legacy;
}
