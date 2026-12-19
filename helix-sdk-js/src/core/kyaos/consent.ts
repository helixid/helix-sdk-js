// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

/**
 * User consent, both sides, over Helix's consent API. The first link of an
 * agent's chain (the grant) is signed by the user's own did:key on the
 * Helix-hosted consent page, for as long as the user chose there; neither
 * the service nor the SDK ever holds a key able to sign as the user.
 *
 * Service side (the middleware uses these):
 * - {@link createConsentRequest}: submits the unsigned grant for one of the
 *   service's users in a request the service signs
 *   (`helix-consent-request+jwt`); answers the consent page URL, the
 *   `authorizationUrl` of the signed `needs_authorization` challenge.
 * - {@link withdrawConsent}: the user withdrew in the service's settings;
 *   Helix revokes the grant under the user's key.
 *
 * Agent side:
 * - {@link callWithConsent}: the whole loop in one call. It sends the tool
 *   call with the grant it holds; when the service asks for the user's
 *   consent it checks the service's signature on that answer, reads back a
 *   grant the user already gave (after a restart nothing was kept in a
 *   file), or hands the app the link and waits for the user, then sends the
 *   call again. Grants are kept in memory per user and service
 *   ({@link ConsentGrants}). A grant is never renewed: when it ends, or the
 *   user withdraws it, the user is asked again.
 * - The steps on their own: {@link awaitConsentHop} (the grant once the user
 *   approved, checked by {@link verifyConsentHop}) and
 *   {@link findConsentGrants} (the live grants Helix holds for this agent).
 * - {@link withdrawConsent}: the user tells the agent to stop; the agent
 *   withdraws the grant in a request it signs.
 *
 * Both sides: {@link listConsentGrants} lists the grants the signer may read
 * (an agent, those given to it; a service, those given at it).
 *
 * Every request carries a JWS, never key material; signing goes through the
 * Signer.
 */

import { ConsentFlowError } from '../HelixError.js';
import type { IDidResolver } from '../../resolver/IDidResolver.js';
import type { StoredCredential } from '../credential-store.js';
import { signJws, type DidResolver } from './jws.js';
import { asDidResolver } from './response-proof.js';
import { handleNeedsAuthorization, isNeedsAuthorization, type ToolCallParams } from './needs-authorization.js';
import { withRequestProof, type ProofRequest } from './request-proof.js';
import type { Signer } from './signer.js';
import { evaluateDelegationChain, invokerOf, isDelegationHop, linkOriginProblems, type SignedDelegationHop } from './verifier/credentials.js';
import { verifyDataIntegrity } from './verifier/data-integrity.js';
import { didKeyDocument } from './verifier/resolve.js';

export const CONSENT_REQUEST_TYP = 'helix-consent-request+jwt';
export const CONSENT_LOOKUP_TYP = 'helix-consent-lookup+jwt';
export const CONSENT_WITHDRAWAL_TYP = 'helix-consent-withdrawal+jwt';
/** A service handing its logged-in user to Helix's consent page. */
export const CONSENT_PASS_TYP = 'helix-consent-pass+jwt';
/** The longest a consent pass may live; Helix refuses a longer one. */
export const CONSENT_PASS_MAX_SECONDS = 120;

export const ConsentReasons = {
  REQUEST_REFUSED: 'consent_request_refused',
  HOP_INVALID: 'consent_hop_invalid',
  NOT_APPROVED: 'consent_not_approved',
  TIMEOUT: 'consent_timeout',
  LOOKUP_REFUSED: 'consent_lookup_refused',
  WITHDRAWAL_REFUSED: 'consent_withdrawal_refused',
  URL_INVALID: 'consent_url_invalid',
  /** Helix could not be reached (the request never got an answer). */
  UNREACHABLE: 'consent_unreachable',
  /** The Helix a challenge names is not the one the service's DID document names. */
  HELIX_URL_MISMATCH: 'helix_url_mismatch',
  /** The service asked for user consent, and the agent gave no `appUserId` for the person it acts for. */
  FOR_USER_REQUIRED: 'for_user_required',
  /** `appUserId` and an earlier name of it (`forUser`, `user`) were given with different values. */
  APP_USER_ID_CONFLICT: 'app_user_id_conflict',
} as const;
export type ConsentReason = (typeof ConsentReasons)[keyof typeof ConsentReasons];

export type ConsentFetch = (url: string, init?: { method?: string; headers?: Record<string, string>; body?: string }) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
}>;

/** A grant: the first link of a chain with its proof, as the consent page signs it with the user's key. */
export type ConsentHop = StoredCredential & {
  issuer: string;
  validUntil: string;
  credentialSubject: { id: string; invoker: string; invocationTarget: string; parentCapability: string; allowedAction: string[]; [member: string]: unknown };
};

export interface UnsignedRootGrantInput {
  agentDid: string;
  serviceDid: string;
  scopes: readonly string[];
  /** The longest the user may allow; the user chooses this or less on the consent page. */
  validUntil: Date | string;
  caveats?: ReadonlyArray<Record<string, unknown>> | undefined;
}

/** The unsigned grant a service fills from its catalog (SPEC.md §6.10). */
export function unsignedRootGrant(input: UnsignedRootGrantInput): Record<string, unknown> {
  return {
    validUntil: typeof input.validUntil === 'string' ? input.validUntil : input.validUntil.toISOString(),
    credentialSubject: {
      invoker: input.agentDid,
      invocationTarget: input.serviceDid,
      parentCapability: input.serviceDid,
      allowedAction: [...input.scopes],
      ...(input.caveats === undefined ? {} : { caveats: input.caveats.map((caveat) => ({ ...caveat })) }),
    },
  };
}

const defaultFetch: ConsentFetch = (url, init) => globalThis.fetch(url, init as RequestInit) as unknown as ReturnType<ConsentFetch>;

const trimSlash = (url: string): string => url.replace(/\/+$/, '');

async function signedRequest(body: Record<string, unknown>, signer: Signer, typ: string, audience: string, now: number): Promise<string> {
  const claims = { ...body, iss: signer.did, aud: audience, iat: Math.floor(now / 1000), jti: `urn:uuid:${globalThis.crypto.randomUUID()}` };
  return signJws(claims, signer, { header: { typ } });
}

interface HelixErrorBody {
  error?: { code?: string; message?: string; details?: Record<string, unknown>; fixUrl?: string };
}

async function post(fetch: ConsentFetch, url: string, request: string): Promise<{ ok: boolean; status: number; body: unknown }> {
  let response: Awaited<ReturnType<ConsentFetch>>;
  try {
    response = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ request }) });
  } catch (error) {
    // No answer at all: an outage, never a refusal.
    throw new ConsentFlowError(ConsentReasons.UNREACHABLE, `Helix could not be reached: ${error instanceof Error ? error.message : String(error)}`, 503);
  }
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = undefined;
  }
  return { ok: response.ok, status: response.status, body };
}

function refusal(reason: ConsentReason, what: string, status: number, body: unknown): ConsentFlowError {
  const error = (body as HelixErrorBody | undefined)?.error;
  const fixUrl = typeof error?.fixUrl === 'string' && error.fixUrl.length > 0 ? error.fixUrl : undefined;
  return new ConsentFlowError(reason, `${what}: ${error?.code ?? status} ${error?.message ?? ''}`.trim(), status, typeof error?.code === 'string' ? error.code : undefined, fixUrl);
}

export interface CreateConsentRequestOptions {
  /** Helix's API base URL. */
  helixUrl: string;
  /** The service's Signer: the request is signed by the service DID, which must be the grant's target. */
  signer: Signer;
  /** The service's own id for its user (Helix keeps only a digest of it with the service DID). */
  serviceUserId: string;
  grant: Record<string, unknown>;
  display?: { serviceName?: string; agentName?: string; logoUrl?: string } | undefined;
  /** Where the page sends the user back, with `consent=approved|denied&request=<id>`. */
  returnUrl?: string | undefined;
  /** The start reference of the challenge this request answers: the agent asks Helix about the request by it. */
  challengeRef?: string | undefined;
  /** Answer the request at once with a live grant this user already gave this agent that covers it. */
  reuseLiveGrant?: boolean | undefined;
  fetch?: ConsentFetch | undefined;
  now?: number | undefined;
}

export interface CreatedConsentRequest {
  id: string;
  authorizationUrl: string;
  resultUrl: string;
  expiresAt: number;
  /** `approved` at once when a live grant was reused (`consentId` names it); else `pending`. */
  status: 'pending' | 'approved';
  consentId?: string;
}

/** Service side: `POST /v1/consent/requests`. */
export async function createConsentRequest(options: CreateConsentRequestOptions): Promise<CreatedConsentRequest> {
  const base = trimSlash(options.helixUrl);
  const audience = `${base}/v1/consent/requests`;
  const body: Record<string, unknown> = {
    serviceUserId: options.serviceUserId,
    grant: options.grant,
    ...(options.display === undefined ? {} : { display: options.display }),
    ...(options.returnUrl === undefined ? {} : { returnUrl: options.returnUrl }),
    ...(options.challengeRef === undefined ? {} : { challengeRef: options.challengeRef }),
    ...(options.reuseLiveGrant === undefined ? {} : { reuseLiveGrant: options.reuseLiveGrant }),
  };
  const request = await signedRequest(body, options.signer, CONSENT_REQUEST_TYP, audience, options.now ?? Date.now());
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (!response.ok) throw refusal(ConsentReasons.REQUEST_REFUSED, 'Helix refused the consent request', response.status, response.body);
  const created = response.body as Partial<CreatedConsentRequest> | undefined;
  if (typeof created?.id !== 'string' || typeof created.authorizationUrl !== 'string') {
    throw new ConsentFlowError(ConsentReasons.REQUEST_REFUSED, 'Helix answered the consent request without an authorizationUrl', 502);
  }
  return created as CreatedConsentRequest;
}

export interface SignConsentPassOptions {
  /** Helix's API base URL: the pass names the consent page `<helixUrl>/consent/<requestId>` as its audience. */
  helixUrl: string;
  /** The service's Signer: the same DID that signed the consent request. */
  signer: Signer;
  /** The consent request the pass opens (`CreatedConsentRequest.id`). */
  requestId: string;
  /** The user the service just logged in: the same id the consent request named. */
  serviceUserId: string;
  /** How long the pass lives, 1 to {@link CONSENT_PASS_MAX_SECONDS} seconds; default the maximum. */
  ttlSeconds?: number | undefined;
  now?: number | undefined;
}

/**
 * Service side: the pass that opens Helix's consent page for one request and
 * the user the service just logged in. Short-lived and used once: the service
 * redirects its user with it at once ({@link consentPageUrl}). Helix opens the
 * page only with it, so the page is no longer a link anyone it reaches could
 * use.
 */
export async function signConsentPass(options: SignConsentPassOptions): Promise<string> {
  const ttl = options.ttlSeconds ?? CONSENT_PASS_MAX_SECONDS;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > CONSENT_PASS_MAX_SECONDS) {
    throw new RangeError(`signConsentPass: ttlSeconds must be a whole number from 1 to ${CONSENT_PASS_MAX_SECONDS}`);
  }
  if (options.serviceUserId === '') throw new RangeError('signConsentPass: serviceUserId names the logged-in user');
  const now = options.now ?? Date.now();
  const body = { consentRequestId: options.requestId, serviceUserId: options.serviceUserId, exp: Math.floor(now / 1000) + ttl };
  return signedRequest(body, options.signer, CONSENT_PASS_TYP, consentPageUrl(options.helixUrl, options.requestId), now);
}

/** Helix's consent page for `requestId`, with the service's `pass` when given (where the service redirects its user). */
export function consentPageUrl(helixUrl: string, requestId: string, pass?: string): string {
  const page = `${trimSlash(helixUrl)}/consent/${encodeURIComponent(requestId)}`;
  return pass === undefined ? page : `${page}?pass=${encodeURIComponent(pass)}`;
}

/** A service telling Helix's OAuth authorization server which of its users signed in. */
export const OAUTH_LOGIN_TYP = 'helix-oauth-login+jwt';
/** The longest a login assertion may live; Helix refuses a longer one. */
export const OAUTH_LOGIN_MAX_SECONDS = 120;
/** The query parameter Helix adds to the service's login page: the authorization the user is signing in for. */
export const OAUTH_AUTHORIZATION_PARAM = 'helix_authorization';
/** The longest `serviceUserId` Helix accepts in a login assertion. */
const OAUTH_LOGIN_MAX_USER_ID = 256;

export interface SignOAuthLoginAssertionOptions {
  /** Helix's API base URL (the authorization server's issuer): the assertion names `<helixUrl>/oauth/authorize/login` as its audience. */
  helixUrl: string;
  /** The service's Signer: the DID of the service the OAuth resource is registered for. */
  signer: Signer;
  /** The authorization the user signed in for: the `helix_authorization` parameter Helix sent to the login page. */
  authorizationId: string;
  /** The user the service just logged in, as the service knows them. Helix keeps only a hash of it with the service DID. */
  serviceUserId: string;
  /** How long the assertion lives, 1 to {@link OAUTH_LOGIN_MAX_SECONDS} seconds; default the maximum. */
  ttlSeconds?: number | undefined;
  now?: number | undefined;
}

/**
 * Service side of Helix's OAuth sign-in: after the service's own login page
 * logged its user in, the assertion that tells Helix who it was, for one
 * authorization. Short-lived and used once: the service redirects its user
 * with it at once ({@link oauthLoginUrl}). Helix then finds or creates the
 * user's agent for the OAuth client and asks the user's consent.
 */
export async function signOAuthLoginAssertion(options: SignOAuthLoginAssertionOptions): Promise<string> {
  const ttl = options.ttlSeconds ?? OAUTH_LOGIN_MAX_SECONDS;
  if (!Number.isInteger(ttl) || ttl < 1 || ttl > OAUTH_LOGIN_MAX_SECONDS) {
    throw new RangeError(`signOAuthLoginAssertion: ttlSeconds must be a whole number from 1 to ${OAUTH_LOGIN_MAX_SECONDS}`);
  }
  if (typeof options.authorizationId !== 'string' || options.authorizationId === '') {
    throw new RangeError(`signOAuthLoginAssertion: authorizationId is the ${OAUTH_AUTHORIZATION_PARAM} parameter Helix sent`);
  }
  if (typeof options.serviceUserId !== 'string' || options.serviceUserId === '' || options.serviceUserId.length > OAUTH_LOGIN_MAX_USER_ID) {
    throw new RangeError(`signOAuthLoginAssertion: serviceUserId names the logged-in user (1 to ${OAUTH_LOGIN_MAX_USER_ID} characters)`);
  }
  const now = options.now ?? Date.now();
  const body = { authorizationId: options.authorizationId, serviceUserId: options.serviceUserId, exp: Math.floor(now / 1000) + ttl };
  return signedRequest(body, options.signer, OAUTH_LOGIN_TYP, `${trimSlash(options.helixUrl)}/oauth/authorize/login`, now);
}

/** Helix's sign-in return endpoint with the service's login `assertion`: where the service redirects its logged-in user. */
export function oauthLoginUrl(helixUrl: string, assertion: string): string {
  return `${trimSlash(helixUrl)}/oauth/authorize/login?assertion=${encodeURIComponent(assertion)}`;
}

export interface WithdrawConsentOptions {
  helixUrl: string;
  /** The Signer of the service the grant was given at, or of the agent it was given to. */
  signer: Signer;
  consentId: string;
  fetch?: ConsentFetch | undefined;
  now?: number | undefined;
}

export interface WithdrawnConsent {
  /** The grant withdrawn. */
  consentId: string;
  userDid: string;
  /** Every credential revoked: the grant and each link under it. */
  revoked: string[];
}

/**
 * `POST /v1/consent/withdrawals`: Helix revokes the grant `consentId` names
 * under the user's key. Signed by the service the grant was given at (the
 * user withdrew in its settings) or by the agent it was given to (the user
 * said so in chat).
 */
export async function withdrawConsent(options: WithdrawConsentOptions): Promise<WithdrawnConsent> {
  const audience = `${trimSlash(options.helixUrl)}/v1/consent/withdrawals`;
  const request = await signedRequest({ consentId: options.consentId }, options.signer, CONSENT_WITHDRAWAL_TYP, audience, options.now ?? Date.now());
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (!response.ok) throw refusal(ConsentReasons.WITHDRAWAL_REFUSED, 'Helix refused the withdrawal', response.status, response.body);
  return response.body as WithdrawnConsent;
}

/**
 * Where Helix answers for the consent request an `authorizationUrl` names:
 * the page `<API>/consent/<id>` → `<API>/v1/consent/requests/<id>`.
 */
export function consentResultUrl(authorizationUrl: string): string {
  let url: URL;
  try {
    url = new URL(authorizationUrl);
  } catch {
    throw new ConsentFlowError(ConsentReasons.URL_INVALID, `not a URL: ${authorizationUrl}`);
  }
  const match = /^(.*)\/consent\/([^/]+)$/.exec(url.pathname);
  if (match === null || (url.protocol !== 'https:' && url.protocol !== 'http:')) {
    throw new ConsentFlowError(ConsentReasons.URL_INVALID, `not a Helix consent page URL: ${authorizationUrl}`);
  }
  return `${url.origin}${match[1]}/v1/consent/requests/${match[2]}`;
}

/** The API base URL of the Helix deployment whose consent page `authorizationUrl` is. */
export function helixUrlOf(authorizationUrl: string): string {
  const result = consentResultUrl(authorizationUrl);
  return result.slice(0, result.indexOf('/v1/consent/requests/'));
}

export interface ConsentResult {
  id: string;
  status: 'pending' | 'approved' | 'denied' | 'expired';
  expiresAt: number;
  /** The grant's id, once approved: what a withdrawal names. */
  consentId?: string;
  hop?: unknown;
}

/** `GET /v1/consent/requests/:id` for the request `authorizationUrl` names. */
export async function fetchConsentResult(authorizationUrl: string, fetch: ConsentFetch = defaultFetch): Promise<ConsentResult> {
  const response = await fetch(consentResultUrl(authorizationUrl), { method: 'GET' });
  const body = await response.json().catch(() => undefined);
  if (!response.ok) throw refusal(ConsentReasons.NOT_APPROVED, 'Helix has no such consent request', response.status, body);
  return body as ConsentResult;
}

export interface VerifyConsentHopOptions {
  agentDid: string;
  serviceDid: string;
  /** Milliseconds since the epoch; default `Date.now()`. */
  now?: number | undefined;
}

/** A did:key resolves from the DID alone; nothing else is looked up. */
const didKeyOnly: DidResolver = async (did) => (did.startsWith('did:key:') ? didKeyDocument(did) : undefined);

/**
 * The grant the consent page signed, checked before the agent keeps or
 * carries it: a §6.10 link whose issuer is a did:key and whose proof verifies
 * from that DID alone (no lookup, no hosting), delegating to `agentDid` at
 * `serviceDid` as a first link, not yet expired, and (where it says who it
 * acts for) on behalf of the user who signed it. Throws ConsentFlowError.
 */
export async function verifyConsentHop(value: unknown, options: VerifyConsentHopOptions): Promise<ConsentHop> {
  const invalid = (message: string): never => {
    throw new ConsentFlowError(ConsentReasons.HOP_INVALID, message);
  };
  if (!isDelegationHop(value)) return invalid('not a DelegationCredential');
  const hop = value as unknown as ConsentHop;
  if (typeof hop.issuer !== 'string' || !hop.issuer.startsWith('did:key:')) invalid('the root issuer must be the user did:key');
  if (invokerOf(hop as never) !== options.agentDid) invalid(`the hop delegates to ${String(invokerOf(hop as never))}, not ${options.agentDid}`);
  if (hop.credentialSubject.invocationTarget !== options.serviceDid) invalid(`the hop targets ${hop.credentialSubject.invocationTarget}, not ${options.serviceDid}`);
  const evaluation = evaluateDelegationChain([hop], { now: options.now ?? Date.now(), resource: options.serviceDid });
  if (!evaluation.ok) invalid(`the hop is not a valid root: ${evaluation.reasons.join(', ')}`);
  const origin = linkOriginProblems([hop as unknown as SignedDelegationHop]);
  if (origin.length > 0) invalid(`the hop does not say who it acts for: ${origin.join('; ')}`);
  const issuerType = hop.credentialSubject['issuerType'];
  if (issuerType !== undefined && issuerType !== 'user') invalid(`a grant is issued by a user, not by ${String(issuerType)}`);
  const proof = await verifyDataIntegrity(hop as unknown as Record<string, unknown>, didKeyOnly);
  if (!proof.ok) invalid(`the user's signature does not verify: ${proof.reason}`);
  if (Date.parse(hop.validUntil) <= (options.now ?? Date.now())) invalid('the hop has expired');
  return hop;
}

export interface AwaitConsentHopOptions extends VerifyConsentHopOptions {
  fetch?: ConsentFetch | undefined;
  /** Between polls; default 1000 ms. */
  intervalMs?: number | undefined;
  /** Give up after; default 300,000 ms. */
  timeoutMs?: number | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
}

export interface ApprovedConsent {
  /** The grant's id: what a withdrawal names. */
  consentId: string;
  hop: ConsentHop;
  /** Helix's API base URL. */
  helixUrl: string;
}

/**
 * Agent side: polls the consent request the challenge's (verified)
 * `authorizationUrl` names until the user decided, and returns the signed
 * root hop once checked. Throws when the user declined, the request expired,
 * or the time ran out.
 */
export async function awaitConsentHop(authorizationUrl: string, options: AwaitConsentHopOptions): Promise<ApprovedConsent> {
  const fetch = options.fetch ?? defaultFetch;
  const interval = options.intervalMs ?? 1000;
  const sleep = options.sleep ?? ((ms: number): Promise<void> => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = Date.now() + (options.timeoutMs ?? 300_000);
  for (;;) {
    const result = await fetchConsentResult(authorizationUrl, fetch);
    if (result.status === 'approved' && result.hop !== undefined && result.consentId !== undefined) {
      const hop = await verifyConsentHop(result.hop, options);
      return { consentId: result.consentId, hop, helixUrl: helixUrlOf(authorizationUrl) };
    }
    if (result.status === 'denied' || result.status === 'expired') {
      throw new ConsentFlowError(ConsentReasons.NOT_APPROVED, `the consent request is ${result.status}`, 403);
    }
    if (Date.now() >= deadline) throw new ConsentFlowError(ConsentReasons.TIMEOUT, 'the user did not decide in time', 408);
    await sleep(interval);
  }
}

export interface FindConsentGrantsOptions extends VerifyConsentHopOptions {
  /** The agent's Signer: only grants given to the signing agent are returned. `agentDid` must be its DID. */
  signer: Signer;
  /**
   * The consent page URL of a challenge the service just answered with: the
   * grants that already cover what that request asks, for that user. Helix's
   * address is read from it.
   */
  authorizationUrl?: string | undefined;
  /** Without `authorizationUrl`: Helix's API base URL, and the service's own id for the user. */
  helixUrl?: string | undefined;
  serviceUserId?: string | undefined;
  fetch?: ConsentFetch | undefined;
}

/**
 * Agent side: `POST /v1/consent/grants`. The live grants a user gave this
 * agent at `serviceDid`, newest first, each checked like a new one
 * ({@link verifyConsentHop}); one that does not pass is left out. This is how
 * an agent gets its grant back after a restart: nothing is kept in a file.
 */
export async function findConsentGrants(options: FindConsentGrantsOptions): Promise<ConsentHop[]> {
  const now = options.now ?? Date.now();
  let base: string;
  let body: Record<string, unknown>;
  if (options.authorizationUrl !== undefined) {
    const result = consentResultUrl(options.authorizationUrl);
    const at = result.indexOf('/v1/consent/requests/');
    base = result.slice(0, at);
    body = { requestId: decodeURIComponent(result.slice(at + '/v1/consent/requests/'.length)) };
  } else {
    if (options.helixUrl === undefined || options.serviceUserId === undefined) {
      throw new ConsentFlowError(ConsentReasons.LOOKUP_REFUSED, 'findConsentGrants needs authorizationUrl, or helixUrl and serviceUserId');
    }
    base = trimSlash(options.helixUrl);
    body = { serviceDid: options.serviceDid, serviceUserId: options.serviceUserId };
  }
  const audience = `${base}/v1/consent/grants`;
  const request = await signedRequest(body, options.signer, CONSENT_LOOKUP_TYP, audience, now);
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (!response.ok) throw refusal(ConsentReasons.LOOKUP_REFUSED, 'Helix refused the grant lookup', response.status, response.body);
  const found = (response.body as { grants?: unknown } | undefined)?.grants;
  const grants: ConsentHop[] = [];
  for (const candidate of Array.isArray(found) ? found : []) {
    try {
      grants.push(await verifyConsentHop(candidate, { agentDid: options.agentDid, serviceDid: options.serviceDid, now }));
    } catch {
      // Not a grant this agent can carry here: left out, as if Helix had not returned it.
    }
  }
  return grants;
}

/**
 * Agent side: whether `helixUrl`, the Helix a service's (verified) challenge
 * names, is that service's Helix. True when the service's DID document names
 * it (a service entry of type `HelixIdService`, which Helix writes on every
 * service's DID document), or when the service DID is a did:web hosted on
 * that Helix. Throws ConsentFlowError `helix_url_mismatch` otherwise: the
 * agent then asks no Helix about the request. The agent's own Helix is never
 * used for this.
 */
export async function verifyServiceHelix(serviceDid: string, helixUrl: string, resolveDid: DidResolver | IDidResolver): Promise<void> {
  const wanted = trimSlash(helixUrl);
  let url: URL;
  try {
    url = new URL(wanted);
  } catch {
    throw new ConsentFlowError(ConsentReasons.HELIX_URL_MISMATCH, `the challenge names no usable Helix: ${helixUrl}`);
  }
  const document = await asDidResolver(resolveDid)(serviceDid).catch(() => null);
  const named = ((document as { service?: unknown } | null)?.service ?? []) as unknown[];
  if (
    Array.isArray(named) &&
    named.some((entry) => {
      const service = entry as { type?: unknown; serviceEndpoint?: unknown } | null;
      return service?.type === HELIX_ID_SERVICE_TYPE && typeof service.serviceEndpoint === 'string' && trimSlash(service.serviceEndpoint) === wanted;
    })
  ) {
    return;
  }
  // A did:web Helix hosts: its host (with its port) is the Helix's.
  const host = serviceDid.startsWith('did:web:') ? decodeURIComponent(serviceDid.slice('did:web:'.length).split(':')[0] ?? '') : undefined;
  if (host !== undefined && host.toLowerCase() === url.host.toLowerCase()) return;
  throw new ConsentFlowError(
    ConsentReasons.HELIX_URL_MISMATCH,
    `the challenge names ${wanted} as the service's Helix, but ${serviceDid}'s DID document does not (no ${HELIX_ID_SERVICE_TYPE} entry for it, and the DID is not hosted there)`,
    403,
  );
}

/** The DID document service type naming a service's Helix. */
export const HELIX_ID_SERVICE_TYPE = 'HelixIdService';

/** What a ConsentFlowError with reason `for_user_required` says. */
export const FOR_USER_REQUIRED_MESSAGE =
  'appUserId is required when the service asks for user consent: it is your app\'s own id for the person, used to file and find the grant';

/** The names the person's id goes by: `appUserId`, and its earlier names `forUser` and `user` (deprecated). */
export interface AppUserIdOptions {
  /** Your app's own id for the person the agent acts for. Helix doesn't create an account for them. */
  appUserId?: string | undefined;
  /** @deprecated Use `appUserId`. */
  forUser?: string | undefined;
}

/**
 * The person's id from `appUserId` or an earlier name of it; undefined when
 * none is given. Given under several names with different values, a
 * ConsentFlowError (`app_user_id_conflict`).
 */
function appUserIdOf(options: AppUserIdOptions & { user?: string | undefined }): string | undefined {
  const given = [options.appUserId, options.forUser, options.user].filter((value): value is string => value !== undefined);
  if (given.some((value) => value !== given[0])) {
    throw new ConsentFlowError(ConsentReasons.APP_USER_ID_CONFLICT, 'appUserId and forUser (its earlier name) differ: give appUserId only', 400);
  }
  return given[0];
}

/** The id as given; a ConsentFlowError (`for_user_required`) when there is none. */
function requireAppUserId(appUserId: unknown): string {
  if (typeof appUserId !== 'string' || appUserId === '') throw new ConsentFlowError(ConsentReasons.FOR_USER_REQUIRED, FOR_USER_REQUIRED_MESSAGE, 400);
  return appUserId;
}

export interface ChallengeConsentOptions extends AppUserIdOptions {
  /** The agent's Signer: only the agent the request names may read it. */
  signer: Signer;
  /** The service that issued the challenge. */
  serviceDid: string;
  /** The challenge's `helixConsent` (its Helix already checked with {@link verifyServiceHelix}). */
  helixConsent: { helixUrl: string; ref: string };
  /**
   * Your app's own id for the person (required; or `forUser`, its earlier
   * name): Helix files an approved grant under it, to give it back after a
   * restart. None throws ConsentFlowError `for_user_required` before
   * anything is sent.
   */
  appUserId?: string | undefined;
  fetch?: ConsentFetch | undefined;
  now?: number | undefined;
}

/**
 * Agent side: `POST /v1/consent/challenges`, the state of the consent request
 * the service made for this challenge (pending, approved with the grant,
 * denied, expired), in a request the agent signs. Undefined while there is
 * none yet: the user has not logged in at the service.
 */
export async function findChallengeConsent(options: ChallengeConsentOptions): Promise<ConsentResult | undefined> {
  const forUser = requireAppUserId(appUserIdOf(options));
  const audience = `${trimSlash(options.helixConsent.helixUrl)}/v1/consent/challenges`;
  // Sent as `forUser`, the name every Helix reads; newer ones also read `appUserId`.
  const body = { serviceDid: options.serviceDid, challengeRef: options.helixConsent.ref, forUser };
  const request = await signedRequest(body, options.signer, CONSENT_LOOKUP_TYP, audience, options.now ?? Date.now());
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (response.status === 404) return undefined;
  if (!response.ok) throw refusal(ConsentReasons.LOOKUP_REFUSED, 'Helix refused the consent lookup', response.status, response.body);
  return response.body as ConsentResult;
}

export interface AwaitChallengeConsentOptions extends Omit<ChallengeConsentOptions, 'now'> {
  intervalMs?: number | undefined;
  timeoutMs?: number | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
}

/**
 * Agent side: waits until the user decided on the request made for this
 * challenge, and returns the grant once checked. Throws when the user
 * declined (at once), the request expired, or the time ran out. Also how a
 * reused grant arrives: the service answered the request with it straight away.
 */
export async function awaitChallengeConsent(options: AwaitChallengeConsentOptions): Promise<ApprovedConsent> {
  requireAppUserId(appUserIdOf(options));
  const interval = options.intervalMs ?? 1000;
  const sleep = options.sleep ?? ((ms: number): Promise<void> => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = Date.now() + (options.timeoutMs ?? 300_000);
  for (;;) {
    const result = await findChallengeConsent(options);
    if (result?.status === 'approved' && result.hop !== undefined && result.consentId !== undefined) {
      const hop = await verifyConsentHop(result.hop, { agentDid: options.signer.did, serviceDid: options.serviceDid });
      return { consentId: result.consentId, hop, helixUrl: trimSlash(options.helixConsent.helixUrl) };
    }
    if (result?.status === 'denied' || result?.status === 'expired') {
      throw new ConsentFlowError(ConsentReasons.NOT_APPROVED, `the consent request is ${result.status}`, 403);
    }
    if (Date.now() >= deadline) throw new ConsentFlowError(ConsentReasons.TIMEOUT, 'the user did not decide in time', 408);
    await sleep(interval);
  }
}

export interface FiledConsentGrantsOptions extends AppUserIdOptions {
  /** The service's Helix (from its checked challenge). */
  helixUrl: string;
  /** The agent's Signer: only grants given to it come back. */
  signer: Signer;
  serviceDid: string;
  /** Your app's own id for the person, as the agent filed the grants (or `forUser`, its earlier name). */
  appUserId?: string | undefined;
  fetch?: ConsentFetch | undefined;
  now?: number | undefined;
}

/**
 * Agent side: the live grants at `serviceDid` this agent filed at Helix under
 * its id for a person (`POST /v1/consent/grants` with `{serviceDid,
 * forUser}`), newest first, each checked like a new one. How an agent gets a
 * person's grant back after a restart, with nothing kept on disk.
 */
export async function findFiledConsentGrants(options: FiledConsentGrantsOptions): Promise<ConsentHop[]> {
  const forUser = requireAppUserId(appUserIdOf(options));
  const now = options.now ?? Date.now();
  const audience = `${trimSlash(options.helixUrl)}/v1/consent/grants`;
  const request = await signedRequest({ serviceDid: options.serviceDid, forUser }, options.signer, CONSENT_LOOKUP_TYP, audience, now);
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (!response.ok) throw refusal(ConsentReasons.LOOKUP_REFUSED, 'Helix refused the grant lookup', response.status, response.body);
  const found = (response.body as { grants?: unknown } | undefined)?.grants;
  const grants: ConsentHop[] = [];
  for (const candidate of Array.isArray(found) ? found : []) {
    try {
      grants.push(await verifyConsentHop(candidate, { agentDid: options.signer.did, serviceDid: options.serviceDid, now }));
    } catch {
      // Not a grant this agent can carry here: left out.
    }
  }
  return grants;
}

export interface ListConsentGrantsOptions {
  /** Helix's API base URL. */
  helixUrl: string;
  /**
   * Who reads, and so what is returned. An agent's Signer reads grants
   * given to that agent; a service's Signer reads grants its users gave at
   * it. Nobody reads anyone else's.
   */
  signer: Signer;
  /** An agent: only grants at this service. Not for a service, which reads grants at itself. */
  serviceDid?: string | undefined;
  /** The service's own id for the user: required for a service, and for an agent it narrows to that user (with `serviceDid`). */
  serviceUserId?: string | undefined;
  /** A service: only grants given to this agent. */
  agentDid?: string | undefined;
  fetch?: ConsentFetch | undefined;
  now?: number | undefined;
}

/**
 * `POST /v1/consent/grants`: the live grants the signer may read, newest
 * first, each checked like a new one ({@link verifyConsentHop}) for the agent
 * and service it names; one that fails, or that names neither the signer as
 * its agent nor as its service, is left out.
 *
 * - An agent lists what users gave it: `listConsentGrants({helixUrl, signer})`,
 *   or at one service (`serviceDid`), or one user there (`serviceUserId`).
 * - A service lists what one of its users gave at it:
 *   `listConsentGrants({helixUrl, signer, serviceUserId})`, or to one agent
 *   (`agentDid`).
 */
export async function listConsentGrants(options: ListConsentGrantsOptions): Promise<ConsentHop[]> {
  const now = options.now ?? Date.now();
  const audience = `${trimSlash(options.helixUrl)}/v1/consent/grants`;
  const body = {
    ...(options.serviceDid === undefined ? {} : { serviceDid: options.serviceDid }),
    ...(options.serviceUserId === undefined ? {} : { serviceUserId: options.serviceUserId }),
    ...(options.agentDid === undefined ? {} : { agentDid: options.agentDid }),
  };
  const request = await signedRequest(body, options.signer, CONSENT_LOOKUP_TYP, audience, now);
  const response = await post(options.fetch ?? defaultFetch, audience, request);
  if (!response.ok) throw refusal(ConsentReasons.LOOKUP_REFUSED, 'Helix refused the grant listing', response.status, response.body);
  const found = (response.body as { grants?: unknown } | undefined)?.grants;
  const grants: ConsentHop[] = [];
  for (const candidate of Array.isArray(found) ? found : []) {
    const subject = (candidate as { credentialSubject?: { invoker?: unknown; invocationTarget?: unknown } } | null)?.credentialSubject;
    const agentDid = subject?.invoker;
    const serviceDid = subject?.invocationTarget;
    if (typeof agentDid !== 'string' || typeof serviceDid !== 'string' || (agentDid !== options.signer.did && serviceDid !== options.signer.did)) continue;
    try {
      grants.push(await verifyConsentHop(candidate, { agentDid, serviceDid, now }));
    } catch {
      // Not a grant: left out, as if Helix had not returned it.
    }
  }
  return grants;
}

/** What the user is asked to open, from a challenge whose signature was checked. */
export interface ConsentPrompt {
  /** The link the user opens: the service's own consent page (it logs the user in first), or Helix's. */
  authorizationUrl: string;
  scopes: string[];
  /** Unix seconds: when the service stops waiting for this request. */
  expiresAt: number;
  /** The service's own words for the request. */
  message: string;
  /** Consent that starts at the service: its Helix (checked against its DID document) and the challenge's start reference. */
  helixConsent?: { helixUrl: string; ref: string } | undefined;
}

/** Which user's grants, at which service. `user` is the agent's own label for the person it acts for (none only for calls that needed no consent). */
export interface ConsentGrantKey {
  serviceDid: string;
  user?: string | undefined;
}

/**
 * The grants an agent holds, in memory, per user and service: a cache.
 * Nothing is written anywhere. After a restart {@link callWithConsent} reads
 * the person's live grants back from Helix, where it filed them under its own
 * label for that person when it picked them up. A grant past its `validUntil`
 * is forgotten.
 */
export class ConsentGrants {
  readonly #grants = new Map<string, ConsentHop>();
  readonly #pending = new Map<string, ConsentPrompt>();
  readonly #clock: () => number;

  constructor(options: { clock?: (() => number) | undefined } = {}) {
    this.#clock = options.clock ?? Date.now;
  }

  static #key(key: ConsentGrantKey): string {
    return JSON.stringify([key.serviceDid, key.user ?? '']);
  }

  /** The grant held for this user at this service, while it is still valid. */
  get(key: ConsentGrantKey): ConsentHop | undefined {
    const id = ConsentGrants.#key(key);
    const grant = this.#grants.get(id);
    if (grant !== undefined && Date.parse(grant.validUntil) <= this.#clock()) this.#grants.delete(id);
    return this.#grants.get(id);
  }

  /** Keeps `grant` for this user at this service; a request the user was still deciding on is closed. */
  put(key: ConsentGrantKey, grant: ConsentHop): void {
    const id = ConsentGrants.#key(key);
    this.#grants.set(id, grant);
    this.#pending.delete(id);
  }

  /** Forgets the grant (the service refused it, or the user withdrew). */
  drop(key: ConsentGrantKey): void {
    this.#grants.delete(ConsentGrants.#key(key));
  }

  /** The link the user was given and has not answered yet, until the service stops waiting for it. */
  pending(key: ConsentGrantKey): ConsentPrompt | undefined {
    const id = ConsentGrants.#key(key);
    const prompt = this.#pending.get(id);
    if (prompt !== undefined && prompt.expiresAt * 1000 <= this.#clock()) this.#pending.delete(id);
    return this.#pending.get(id);
  }

  /** Remembers the link the user was given, or (undefined) forgets it. */
  setPending(key: ConsentGrantKey, prompt: ConsentPrompt | undefined): void {
    const id = ConsentGrants.#key(key);
    if (prompt === undefined) this.#pending.delete(id);
    else this.#pending.set(id, prompt);
  }
}

export interface CallWithConsentOptions {
  /** The agent's Signer. */
  signer: Signer;
  /** The service's DID: the audience of every proof, and the signer of its answers. */
  serviceDid: string;
  /**
   * Sends one signed `tools/call` and resolves the JSON-RPC `result`. It
   * throws when the service refuses the call; an error with `status` (or
   * `httpStatus`) 401 or 403 is read as "the service refused the grant".
   */
  send: (request: ProofRequest) => Promise<unknown>;
  /** Resolves the service's DID document, to check its signature on a consent challenge. */
  resolveDid: DidResolver | IDidResolver;
  /** The in-memory cache of grants; one per agent process. Default: a cache kept for this Signer. */
  grants?: ConsentGrants | undefined;
  /**
   * Your app's own id for the person the agent acts for. Helix doesn't create
   * an account for them. Each grant is kept under (this person, this
   * service), sent on later calls until it ends, and filed at Helix under this
   * id (a salted hash) when picked up, so it comes back after a restart. A
   * grant filed under another id, or under none, is never used for this
   * person. Calls the service accepts without consent need none; once it asks
   * for user consent, none throws ConsentFlowError `for_user_required` before
   * anything else is done.
   */
  appUserId?: string | undefined;
  /** @deprecated Use `appUserId` (this is its earlier name). */
  forUser?: string | undefined;
  /** @deprecated Use `appUserId` (this is its earliest name). */
  user?: string | undefined;
  /** Called with the link the user must open, once, when the service asks for consent and Helix holds no grant. */
  onAuthorizationRequired?: ((prompt: ConsentPrompt) => void | Promise<void>) | undefined;
  /**
   * Wait for the user to decide (default true), then send the call again.
   * False returns `authorization_required` at once: the next call for the
   * same user and service picks the grant up once the user approved.
   */
  waitForUser?: boolean | undefined;
  /** How long to wait for the user; default 300,000 ms. */
  timeoutMs?: number | undefined;
  intervalMs?: number | undefined;
  fetch?: ConsentFetch | undefined;
  sleep?: ((ms: number) => Promise<void>) | undefined;
  clock?: (() => number) | undefined;
}

export type CallWithConsentResult =
  | { status: 'ok'; /** The JSON-RPC result of the call. */ response: unknown; /** The grant the call carried, when it carried one. */ grant?: ConsentHop }
  | ({ status: 'authorization_required' } & ConsentPrompt);

const defaultGrants = new WeakMap<Signer, ConsentGrants>();

function grantsOf(options: CallWithConsentOptions): ConsentGrants {
  if (options.grants !== undefined) return options.grants;
  let grants = defaultGrants.get(options.signer);
  if (grants === undefined) {
    grants = new ConsentGrants({ clock: options.clock });
    defaultGrants.set(options.signer, grants);
  }
  return grants;
}

const isRefusal = (error: unknown): boolean => {
  const status = (error as { status?: unknown; httpStatus?: unknown } | undefined)?.status ?? (error as { httpStatus?: unknown } | undefined)?.httpStatus;
  return status === 401 || status === 403;
};

/**
 * One tool call on a user's behalf, with the consent loop inside.
 *
 * 1. The call is sent with a request proof and the grant held for this user
 *    at this service, when there is one. A grant the service refuses is
 *    forgotten and the call is sent once more without it.
 * 2. When the service answers `needs_authorization`, its signature on that
 *    answer is checked first. Then Helix is asked for a grant the user
 *    already gave that covers the request (a restart loses nothing).
 * 3. With none, `onAuthorizationRequired` gets the link. By default the call
 *    waits for the user and sends the call again with the new grant;
 *    `waitForUser: false` returns `authorization_required` instead, and the
 *    next call picks the grant up.
 *
 * Throws ConsentFlowError when the user declined or did not decide in time,
 * and what `send` throws when the service refuses the call itself.
 */
export async function callWithConsent(call: ToolCallParams, options: CallWithConsentOptions): Promise<CallWithConsentResult> {
  const user = appUserIdOf(options);
  const grants = grantsOf(options);
  const key: ConsentGrantKey = { serviceDid: options.serviceDid, ...(user === undefined ? {} : { user }) };
  const now = (): number => (options.clock ?? Date.now)();
  const agentDid = options.signer.did;
  const verifyOptions = { agentDid, serviceDid: options.serviceDid };
  const signed = (grant: ConsentHop | undefined): Promise<ProofRequest> =>
    withRequestProof({ method: 'tools/call', params: call as unknown as Record<string, unknown> }, options.signer, {
      audience: options.serviceDid,
      now: now(),
      ...(grant === undefined ? {} : { chain: [grant] }),
    });
  const attempt = async (grant: ConsentHop | undefined): Promise<{ request: ProofRequest; response: unknown }> => {
    const request = await signed(grant);
    return { request, response: await options.send(request) };
  };
  const done = (response: unknown, grant: ConsentHop | undefined): CallWithConsentResult => ({ status: 'ok', response, ...(grant === undefined ? {} : { grant }) });
  const waiting = (prompt: ConsentPrompt): CallWithConsentResult => ({ status: 'authorization_required', ...prompt });
  /** Sends the call with a grant just obtained; the service has no reason left to ask. */
  const sendWith = async (grant: ConsentHop): Promise<CallWithConsentResult> => {
    await grants.put(key, grant);
    return done((await attempt(grant)).response, grant);
  };
  /** Where the user's answer to `prompt` is read: the request made for the challenge, or (a Helix page link) that request. */
  const answerTo = async (prompt: ConsentPrompt): Promise<ConsentResult | undefined> =>
    prompt.helixConsent !== undefined
      ? findChallengeConsent({ signer: options.signer, serviceDid: options.serviceDid, helixConsent: prompt.helixConsent, appUserId: requireAppUserId(user), fetch: options.fetch, now: now() })
      : fetchConsentResult(prompt.authorizationUrl, options.fetch ?? defaultFetch);

  let held = await grants.get(key);
  if (held === undefined) {
    // The user was handed a link earlier: has it been answered?
    const pending = await grants.pending(key);
    if (pending !== undefined) {
      const result = await answerTo(pending).catch(() => null);
      if (result?.status === 'approved' && result.hop !== undefined) {
        held = await verifyConsentHop(result.hop, { ...verifyOptions, now: now() });
        await grants.put(key, held);
      } else if (result === null || (result !== undefined && result.status !== 'pending')) {
        await grants.setPending(key, undefined);
      } else {
        // Still deciding (or not started at the service yet): the same link, and the service is not asked again.
        return waiting(pending);
      }
    }
  }

  let sent: { request: ProofRequest; response: unknown };
  try {
    sent = await attempt(held);
  } catch (error) {
    if (held === undefined || !isRefusal(error)) throw error;
    // The grant ended early (withdrawn, or the service's clock is ahead): forget it and ask as if there were none.
    await grants.drop(key);
    held = undefined;
    sent = await attempt(undefined);
  }
  if (!isNeedsAuthorization(sent.response)) return done(sent.response, held);
  // Consent asked for: the person's id files and finds the grant, so there is no going on without one.
  const appUserId = requireAppUserId(user);

  // The service's signature over the challenge, checked before its link is trusted or shown.
  const { challenge } = await handleNeedsAuthorization(sent.response, options.serviceDid, options.resolveDid, { request: sent.request as { method: string; params: Record<string, unknown> }, now: now() });
  if (held !== undefined) await grants.drop(key);
  // The Helix the challenge names, only once the service's DID document agrees.
  if (challenge.helixConsent !== undefined) await verifyServiceHelix(options.serviceDid, challenge.helixConsent.helixUrl, options.resolveDid);
  const prompt: ConsentPrompt = {
    authorizationUrl: challenge.authorizationUrl,
    scopes: challenge.scopes,
    expiresAt: challenge.expiresAt,
    message: challenge.message,
    ...(challenge.helixConsent !== undefined ? { helixConsent: challenge.helixConsent } : {}),
  };
  if (prompt.helixConsent !== undefined) {
    // Nothing cached for this person here (a restart, say): the grants this agent filed at the service's Helix
    // under its id for the person. One that covers the request is used, with no prompt; no other id's.
    const filed = await findFiledConsentGrants({ helixUrl: prompt.helixConsent.helixUrl, signer: options.signer, serviceDid: options.serviceDid, appUserId, fetch: options.fetch, now: now() }).catch(() => []);
    const covering = filed.find((grant) => prompt.scopes.every((scope) => grant.credentialSubject.allowedAction.includes(scope)));
    if (covering !== undefined) return sendWith(covering);
  }
  if (prompt.helixConsent === undefined) {
    // A Helix consent page link: a grant the user already gave that covers this request needs no asking.
    const [existing] = await findConsentGrants({ ...verifyOptions, signer: options.signer, authorizationUrl: prompt.authorizationUrl, fetch: options.fetch, now: now() }).catch(() => []);
    if (existing !== undefined) return sendWith(existing);
  }

  await grants.setPending(key, prompt);
  await options.onAuthorizationRequired?.(prompt);
  if (options.waitForUser === false) return waiting(prompt);
  let approved: ApprovedConsent;
  try {
    approved =
      prompt.helixConsent !== undefined
        ? await awaitChallengeConsent({ signer: options.signer, serviceDid: options.serviceDid, helixConsent: prompt.helixConsent, appUserId, fetch: options.fetch, intervalMs: options.intervalMs, timeoutMs: options.timeoutMs, sleep: options.sleep })
        : await awaitConsentHop(prompt.authorizationUrl, { ...verifyOptions, fetch: options.fetch, intervalMs: options.intervalMs, timeoutMs: options.timeoutMs, sleep: options.sleep });
  } catch (error) {
    // Declined, expired or timed out: the link is spent either way for this call.
    if (!(error instanceof ConsentFlowError) || error.reason !== ConsentReasons.TIMEOUT) await grants.setPending(key, undefined);
    throw error;
  }
  return sendWith(approved.hop);
}
