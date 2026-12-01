// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

/**
 * The retry half of user consent in the middleware: the credential a retry
 * carries (the signed root hop the user's own did:key signed on Helix's
 * consent page, or a chain under it) is verified in full by this service's
 * local verifier (signatures from the DIDs, status lists live, the card,
 * attenuation), must delegate to the agent the resume token was issued to,
 * and grants what the verifier derives. Completing consent alone never
 * authorises a call.
 *
 * Asking for consent starts at the service: see `createServiceLoginConsent`
 * (the service logs its user in, then sends them to Helix's page with a pass).
 */

import type { RetryAuthorization, RetryAuthorizer, RetryAuthorizerInput } from './needs-authorization.js';
import type { LocalVerifier } from './verify-locally.js';

/**
 * The L3-E retry authorizer over the local verifier: the retry's credential
 * (one hop or a chain, root first) is verified in full, without a request
 * proof of its own (the retried call's proof authenticated the agent), with
 * every status read live; it must delegate to the agent the token was issued
 * to. Grants the verifier's effective scopes.
 */
export function consentRetryAuthorizer(verifier: Pick<LocalVerifier, 'verify'>): RetryAuthorizer {
  return async (input: RetryAuthorizerInput): Promise<RetryAuthorization> => {
    const chain = Array.isArray(input.credential) ? input.credential : [input.credential];
    const result = await verifier.verify({ proof: undefined, chain }, { requireProof: false, liveStatus: true });
    if (!result.ok) throw new Error(`the delegation did not verify: ${result.reasons.join(', ')}`);
    if (result.agentDid !== input.agentDid) throw new Error(`the delegation is for ${String(result.agentDid)}, not ${input.agentDid}`);
    return { scopes: result.effectiveScopes };
  };
}
