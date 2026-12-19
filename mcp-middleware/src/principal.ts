// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

import type { kyaos } from '@helixid/sdk-js';

/** The four ways a caller can be identified. */
export type PrincipalAuthMethod = 'kyaos' | 'helix-oauth' | 'oauth' | 'legacy';

/** The auth methods whose caller is a verified agent: a DID HelixID vouches for. */
export const VERIFIED_AUTH_METHODS: readonly PrincipalAuthMethod[] = Object.freeze(['kyaos', 'helix-oauth']);

/**
 * One shape for every identified caller, however it got in:
 *
 * | | kyaos | helix-oauth | oauth | legacy |
 * |---|---|---|---|---|
 * | `id` | agent DID | agent DID (`act.sub`) | `oauth:<iss>#<sub>` | `legacy:<principalId>` |
 * | `verifiedAgent` | true | true | false | false |
 * | `agentDid` | the proof's DID | `act.sub` | – | – |
 * | `subject` | – | `sub` (the provider's user, hashed) | `sub` | – |
 * | `issuer` / `clientId` | – | HelixID / the client | `iss` / `client_id` | – |
 * | `credentialId` | the chain's root, if any | the consent grant | – | – |
 */
export interface HelixPrincipal {
  authMethod: PrincipalAuthMethod;
  /** A stable id for the caller, unique across auth methods. */
  id: string;
  /** True for a KYA-OS agent or a HelixID OAuth agent: what `credentialsRequired` asks for. */
  verifiedAgent: boolean;
  /** The scopes the caller holds for this call. */
  scopes: string[];
  agentDid?: string;
  subject?: string;
  issuer?: string;
  clientId?: string;
  credentialId?: string;
  /** KYA-OS callers: the level the local verifier derived, and the proof's assurance. */
  level?: kyaos.verifier.ConformanceLevel;
  proofAssurance?: kyaos.verifier.ProofAssurance;
  /** Legacy callers: what the provider's validator said about the key (never the key). */
  legacy?: { principalId: string; label?: string };
}

/** What `principalOf` reads from an authorized caller. */
export interface PrincipalSource {
  authMethod: PrincipalAuthMethod | 'none';
  scopes: string[];
  agentDid?: string | undefined;
  oauthSubject?: string | undefined;
  oauthIssuer?: string | undefined;
  clientId?: string | undefined;
  credentialId?: string | undefined;
  legacyPrincipal?: string | undefined;
  legacyLabel?: string | undefined;
  level?: kyaos.verifier.ConformanceLevel | undefined;
  proofAssurance?: kyaos.verifier.ProofAssurance | undefined;
  chain?: unknown[] | undefined;
}

/** The id of a chain's root credential, when it has one. */
function rootIdOf(chain: unknown[] | undefined): string | undefined {
  const root = chain?.[0];
  const id = typeof root === 'object' && root !== null ? (root as { id?: unknown }).id : undefined;
  return typeof id === 'string' && id.length > 0 ? id : undefined;
}

/** The principal of an identified caller; undefined for `none` (an open method). */
export function principalOf(caller: PrincipalSource): HelixPrincipal | undefined {
  const scopes = [...caller.scopes];
  switch (caller.authMethod) {
    case 'kyaos': {
      const credentialId = rootIdOf(caller.chain);
      return {
        authMethod: 'kyaos',
        id: caller.agentDid ?? 'kyaos:unknown',
        verifiedAgent: true,
        scopes,
        ...(caller.agentDid === undefined ? {} : { agentDid: caller.agentDid }),
        ...(credentialId === undefined ? {} : { credentialId }),
        ...(caller.level === undefined ? {} : { level: caller.level }),
        ...(caller.proofAssurance === undefined ? {} : { proofAssurance: caller.proofAssurance }),
      };
    }
    case 'helix-oauth':
      return {
        authMethod: 'helix-oauth',
        id: caller.agentDid as string,
        verifiedAgent: true,
        scopes,
        agentDid: caller.agentDid as string,
        ...(caller.oauthSubject === undefined ? {} : { subject: caller.oauthSubject }),
        ...(caller.oauthIssuer === undefined ? {} : { issuer: caller.oauthIssuer }),
        ...(caller.clientId === undefined ? {} : { clientId: caller.clientId }),
        ...(caller.credentialId === undefined ? {} : { credentialId: caller.credentialId }),
      };
    case 'oauth':
      return {
        authMethod: 'oauth',
        id: `oauth:${caller.oauthIssuer ?? ''}#${caller.oauthSubject ?? ''}`,
        verifiedAgent: false,
        scopes,
        ...(caller.oauthSubject === undefined ? {} : { subject: caller.oauthSubject }),
        ...(caller.oauthIssuer === undefined ? {} : { issuer: caller.oauthIssuer }),
        ...(caller.clientId === undefined ? {} : { clientId: caller.clientId }),
      };
    case 'legacy':
      return {
        authMethod: 'legacy',
        id: `legacy:${caller.legacyPrincipal ?? ''}`,
        verifiedAgent: false,
        scopes,
        legacy: { principalId: caller.legacyPrincipal ?? '', ...(caller.legacyLabel === undefined ? {} : { label: caller.legacyLabel }) },
      };
    default:
      return undefined;
  }
}
