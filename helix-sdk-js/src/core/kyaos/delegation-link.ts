// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

/**
 * Builds and signs one delegation link in the SDK (Harish, 2026-11-28): the
 * first link of a hand-off is signed by the agent that starts it, with its
 * own Signer, and travels inside the request. Helix signs nothing here. The
 * same credential helix-core's `buildDelegationHop` and helix-sdk-py's
 * `build_delegation_hop` build, byte for byte for the same input.
 *
 * Every link says who the chain acts on behalf of: `onBehalfOf` is the DID
 * that issued the first link, `issuerType` is what this link's issuer is. A
 * service checks both against the signatures and, for a first link issued by
 * an agent, that the agent is not revoked and holds every scope it hands on.
 */

import { randomUUID } from 'node:crypto';
import { signDataIntegrity, type HopStatusEntry } from '../custody/reissue.js';
import type { Signer } from './signer.js';
import { LINK_ISSUER_TYPES, credentialSchemaViolations, type Caveat, type LinkIssuerType, type SignedDelegationHop } from './verifier/credentials.js';

/** The three contexts every delegation link carries (SPEC.md §6.10). */
export const DELEGATION_LINK_CONTEXT = ['https://www.w3.org/ns/credentials/v2', 'https://w3id.org/security/zcap/v1', 'https://kya-os.org/ns/delegation/v1'] as const;

export interface BuildDelegationHopInput {
  /** The delegate DID: who may use the link. */
  invoker: string;
  /** The parent capability id; for a first link, the `invocationTarget` itself ({@link firstLinkInput}). */
  parentCapability: string;
  /** The service's DID, constant along the chain. */
  invocationTarget: string;
  /** The scopes handed on. Never more than the parent allowed, nor more than the signer holds. */
  allowedAction: readonly string[];
  caveats?: readonly Caveat[] | undefined;
  /** RFC 3339 with offset. */
  validUntil: string;
  /** The link's entry on the signer's own status list. */
  statusEntry: HopStatusEntry;
  /** The capability id, `credentialSubject.id`; default `urn:zcap:<uuid>`. The credential's `id` is the same value. */
  id?: string | undefined;
  validFrom?: string | undefined;
  /** The proof's `created`; default now. */
  proofCreated?: string | undefined;
  /** The DID that issued the first link of the chain; for a first link, the signer itself. */
  onBehalfOf?: string | undefined;
  /** What the signer is: `user` or `agent`. */
  issuerType?: LinkIssuerType | undefined;
}

/**
 * The input of a first link an agent signs to start a hand-off: its own
 * parent (a root), on behalf of the signing agent itself.
 */
export function firstLinkInput(input: Omit<BuildDelegationHopInput, 'parentCapability' | 'onBehalfOf' | 'issuerType'>, agentDid: string): BuildDelegationHopInput {
  return { ...input, parentCapability: input.invocationTarget, onBehalfOf: agentDid, issuerType: 'agent' };
}

const isDid = (value: unknown): value is string => typeof value === 'string' && /^did:.+$/.test(value);

/** One delegation link, signed by `signer` (its issuer) with `eddsa-jcs-2022`. Throws for an input the link schema would refuse. */
export async function buildDelegationHop(input: BuildDelegationHopInput, signer: Signer): Promise<SignedDelegationHop> {
  if (!isDid(input.invoker)) throw new Error('buildDelegationHop: invoker must be a DID');
  if (typeof input.parentCapability !== 'string' || input.parentCapability === '') throw new Error('buildDelegationHop: parentCapability is required');
  if (typeof input.invocationTarget !== 'string' || input.invocationTarget === '') throw new Error('buildDelegationHop: invocationTarget is required');
  if (!Array.isArray(input.allowedAction) || input.allowedAction.some((action) => typeof action !== 'string' || action === '')) {
    throw new Error('buildDelegationHop: allowedAction must be an array of non-empty strings');
  }
  if (typeof input.validUntil !== 'string') throw new Error('buildDelegationHop: validUntil is required');
  if (input.onBehalfOf !== undefined && !isDid(input.onBehalfOf)) throw new Error('buildDelegationHop: onBehalfOf must be a DID');
  if (input.issuerType !== undefined && !LINK_ISSUER_TYPES.includes(input.issuerType)) throw new Error('buildDelegationHop: issuerType must be user or agent');
  const id = input.id ?? `urn:zcap:${randomUUID()}`;
  const credential = {
    '@context': [...DELEGATION_LINK_CONTEXT],
    id,
    type: ['VerifiableCredential', 'DelegationCredential'],
    issuer: signer.did,
    ...(input.validFrom === undefined ? {} : { validFrom: input.validFrom }),
    validUntil: input.validUntil,
    credentialSubject: {
      id,
      invoker: input.invoker,
      parentCapability: input.parentCapability,
      invocationTarget: input.invocationTarget,
      allowedAction: [...input.allowedAction],
      ...(input.caveats === undefined ? {} : { caveats: input.caveats.map((caveat) => ({ ...caveat })) }),
      ...(input.onBehalfOf === undefined ? {} : { onBehalfOf: input.onBehalfOf }),
      ...(input.issuerType === undefined ? {} : { issuerType: input.issuerType }),
    },
    credentialStatus: { ...input.statusEntry },
  };
  const signed = await signDataIntegrity(credential, signer, input.proofCreated);
  const violations = credentialSchemaViolations('hop', signed);
  if (violations.length > 0) {
    throw new Error(`buildDelegationHop: ${violations.map((violation) => `${violation.path}: ${violation.message}`).join('; ')}`);
  }
  return signed as unknown as SignedDelegationHop;
}
