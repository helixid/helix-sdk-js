// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The retry half of user consent in the middleware: a retry's credential is verified in full by the local
// verifier before it grants anything.
import { describe, expect, it, vi } from 'vitest';
import type { kyaos } from '@helixid/sdk-js';
import { consentRetryAuthorizer } from '../src/helix-consent.js';

const AGENT = 'did:web:helix.example:agents:bb';

describe('consentRetryAuthorizer', () => {
  const token = { agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'], expiresAt: Date.now() + 1000 };
  const result = (overrides: Partial<kyaos.verifier.VerifierResult>): kyaos.verifier.VerifierResult => ({
    ok: true,
    level: 'L2',
    effectiveScopes: ['orders:read'],
    reasons: [],
    messages: [],
    chainSummary: {} as never,
    agentDid: AGENT,
    proofFloor: false,
    capabilities: {} as never,
    fresh: true,
    warnings: [],
    ...overrides,
  });

  it('verifies the hop as a chain without a proof, statuses live, and grants what the verifier derives', async () => {
    const verify = vi.fn(async () => result({}));
    const authorize = consentRetryAuthorizer({ verify });
    expect(await authorize({ credential: { id: 'hop' }, token, agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'] })).toEqual({ scopes: ['orders:read'] });
    expect(verify).toHaveBeenCalledWith({ proof: undefined, chain: [{ id: 'hop' }] }, { requireProof: false, liveStatus: true });
    await authorize({ credential: [{ id: 'root' }, { id: 'leaf' }], token, agentDid: AGENT, tool: 'list_orders', scopes: ['orders:read'] });
    expect(verify).toHaveBeenLastCalledWith({ proof: undefined, chain: [{ id: 'root' }, { id: 'leaf' }] }, { requireProof: false, liveStatus: true });
  });

  it('refuses a chain that does not verify or delegates to another agent', async () => {
    await expect(consentRetryAuthorizer({ verify: async () => result({ ok: false, reasons: ['status_revoked'] as never }) })({ credential: {}, token, agentDid: AGENT, tool: 't', scopes: [] })).rejects.toThrow(/status_revoked/);
    await expect(consentRetryAuthorizer({ verify: async () => result({ agentDid: 'did:web:other' }) })({ credential: {}, token, agentDid: AGENT, tool: 't', scopes: [] })).rejects.toThrow(/not did:web/);
  });
});
