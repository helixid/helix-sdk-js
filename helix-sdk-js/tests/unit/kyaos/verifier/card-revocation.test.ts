// Copyright 2026 DgVerse LLP
// The card's own revocation entry (SPEC-ENTITY-CARD §10.3; Cleanup, Harish's pick A): the paths the
// shared fixtures do not reach. A missing status seam, a checker that throws, a verdict with no code.
import { describe, expect, it } from 'vitest';
import { verifier } from '../../../../src/core/kyaos/index.js';
import { fixtureSeams, haveVerifierFixtures, loadCases, loadEnvironment } from './harness.js';

describe.skipIf(!haveVerifierFixtures)("the card's revocation entry", () => {
  const env = haveVerifierFixtures ? loadEnvironment() : (undefined as never);
  const live = haveVerifierFixtures ? loadCases()['status']!.find((entry) => entry.name === 'live_card')! : (undefined as never);
  const run = (seams: Partial<verifier.VerifierSeams>, withChain = true) =>
    verifier.verify((withChain ? live.input : { ...live.input, chain: undefined }) as never, { ...fixtureSeams(env, live.seams, live.now), ...seams }, live.options as never);

  it('is read through the revocation seam, and the call stays fresh when it is read live', async () => {
    const seen: unknown[] = [];
    const result = await run({ checkRevocation: async (credential) => (seen.push(credential), { revoked: false, fresh: true }) });
    expect(result).toMatchObject({ ok: true, fresh: true });
    const card = live.input.card as { id: string; revocation: Record<string, string> };
    expect(seen).toContainEqual({ issuer: card.id, credentialStatus: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', ...card.revocation } });
  });

  it('is read live when the tool demands it (liveStatus)', async () => {
    const contexts: unknown[] = [];
    const card = live.input.card as { id: string };
    const result = await verifier.verify(live.input as never, { ...fixtureSeams(env, live.seams, live.now), checkRevocation: async (credential, context) => ((credential as { issuer: string }).issuer === card.id && contexts.push(context), { revoked: false, fresh: true }) }, { ...(live.options as object), liveStatus: true } as never);
    expect(result.ok).toBe(true);
    expect(contexts).toEqual([expect.objectContaining({ live: true })]);
  });

  it('refuses when no status seam can read it, when the checker throws, and as status_revoked when a verdict names no code', async () => {
    // No chain, so the card's own entry is the first status read.
    const missing = await run({ fetchStatusList: undefined, checkRevocation: undefined }, false);
    expect([missing.reasons[0], missing.messages[0]]).toEqual([verifier.ReasonCodes.STATUS_SEAM_MISSING, "no fetchStatusList seam: the card's revocation entry cannot be read"]);
    const hopsOk = { revoked: false, fresh: true } as const;
    const throwing = await run({ checkRevocation: async (credential) => { if ((credential as { issuer: string }).issuer === (live.input.card as { id: string }).id) throw new Error('boom'); return hopsOk; } });
    expect([throwing.ok, throwing.reasons[0]]).toEqual([false, verifier.ReasonCodes.STATUS_UNAVAILABLE]);
    const bare = await run({ checkRevocation: async (credential) => ((credential as { issuer: string }).issuer === (live.input.card as { id: string }).id ? { revoked: true, fresh: false } : hopsOk) });
    expect([bare.reasons[0], bare.messages[0]]).toEqual([verifier.ReasonCodes.STATUS_REVOKED, "the card's revocation entry: revoked"]);
  });
  // Harish, 2026-11-28: the account issues the agent's identity credential, so the list behind the
  // card is kept by the controller the agent's DID document names.
  describe('kept by the controller of the DID document', () => {
    const card = (): { id: string; revocation: Record<string, string> } => live.input.card as { id: string; revocation: Record<string, string> };
    const controlledBy = (controller: unknown): Partial<verifier.VerifierSeams> => {
      const base = fixtureSeams(env, live.seams, live.now);
      return {
        resolveDid: async (did) => {
          const document = await base.resolveDid!(did);
          return did === card().id && document ? { ...document, controller } : document;
        },
      };
    };
    const account = 'did:web:api.example.com:accounts:a1';
    const other = 'did:web:api.example.com:accounts:a2';

    it('reads the entry as the controller\'s, not the agent\'s', async () => {
      const issuers: string[] = [];
      const result = await run({ ...controlledBy(account), checkRevocation: async (credential) => (issuers.push((credential as { issuer: string }).issuer), { revoked: false, fresh: true }) });
      expect(result).toMatchObject({ ok: true, fresh: true });
      expect(issuers).toContain(account);
      expect(issuers).not.toContain(card().id);
    });

    it('with several controllers, accepts the list one of them signed and refuses when none did', async () => {
      const mismatch = { revoked: true, fresh: false, code: verifier.ReasonCodes.STATUS_LIST_MISMATCH, message: 'signed by someone else' } as const;
      const asked: string[] = [];
      const second = await run({
        ...controlledBy([other, account, account]),
        checkRevocation: async (credential) => {
          const issuer = (credential as { issuer: string }).issuer;
          if (issuer !== other && issuer !== account) return { revoked: false, fresh: true };
          asked.push(issuer);
          return issuer === account ? { revoked: false, fresh: true } : mismatch;
        },
      });
      expect(second.ok).toBe(true);
      expect(asked).toEqual([other, account]);
      const none = await run({
        ...controlledBy([other, account]),
        checkRevocation: async (credential) => ([other, account].includes((credential as { issuer: string }).issuer) ? mismatch : { revoked: false, fresh: true }),
      });
      expect([none.ok, none.reasons[0], none.messages[0]]).toEqual([false, verifier.ReasonCodes.STATUS_LIST_MISMATCH, "the card's revocation entry: signed by someone else"]);
      // A revoked entry on the first controller's list is final: the next controller is not asked.
      const stopped: string[] = [];
      const revoked = await run({
        ...controlledBy([other, account]),
        checkRevocation: async (credential) => {
          const issuer = (credential as { issuer: string }).issuer;
          if (issuer !== other && issuer !== account) return { revoked: false, fresh: true };
          stopped.push(issuer);
          return { revoked: true, fresh: true, code: verifier.ReasonCodes.STATUS_REVOKED, message: 'revoked' };
        },
      });
      expect([revoked.ok, revoked.reasons[0], stopped]).toEqual([false, verifier.ReasonCodes.STATUS_REVOKED, [other]]);
    });

    it('falls back to the agent\'s own DID when the document names no controller or cannot be read', async () => {
      const agent = 'did:web:agent.example.com';
      expect(await verifier.cardListIssuers(agent, undefined)).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => null)).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => ({ id: agent }))).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => { throw new Error('unreachable'); })).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => ({ id: agent, controller: 'not-a-did' }))).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => ({ id: agent, controller: [42, ''] }))).toEqual([agent]);
      expect(await verifier.cardListIssuers(agent, async () => ({ id: agent, controller: account }))).toEqual([account]);
      expect(await verifier.cardListIssuers(agent, async () => ({ id: agent, controller: [account, other, account] }))).toEqual([account, other]);
    });
  });
});
