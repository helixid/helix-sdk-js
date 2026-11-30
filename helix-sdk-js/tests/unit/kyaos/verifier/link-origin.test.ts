// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// Who a chain acts on behalf of (Harish, 2026-11-28): each link's onBehalfOf and issuerType, the
// first link's issuer against what it says it is, and the starting-agent check of a hand-off.
// Chains are signed here with the shared fixture keys, so the proof, request and cards are the
// fixture's own.
import * as ed25519 from '@noble/ed25519';
import { describe, expect, it } from 'vitest';
import { buildDelegationHop, firstLinkInput, verifier, type BuildDelegationHopInput } from '../../../../src/core/kyaos/index.js';
import { signDataIntegrity } from '../../../../src/core/custody/reissue.js';
import { fixtureSeams, haveVerifierFixtures, loadCases, loadEnvironment } from './harness.js';

type Hop = verifier.SignedDelegationHop;
const { ReasonCodes, linkOriginProblems } = verifier;

describe.skipIf(!haveVerifierFixtures)('who a chain acts on behalf of', () => {
  const env = haveVerifierFixtures ? loadEnvironment() : (undefined as never);
  const base = haveVerifierFixtures ? loadCases()['valid']!.find((entry) => entry.name === 'two_hop_chain')! : (undefined as never);
  const did = (name: string): string => env.keys[name]!.did;
  const signerOf = (name: string) => {
    const key = env.keys[name]!;
    const seed = Buffer.from(key.private_key_hex, 'hex').subarray(-32);
    return { did: key.did, kid: key.kid.split('#')[1]!, sign: async (data: Uint8Array) => ed25519.sign(data, seed) };
  };
  const [fixtureRoot, fixtureLeaf] = (haveVerifierFixtures ? base.input.chain : []) as Hop[];
  const SERVICE = haveVerifierFixtures ? (base.options['expectedAudience'] as string) : '';

  /** A link signed by a fixture key, on that key's own fixture status list. */
  const link = (issuer: 'owner' | 'parent', input: Partial<BuildDelegationHopInput> & Pick<BuildDelegationHopInput, 'invoker' | 'allowedAction'>): Promise<Hop> =>
    buildDelegationHop(
      {
        parentCapability: SERVICE,
        invocationTarget: SERVICE,
        validUntil: '2026-12-01T00:00:00Z',
        statusEntry: (issuer === 'owner' ? fixtureRoot : fixtureLeaf)!.credentialStatus as never,
        proofCreated: '2026-05-01T00:00:00Z',
        ...input,
      },
      signerOf(issuer),
    );

  /** The fixture's agent card, re-made for another DID with capabilities the Helix fixture issuer attests. */
  const cardFor = async (name: string, capabilities: string[], extra: Record<string, unknown> = {}, depth: number | null = 3): Promise<Record<string, unknown>> => {
    const { responsibleParty: _party, ...template } = env.cards['attested'] as { capabilities: Array<{ attestations: Array<{ vc: Record<string, unknown> }> }> } & Record<string, unknown>;
    void _party;
    const { proof: _proof, ...vc } = template.capabilities[0]!.attestations[0]!.vc;
    void _proof;
    const attested = await Promise.all(
      capabilities.map(async (capability, index) => ({
        name: capability,
        attestations: [
          {
            vc: await signDataIntegrity(
              { ...vc, id: `urn:uuid:00000000-0000-4000-8000-0000000f9${index}01`, credentialSubject: { id: did(name), capability, ...(depth === null ? {} : { maxDelegationDepth: depth + index }) } },
              signerOf('helix'),
              '2026-05-01T00:00:00Z',
            ),
          },
        ],
      })),
    );
    return { ...template, id: did(name), kid: env.keys[name]!.kid, capabilities: attested, ...extra };
  };

  /** Verifies `chain` for the fixture's request, with the cards each DID publishes. */
  const run = (chain: Hop[], cards: Record<string, unknown>, options: Record<string, unknown> = {}, seams: Partial<verifier.VerifierSeams> = {}) =>
    verifier.verify(
      { ...(base.input as object), chain, card: undefined } as never,
      { ...fixtureSeams(env, base.seams, base.now), resolveCard: async (subject: string) => cards[subject], ...seams },
      { ...(base.options as object), ...options } as never,
    );

  describe('linkOriginProblems', () => {
    it('passes links that carry neither field unless they are required', () => {
      expect(linkOriginProblems([fixtureRoot!, fixtureLeaf!])).toEqual([]);
      expect(linkOriginProblems([fixtureRoot!, fixtureLeaf!], true)).toEqual(['hop 0: names neither onBehalfOf nor issuerType', 'hop 1: names neither onBehalfOf nor issuerType']);
      expect(linkOriginProblems([])).toEqual([]);
    });

    it('names a half-stated link, a wrong onBehalfOf, and a user below the first link', () => {
      const withSubject = (hop: Hop, members: Record<string, unknown>): Hop => ({ ...hop, credentialSubject: { ...hop.credentialSubject, ...members } }) as Hop;
      const owner = fixtureRoot!.issuer;
      expect(linkOriginProblems([withSubject(fixtureRoot!, { onBehalfOf: owner, issuerType: 'user' }), withSubject(fixtureLeaf!, { onBehalfOf: owner, issuerType: 'agent' })])).toEqual([]);
      expect(linkOriginProblems([withSubject(fixtureRoot!, { issuerType: 'user' })])).toEqual(['hop 0: carries issuerType without onBehalfOf']);
      expect(linkOriginProblems([withSubject(fixtureRoot!, { onBehalfOf: owner })])).toEqual(['hop 0: carries onBehalfOf without issuerType']);
      expect(linkOriginProblems([withSubject(fixtureRoot!, { onBehalfOf: did('stranger'), issuerType: 'user' })])).toEqual([`hop 0: onBehalfOf ${did('stranger')} is not the first link's issuer ${owner}`]);
      expect(linkOriginProblems([withSubject(fixtureRoot!, { onBehalfOf: owner, issuerType: 'user' }), withSubject(fixtureLeaf!, { onBehalfOf: fixtureLeaf!.issuer, issuerType: 'user' })])).toEqual([
        `hop 1: onBehalfOf ${fixtureLeaf!.issuer} is not the first link's issuer ${owner}`,
        'hop 1: a link under another is issued by an agent, not a user',
      ]);
    });
  });

  describe('buildDelegationHop', () => {
    it('signs a link that passes the link schema and its own proof, with the two fields where given', async () => {
      const first = await link('parent', firstLinkInput({ invoker: did('agent'), invocationTarget: SERVICE, allowedAction: ['read:orders'], validUntil: '2026-12-01T00:00:00Z', statusEntry: fixtureLeaf!.credentialStatus as never }, did('parent')));
      expect(first.issuer).toBe(did('parent'));
      expect(first.credentialSubject).toMatchObject({ id: first.id, invoker: did('agent'), parentCapability: SERVICE, invocationTarget: SERVICE, allowedAction: ['read:orders'], onBehalfOf: did('parent'), issuerType: 'agent' });
      expect(first.id).toMatch(/^urn:zcap:/);
      expect(verifier.credentialSchemaViolations('hop', first)).toEqual([]);
      expect((await verifier.verifyDataIntegrity(first as never, async (subject) => (env.did_documents[subject] as never) ?? null)).ok).toBe(true);
      const plain = await link('owner', { invoker: did('parent'), allowedAction: ['read:orders'], id: 'urn:zcap:fixed', validFrom: '2026-01-01T00:00:00Z', caveats: [{ type: 'ValidUntil', date: '2026-11-01T00:00:00Z' }] });
      expect(plain.credentialSubject).not.toHaveProperty('onBehalfOf');
      expect(plain).toMatchObject({ id: 'urn:zcap:fixed', validFrom: '2026-01-01T00:00:00Z', credentialSubject: { caveats: [{ type: 'ValidUntil', date: '2026-11-01T00:00:00Z' }] } });
    });

    it('refuses an input the link schema would refuse', async () => {
      const ok = { invoker: did('agent'), allowedAction: ['read:orders'] };
      await expect(link('owner', { ...ok, invoker: 'agent' })).rejects.toThrow(/invoker must be a DID/);
      await expect(link('owner', { ...ok, parentCapability: '' })).rejects.toThrow(/parentCapability is required/);
      await expect(link('owner', { ...ok, invocationTarget: '' })).rejects.toThrow(/invocationTarget is required/);
      await expect(link('owner', { ...ok, allowedAction: [''] })).rejects.toThrow(/allowedAction/);
      await expect(link('owner', { ...ok, validUntil: undefined as never })).rejects.toThrow(/validUntil is required/);
      await expect(link('owner', { ...ok, onBehalfOf: 'someone' })).rejects.toThrow(/onBehalfOf must be a DID/);
      await expect(link('owner', { ...ok, issuerType: 'service' as never })).rejects.toThrow(/issuerType must be user or agent/);
      await expect(link('owner', { ...ok, validUntil: 'tomorrow' })).rejects.toThrow(/validUntil/);
      await expect(link('owner', { ...ok, statusEntry: { type: 'Other' } as never })).rejects.toThrow(/credentialStatus/);
    });
  });

  describe('a chain a user started (consent)', () => {
    const chain = async (): Promise<Hop[]> => {
      const root = await link('owner', { invoker: did('parent'), allowedAction: ['read:orders', 'write:orders'], validUntil: '2027-01-01T00:00:00Z', onBehalfOf: did('owner'), issuerType: 'user' });
      const leaf = await link('parent', { invoker: did('agent'), parentCapability: root.id, allowedAction: ['read:orders', 'write:orders'], onBehalfOf: did('owner'), issuerType: 'agent' });
      return [root, leaf];
    };

    it('verifies when the first link\'s issuer publishes no card, and says who the chain is for', async () => {
      const parentCard = await cardFor('parent', ['read:orders']);
      const result = await run(await chain(), { [did('agent')]: env.cards['attested'], [did('parent')]: parentCard });
      expect(result).toMatchObject({ ok: true, level: 'L3', effectiveScopes: ['read:orders', 'write:orders'] });
      expect(result.chainSummary).toMatchObject({ onBehalfOf: did('owner'), startedBy: 'user', responsibleParty: did('owner') });
      // Required: the same chain passes, and the fixture's own links (which name neither field) no longer do.
      expect((await run(await chain(), { [did('agent')]: env.cards['attested'], [did('parent')]: parentCard }, { requireLinkOrigin: true })).ok).toBe(true);
      const bare = await run([fixtureRoot!, fixtureLeaf!], { [did('agent')]: env.cards['attested'] }, { requireLinkOrigin: true });
      expect([bare.ok, bare.reasons]).toEqual([false, [ReasonCodes.LINK_ORIGIN_MISMATCH, ReasonCodes.LINK_ORIGIN_MISMATCH]]);
      expect((await run([fixtureRoot!, fixtureLeaf!], { [did('agent')]: env.cards['attested'] })).ok).toBe(true);
    });

    it('is refused when that "user" publishes an Entity Card, when a link disagrees with the chain, and when the card cannot be read', async () => {
      const links = await chain();
      const asAgent = await run(links, { [did('agent')]: env.cards['attested'], [did('owner')]: await cardFor('owner', ['read:orders']) });
      expect([asAgent.ok, asAgent.reasons, asAgent.messages[0]]).toEqual([false, [ReasonCodes.LINK_ORIGIN_MISMATCH], `the first link says a user issued it, but ${did('owner')} publishes an Entity Card`]);
      const stray = await link('parent', { invoker: did('agent'), parentCapability: links[0]!.id, allowedAction: ['read:orders'], onBehalfOf: did('parent'), issuerType: 'agent' });
      const disagreeing = await run([links[0]!, stray], { [did('agent')]: env.cards['attested'] });
      expect([disagreeing.reasons, disagreeing.messages[0]]).toEqual([[ReasonCodes.LINK_ORIGIN_MISMATCH], `hop 1: onBehalfOf ${did('parent')} is not the first link's issuer ${did('owner')}`]);
      const down = await run(links, {}, {}, { resolveCard: async (subject) => { if (subject === did('owner')) throw new Error('card host down'); return env.cards['attested']; } });
      expect([down.reasons, down.messages[0]]).toEqual([[ReasonCodes.CARD_UNRESOLVABLE], `the card of the first link's issuer ${did('owner')} could not be read: card host down`]);
      const { resolveCard: _none, ...withoutSeam } = fixtureSeams(env, base.seams, base.now);
      void _none;
      // With no card seam a did:key is taken as the user it says it is, but no agent's card can be read: not even
      // that of the agent which signed the second link, whose delegation depth limit the service must see.
      const noSeam = await verifier.verify({ ...(base.input as object), chain: links } as never, withoutSeam, base.options as never);
      expect([noSeam.ok, noSeam.reasons, noSeam.messages[0]]).toEqual([false, [ReasonCodes.CARD_UNRESOLVABLE], `no resolveCard seam: whether hop 1's issuer ${did('parent')} is an agent cannot be read`]);
      const started = await link('parent', firstLinkInput({ invoker: did('agent'), invocationTarget: SERVICE, allowedAction: ['read:orders'], validUntil: '2026-12-01T00:00:00Z', statusEntry: fixtureLeaf!.credentialStatus as never }, did('parent')));
      const { responsibleParty: _party, ...ownCard } = env.cards['attested'] as Record<string, unknown>;
      void _party;
      const { resolveCard: _again, ...freshSeams } = fixtureSeams(env, base.seams, base.now);
      void _again;
      const noSeamAgent = await verifier.verify({ ...(base.input as object), chain: [started], card: ownCard } as never, freshSeams, base.options as never);
      expect([noSeamAgent.reasons, noSeamAgent.messages[0]]).toEqual([[ReasonCodes.CARD_UNRESOLVABLE], `no resolveCard seam: whether the first link's issuer ${did('parent')} is an agent cannot be read`]);
    });
  });

  describe('the delegation depth limit in base visas', () => {
    const parentGrant = (): Promise<Hop> => link('owner', { invoker: did('parent'), allowedAction: ['read:orders'], validUntil: '2027-01-01T00:00:00Z', onBehalfOf: did('owner'), issuerType: 'user' });
    const under = (root: Hop): Promise<Hop> => link('parent', { invoker: did('agent'), parentCapability: root.id, allowedAction: ['read:orders'], onBehalfOf: did('owner'), issuerType: 'agent' });
    const handOff = (): Promise<Hop> =>
      link('parent', firstLinkInput({ invoker: did('agent'), invocationTarget: SERVICE, allowedAction: ['read:orders'], validUntil: '2026-12-01T00:00:00Z', statusEntry: fixtureLeaf!.credentialStatus as never }, did('parent')));
    const { responsibleParty: _party, ...callerCard } = (haveVerifierFixtures ? env.cards['attested'] : {}) as Record<string, unknown>;
    void _party;

    it('takes the smallest limit among the agent\'s base visas, and refuses links beyond it', async () => {
      const root = await parentGrant();
      // Base visas of 0 and 1: the smallest, 0, is the limit, and the agent signed a link with one below it.
      const strict = await run([root, await under(root)], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders', 'write:orders'], {}, 0) });
      expect([strict.ok, strict.reasons, strict.messages[0]]).toEqual([false, [ReasonCodes.DELEGATION_DEPTH_EXCEEDED], `${did('parent')} allows 0 link(s) below it; hop 1 puts 1 below it`]);
      expect((await run([root, await under(root)], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], {}, 1) })).ok).toBe(true);
      // A hand-off counts its first link too: an agent with a limit of 0 cannot start one.
      const zero = await run([await handOff()], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], {}, 0) });
      expect([zero.reasons, zero.messages[0]]).toEqual([[ReasonCodes.DELEGATION_DEPTH_EXCEEDED], `${did('parent')} allows 0 link(s) below it; hop 0 puts 1 below it`]);
      expect((await run([await handOff()], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], {}, 1) })).ok).toBe(true);
    });

    it('refuses an agent that signed a link and names no limit, or whose card cannot be read', async () => {
      const root = await parentGrant();
      const none = await run([root, await under(root)], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], {}, null) });
      expect([none.reasons, none.messages[0]]).toEqual([[ReasonCodes.DELEGATION_DEPTH_UNKNOWN], `${did('parent')}, which signed hop 1, names no delegation depth limit in its base visas`]);
      const startNone = await run([await handOff()], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], {}, null) });
      expect(startNone.reasons).toEqual([ReasonCodes.DELEGATION_DEPTH_UNKNOWN]);
      const missing = await run([root, await under(root)], { [did('agent')]: callerCard });
      expect([missing.reasons, missing.messages[0]]).toEqual([[ReasonCodes.LINK_ORIGIN_MISMATCH], `hop 1 says an agent issued it, but ${did('parent')} publishes no Entity Card`]);
      const down = await run([root, await under(root)], {}, {}, { resolveCard: async (subject) => { if (subject === did('parent')) throw new Error('card host down'); return subject === did('agent') ? callerCard : undefined; } });
      expect([down.reasons, down.messages[0]]).toEqual([[ReasonCodes.CARD_UNRESOLVABLE], `the card of hop 1's issuer ${did('parent')} could not be read: card host down`]);
      const service = await run([root, await under(root)], { [did('agent')]: callerCard, [did('parent')]: await cardFor('parent', ['read:orders'], { entityType: 'mcp' }) });
      expect([service.reasons, service.messages[0]]).toEqual([[ReasonCodes.LINK_ORIGIN_MISMATCH], `hop 1 says an agent issued it, but ${did('parent')} is a mcp`]);
      // A base visa whose own signature fails names no limit the service may trust.
      const forged = await cardFor('parent', ['read:orders'], {}, 3);
      const visa = (forged['capabilities'] as Array<{ attestations: Array<{ vc: { credentialSubject: Record<string, unknown> } }> }>)[0]!.attestations[0]!.vc;
      visa.credentialSubject['maxDelegationDepth'] = 5;
      const tampered = await run([root, await under(root)], { [did('agent')]: callerCard, [did('parent')]: forged });
      expect(tampered.reasons).toEqual([ReasonCodes.DELEGATION_DEPTH_UNKNOWN]);
    });
  });

  describe('a chain an agent started (hand-off)', () => {
    const handOff = (allowedAction: string[]): Promise<Hop> =>
      link('parent', firstLinkInput({ invoker: did('agent'), invocationTarget: SERVICE, allowedAction, validUntil: '2026-12-01T00:00:00Z', statusEntry: fixtureLeaf!.credentialStatus as never }, did('parent')));
    // As Helix publishes it: an agent's card names no responsible party, so a chain may start at another agent.
    const agentCard = (): unknown => {
      const { responsibleParty: _party, ...card } = env.cards['attested'] as Record<string, unknown>;
      void _party;
      return card;
    };

    it('verifies when the starting agent holds every scope it hands on; the scopes never exceed its own', async () => {
      const result = await run([await handOff(['read:orders', 'write:orders'])], { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', ['read:orders', 'write:orders', 'read:catalog']) });
      expect([result.reasons, result.messages]).toEqual([[], []]);
      expect(result).toMatchObject({ ok: true, level: 'L3', effectiveScopes: ['read:orders', 'write:orders'], fresh: true });
      expect(result.chainSummary).toMatchObject({ onBehalfOf: did('parent'), startedBy: 'agent' });
      const narrow = await run([await handOff(['read:orders'])], { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', ['read:orders']) });
      expect([narrow.ok, narrow.effectiveScopes]).toEqual([true, ['read:orders']]);
    });

    it('is refused when the starting agent does not hold a scope its link hands on', async () => {
      const result = await run([await handOff(['read:orders', 'write:orders'])], { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', ['read:orders']) });
      expect([result.ok, result.reasons, result.messages[0], result.effectiveScopes]).toEqual([
        false,
        [ReasonCodes.STARTING_AGENT_UNAUTHORIZED],
        `the starting agent ${did('parent')} does not hold write:orders, which its link hands on`,
        [],
      ]);
      const none = await run([await handOff(['read:orders'])], { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', []) });
      expect(none.reasons).toEqual([ReasonCodes.STARTING_AGENT_UNAUTHORIZED]);
    });

    it('is refused when the starting agent is revoked, or its revocation entry cannot be read', async () => {
      const revocation = { statusListCredential: 'https://parent.example/status/1', statusListIndex: '5' };
      const cards = { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', ['read:orders'], { revocation }) };
      const isCard = (credential: unknown): boolean => (credential as { credentialStatus: { statusListIndex?: string } }).credentialStatus.statusListIndex === '5';
      const revoked = await run([await handOff(['read:orders'])], cards, {}, { checkRevocation: async (credential) => (isCard(credential) ? { revoked: true, fresh: true, code: ReasonCodes.STATUS_REVOKED, message: 'bit 5 is set' } : { revoked: false, fresh: true }) });
      expect([revoked.ok, revoked.reasons, revoked.messages[0]]).toEqual([false, [ReasonCodes.STATUS_REVOKED], `the starting agent ${did('parent')}: bit 5 is set`]);
      const bare = await run([await handOff(['read:orders'])], cards, {}, { checkRevocation: async (credential) => (isCard(credential) ? { revoked: true, fresh: false } : { revoked: false, fresh: true }) });
      expect([bare.reasons, bare.messages[0]]).toEqual([[ReasonCodes.STATUS_REVOKED], `the starting agent ${did('parent')}: revoked`]);
      const throwing = await run([await handOff(['read:orders'])], cards, {}, { checkRevocation: async (credential) => { if (isCard(credential)) throw new Error('boom'); return { revoked: false, fresh: true }; } });
      expect(throwing.reasons).toEqual([ReasonCodes.STATUS_UNAVAILABLE]);
      // Read from a cache, the starting agent's status is not fresh, and neither is the call.
      const cached = await run([await handOff(['read:orders'])], cards, {}, { checkRevocation: async (credential) => ({ revoked: false, fresh: !isCard(credential) }) });
      expect([cached.ok, cached.fresh]).toEqual([true, false]);
      const live = await run([await handOff(['read:orders'])], cards, { liveStatus: true }, { checkRevocation: async (_credential, context) => ({ revoked: false, fresh: (context as { live?: boolean }).live === true }) });
      expect([live.ok, live.fresh]).toEqual([true, true]);
    });

    it('is refused when the "agent" publishes no card, another DID\'s card, a malformed one, or is not an agent', async () => {
      const chain = [await handOff(['read:orders'])];
      const noCard = await run(chain, { [did('agent')]: agentCard() });
      expect([noCard.reasons, noCard.messages[0]]).toEqual([[ReasonCodes.LINK_ORIGIN_MISMATCH], `the first link says an agent issued it, but ${did('parent')} publishes no Entity Card`]);
      const nullCard = await run(chain, { [did('agent')]: agentCard(), [did('parent')]: null });
      expect(nullCard.reasons).toEqual([ReasonCodes.LINK_ORIGIN_MISMATCH]);
      const foreign = await run(chain, { [did('agent')]: agentCard(), [did('parent')]: await cardFor('stranger', ['read:orders']) });
      expect([foreign.reasons, foreign.messages[0]]).toEqual([[ReasonCodes.CARD_SUBJECT_MISMATCH], `the starting agent's card is ${did('stranger')}'s, not ${did('parent')}'s`]);
      const malformed = await run(chain, { [did('agent')]: agentCard(), [did('parent')]: { id: did('parent') } });
      expect(malformed.reasons).toEqual([ReasonCodes.CARD_MALFORMED]);
      const service = await run(chain, { [did('agent')]: agentCard(), [did('parent')]: await cardFor('parent', ['read:orders'], { entityType: 'mcp' }) });
      expect([service.reasons, service.messages[0]]).toEqual([[ReasonCodes.LINK_ORIGIN_MISMATCH], `the first link says an agent issued it, but ${did('parent')} is a mcp`]);
      const { fetchStatusList: _lists, ...noStatusSeam } = fixtureSeams(env, base.seams, base.now);
      void _lists;
      expect(noStatusSeam.checkRevocation).toBeUndefined();
    });
  });
});
