// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//    http://www.apache.org/licenses/LICENSE-2.0

// The size limit on documents from outside, checked before any validation.
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_MAX_DOCUMENT_BYTES,
  getMaxDocumentBytes,
  isDocumentTooLarge,
  setMaxDocumentBytes,
  validateAuditEvent,
  validateEntityCard,
  InvalidJWTError,
} from '../../src/index.js';
import { DocumentTooLargeError, documentBytes, documentLimit, documentTooLargeMessage, readJsonDocument } from '../../src/core/document-limits.js';
import { fetchEntityCard, resolveEntityCard } from '../../src/core/entity-card.js';
import { createDidResolver } from '../../src/core/kyaos/verifier/resolve.js';
import { decodeJWTUnsafe, verifyJWT } from '../../src/core/jwt.js';
import { generateKeyPair } from '../../src/core/keys.js';
import { readJwsHeader, verifier, verifyJws } from '../../src/core/kyaos/index.js';

/** A JSON object of about `bytes` bytes. */
const big = (bytes: number): Record<string, unknown> => ({ filler: 'x'.repeat(bytes) });

afterEach(() => setMaxDocumentBytes(undefined));

describe('document size limit', () => {
  it('defaults to 1 MiB, can be changed for the process, and goes back to the default', () => {
    expect(DEFAULT_MAX_DOCUMENT_BYTES).toBe(1_048_576);
    expect(getMaxDocumentBytes()).toBe(DEFAULT_MAX_DOCUMENT_BYTES);
    setMaxDocumentBytes(4096);
    expect(getMaxDocumentBytes()).toBe(4096);
    expect(documentLimit()).toBe(4096);
    expect(documentLimit(10)).toBe(10);
    setMaxDocumentBytes(undefined);
    expect(getMaxDocumentBytes()).toBe(DEFAULT_MAX_DOCUMENT_BYTES);
    for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(() => setMaxDocumentBytes(bad)).toThrow(RangeError);
      expect(() => documentLimit(bad)).toThrow(RangeError);
    }
  });

  it('measures a value as its JSON text in UTF-8 bytes, without serializing it', () => {
    const samples: unknown[] = [
      'plain',
      { a: 1, b: [true, false, null], c: 'héllo', d: { e: [] }, f: {} },
      [1, 'two', { three: 3 }],
      [],
      {},
      42,
      null,
      { 'ünï': 'çödé' },
    ];
    for (const sample of samples) {
      const expected = typeof sample === 'string' ? Buffer.byteLength(sample) : Buffer.byteLength(JSON.stringify(sample));
      expect(documentBytes(sample), JSON.stringify(sample)).toBe(expected);
    }
    // Things JSON does not carry still count, so nothing is free.
    expect(documentBytes(undefined)).toBe(4);
    expect(documentBytes(10n)).toBe(2);
    expect(documentBytes(() => undefined)).toBe(0);
  });

  it('stops counting just past the limit, and counts a cycle once', () => {
    const wide = Array.from({ length: 10_000 }, () => 'x'.repeat(100));
    expect(documentBytes(wide, 500)).toBeLessThan(20_000);
    expect(documentBytes(wide)).toBe(Buffer.byteLength(JSON.stringify(wide)));
    expect(documentBytes(wide, 500)).toBeGreaterThan(500);
    const cyclic: Record<string, unknown> = { a: 'b' };
    cyclic['self'] = cyclic;
    expect(documentBytes(cyclic)).toBe(documentBytes({ a: 'b', self: {} }) - 2);
  });

  it('isDocumentTooLarge uses the process-wide limit or the one given', () => {
    expect(isDocumentTooLarge(big(DEFAULT_MAX_DOCUMENT_BYTES))).toBe(true);
    expect(isDocumentTooLarge(big(1000))).toBe(false);
    expect(isDocumentTooLarge(big(1000), 100)).toBe(true);
    setMaxDocumentBytes(100);
    expect(isDocumentTooLarge(big(1000))).toBe(true);
    expect(documentTooLargeMessage('the card')).toBe('the card is larger than 100 bytes, the most read');
  });

  it('JSON Schema validation refuses an oversized value at $ and reads nothing else', () => {
    const schema = { type: 'object', required: ['id'] };
    expect(verifier.validateJsonSchema(schema, big(2000), { maxDocumentBytes: 1000 })).toEqual([
      { path: '$', message: 'the document is larger than 1000 bytes, the most read' },
    ]);
    expect(verifier.validateJsonSchema(schema, big(2000))).toEqual([{ path: '$', message: 'missing required member "id"' }]);
    setMaxDocumentBytes(1000);
    // Cards and credentials are validated through it.
    expect(verifier.validateEntityCard(big(2000))).toEqual(['$: the document is larger than 1000 bytes, the most read']);
    expect(verifier.credentialSchemaViolations('hop', big(2000))).toHaveLength(1);
    expect(verifier.evaluateDelegationChainRules([big(2000)])).toMatchObject({ ok: false, broken: [{ code: 'delegation_malformed' }] });
  });

  it('refuses an oversized Entity Card before reading any member', () => {
    setMaxDocumentBytes(1000);
    expect(validateEntityCard(big(2000))).toEqual([': the card is larger than 1000 bytes, the most read']);
  });

  it('refuses an oversized status list as malformed, before its proof or bits are read', async () => {
    const resolveDid = async (): Promise<undefined> => undefined;
    const list = { type: ['VerifiableCredential', 'BitstringStatusListCredential'], credentialSubject: { type: 'BitstringStatusList', encodedList: 'x'.repeat(2000) } };
    for (const read of [verifier.readStatusListCredential, verifier.readBitstringStatusList, verifier.readStatusList2021]) {
      await expect(read(list, { resolveDid, maxDocumentBytes: 1000 })).rejects.toMatchObject({ name: 'StatusListError', code: 'status_list_malformed', message: 'the status list is larger than 1000 bytes, the most read' });
    }
    const fetchStatusList = verifier.createStatusListFetcher({ fetch: async () => ({ ok: true, status: 200, json: async () => list }), resolveDid, maxDocumentBytes: 1000 });
    await expect(fetchStatusList('https://lists.example/1')).rejects.toMatchObject({ code: 'status_list_malformed' });
  });

  it('refuses an oversized JWS and JWT before decoding them', () => {
    setMaxDocumentBytes(1000);
    const jws = `${'a'.repeat(600)}.${'b'.repeat(600)}.c`;
    expect(() => readJwsHeader(jws)).toThrow(expect.objectContaining({ reason: 'jws_malformed', message: 'the JWS is larger than 1000 bytes, the most read' }));
    expect(() => verifyJws(jws, { kty: 'OKP', crv: 'Ed25519', x: 'x' })).toThrow(expect.objectContaining({ reason: 'jws_malformed' }));
    expect(() => decodeJWTUnsafe(jws)).toThrow(InvalidJWTError);
    expect(() => verifyJWT(jws, generateKeyPair().publicKey)).toThrow('the JWT is larger than 1000 bytes, the most read');
  });

  it('refuses an oversized audit event before the schema runs', () => {
    setMaxDocumentBytes(1000);
    expect(validateAuditEvent(big(2000))).toEqual({ ok: false, issues: [{ path: '', message: 'the event is larger than 1000 bytes, the most read' }] });
  });
});

/** JSON text of `bytes` bytes or more whose parsed value is tiny: the padding is whitespace. */
const padded = (value: unknown, bytes: number): string => `${JSON.stringify(value)}${' '.repeat(bytes)}`;

/** A fetch answer whose raw body is `text`; `json()` is a spy that must not be needed. */
const answer = (text: string, extra: Record<string, unknown> = {}) => ({ ok: true, status: 200, json: vi.fn(async () => JSON.parse(text) as unknown), text: async () => text, ...extra });

describe('document size limit on the raw body, before parsing', () => {
  it('readJsonDocument measures a declared length, a stream, or the text before parsing; a json()-only answer once parsed', async () => {
    expect(await readJsonDocument(new Response('{"a":1}'), 100)).toEqual({ a: 1 });
    // A declared content-length over the limit: refused before the body is read.
    const unread = { ...answer('{}'), headers: new Headers({ 'content-length': '5000' }), text: vi.fn() };
    await expect(readJsonDocument(unread, 1000)).rejects.toBeInstanceOf(DocumentTooLargeError);
    expect(unread.text).not.toHaveBeenCalled();
    // A streamed body is read only up to just past the limit, then cancelled.
    const chunks = [new Uint8Array(600).fill(32), new Uint8Array(600).fill(32), new Uint8Array(600).fill(32)];
    let pulled = 0;
    const stream = new ReadableStream<Uint8Array>({
      pull(controller) {
        const next = chunks[pulled++];
        if (next === undefined) controller.close();
        else controller.enqueue(next);
      },
    });
    await expect(readJsonDocument(new Response(stream), 1000)).rejects.toBeInstanceOf(DocumentTooLargeError);
    expect(pulled).toBeLessThanOrEqual(3);
    await expect(readJsonDocument(new Response(padded({ a: 1 }, 2000)), 1000)).rejects.toThrow('the document is larger than the size limit');
    // Text measured in UTF-8 bytes: 400 three-byte characters are 1200 bytes.
    const text = answer(`"${'€'.repeat(400)}"`);
    await expect(readJsonDocument(text, 1000)).rejects.toBeInstanceOf(DocumentTooLargeError);
    expect(text.json).not.toHaveBeenCalled();
    expect(await readJsonDocument(answer(padded({ a: 1 }, 10)), 1000)).toEqual({ a: 1 });
    // Only json(): measured once parsed.
    await expect(readJsonDocument({ json: async () => big(2000) }, 1000)).rejects.toBeInstanceOf(DocumentTooLargeError);
    expect(await readJsonDocument({ json: async () => ({ a: 1 }) }, 1000)).toEqual({ a: 1 });
    // The process-wide limit when the call gives none; a body that is not JSON throws as JSON.parse does.
    setMaxDocumentBytes(1000);
    await expect(readJsonDocument(answer(padded({}, 2000)))).rejects.toBeInstanceOf(DocumentTooLargeError);
    await expect(readJsonDocument(answer('not json'))).rejects.toBeInstanceOf(SyntaxError);
    expect(new DocumentTooLargeError('x').name).toBe('DocumentTooLargeError');
  });

  it('createStatusListFetcher refuses a raw list over the limit as malformed without parsing it', async () => {
    const resolveDid = async (): Promise<undefined> => undefined;
    const list = { type: ['VerifiableCredential', 'BitstringStatusListCredential'], credentialSubject: { type: 'BitstringStatusList', encodedList: 'H4sIAAAAAAAAA' } };
    const served = answer(padded(list, 2000));
    const fetchStatusList = verifier.createStatusListFetcher({ fetch: async () => served, resolveDid, maxDocumentBytes: 1000 });
    await expect(fetchStatusList('https://lists.example/1')).rejects.toMatchObject({ name: 'StatusListError', code: 'status_list_malformed', message: 'the status list is larger than 1000 bytes, the most read' });
    expect(served.json).not.toHaveBeenCalled();
    // The process-wide limit when the fetcher gives none.
    setMaxDocumentBytes(1000);
    await expect(verifier.createStatusListFetcher({ fetch: async () => answer(padded(list, 2000)), resolveDid })('https://lists.example/1')).rejects.toMatchObject({
      code: 'status_list_malformed',
      message: 'the status list is larger than 1000 bytes, the most read',
    });
    // A body under the limit that is not JSON stays status_unavailable.
    await expect(verifier.createStatusListFetcher({ fetch: async () => answer('<html>'), resolveDid })('https://lists.example/1')).rejects.toMatchObject({ code: 'status_unavailable' });
  });

  it('card and DID document fetches refuse a raw body over the limit without parsing it', async () => {
    setMaxDocumentBytes(1000);
    const card = { id: 'did:web:agents.example', entityType: 'agent', name: 'A' };
    const served = answer(padded(card, 2000));
    await expect(fetchEntityCard('https://agents.example/card.json', { fetch: async () => served })).rejects.toMatchObject({
      reason: 'card_unavailable',
      message: 'card at https://agents.example/card.json: the card is larger than 1000 bytes, the most read',
    });
    expect(served.json).not.toHaveBeenCalled();
    await expect(resolveEntityCard('did:web:agents.example', { fetch: async () => answer(padded({ id: 'did:web:agents.example' }, 2000)) })).rejects.toMatchObject({
      reason: 'did_document_unavailable',
      message: 'did_document at https://agents.example/.well-known/did.json: the did document is larger than 1000 bytes, the most read',
    });
    // Under the limit, the same padded card reads as before.
    setMaxDocumentBytes(undefined);
    expect((await fetchEntityCard('https://agents.example/card.json', { fetch: async () => answer(padded(card, 2000)) })).card).toEqual(card);

    // The did:web resolver: a document over the limit resolves to null, never parsed.
    setMaxDocumentBytes(1000);
    const document = answer(padded({ id: 'did:web:agents.example' }, 2000));
    expect(await createDidResolver({ fetch: async () => document })('did:web:agents.example')).toBeNull();
    expect(document.json).not.toHaveBeenCalled();
    expect(await createDidResolver({ fetch: async () => answer(padded({ id: 'did:web:agents.example' }, 10)) })('did:web:agents.example')).toMatchObject({ id: 'did:web:agents.example' });
    await expect(createDidResolver({ fetch: async () => answer('not json') })('did:web:agents.example')).rejects.toBeInstanceOf(SyntaxError);
  });
});
