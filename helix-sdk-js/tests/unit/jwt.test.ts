// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// Session JWTs (EdDSA): what verifyJWT and decodeJWTUnsafe refuse.
import { describe, expect, it } from 'vitest';
import { decodeJWTUnsafe, issueJWT, verifyJWT } from '../../src/core/jwt.js';
import { InvalidJWTError, JWTExpiredError } from '../../src/core/HelixError.js';
import { generateKeyPair } from '../../src/core/keys.js';
import type { HelixJWTPayload } from '../../src/core/schemas/jwt.js';

const pair = generateKeyPair();
const b64 = (value: unknown): string => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8').toString('base64url');
const now = Math.floor(Date.now() / 1000);
const payload = (overrides: Partial<HelixJWTPayload> = {}): HelixJWTPayload => ({
  iss: 'did:web:issuer.example',
  sub: 'did:web:agent.example',
  iat: now,
  exp: now + 60,
  jti: 'jti-1',
  userDid: 'did:key:zUser',
  targetService: 'did:web:svc.example',
  scopes: ['orders:read'],
  vpId: 'urn:uuid:1',
  ...overrides,
});

describe('core/jwt', () => {
  it('issues a token that verifies under its key and decodes to the same claims', () => {
    const token = issueJWT(payload(), pair.privateKey);
    expect(verifyJWT(token, pair.publicKey)).toEqual(payload());
    expect(decodeJWTUnsafe(token)).toEqual(payload());
    expect(() => verifyJWT(token, generateKeyPair().publicKey)).toThrow('JWT signature is invalid');
  });

  it('refuses a verified token that has expired', () => {
    const expired = issueJWT(payload({ iat: now - 120, exp: now - 60 }), pair.privateKey);
    expect(() => verifyJWT(expired, pair.publicKey)).toThrow(JWTExpiredError);
    expect(decodeJWTUnsafe(expired).exp).toBe(now - 60);
  });

  it('refuses a token that is not three non-empty parts', () => {
    for (const token of ['', 'a.b', 'a..c', 'a.b.c.d']) {
      expect(() => decodeJWTUnsafe(token)).toThrow(InvalidJWTError);
      expect(() => verifyJWT(token, pair.publicKey)).toThrow('JWT must contain header, payload, and signature');
    }
  });

  it('refuses a header or payload that is not JSON, an unsupported header, and claims that are not Helix\'s', () => {
    expect(() => verifyJWT(`${b64('not json')}.${b64({})}.sig`, pair.publicKey)).toThrow('JWT header is invalid JSON');
    expect(() => verifyJWT(`${b64({ alg: 'HS256', typ: 'JWT', crv: 'Ed25519' })}.${b64({})}.sig`, pair.publicKey)).toThrow('JWT header is not supported');
    expect(() => decodeJWTUnsafe(`${b64({})}.${b64('not json')}.sig`)).toThrow('JWT payload is invalid JSON');
    expect(() => decodeJWTUnsafe(`${b64({})}.${b64({ unexpected: true })}.sig`)).toThrow('JWT payload has invalid Helix claims');
  });

  it('refuses a signature that does not verify', () => {
    const header = b64({ alg: 'EdDSA', typ: 'JWT', crv: 'Ed25519' });
    expect(() => verifyJWT(`${header}.${b64({ any: 'claims' })}.${Buffer.alloc(64).toString('base64url')}`, pair.publicKey)).toThrow('JWT signature is invalid');
  });
});
