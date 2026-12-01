// Copyright 2026 DgVerse LLP
// Licensed under the Apache License, Version 2.0

// The scope names the SDK knows, and the shape a scope takes.
import { describe, expect, it } from 'vitest';
import { ALLOWED_PRIVILEGE_SCOPES, SCOPE_PATTERN } from '../../src/core/schemas/privilegeScopes.js';

describe('privilege scopes', () => {
  it('lists read and write scopes, each in the action:resource shape', () => {
    expect(ALLOWED_PRIVILEGE_SCOPES).toContain('read:orders');
    expect(ALLOWED_PRIVILEGE_SCOPES.every((scope) => SCOPE_PATTERN.test(scope))).toBe(true);
    expect(SCOPE_PATTERN.test('orders')).toBe(false);
    expect(SCOPE_PATTERN.test('Read:Orders')).toBe(false);
  });
});
