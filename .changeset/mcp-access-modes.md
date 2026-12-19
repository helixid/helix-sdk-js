---
'@helixid/mcp-middleware': major
---

One principal for every way in: KYA-OS, HelixID OAuth, third-party OAuth and the provider's own keys.

- `helixOAuth({ helixUrl, resource })`: an `oauth` issuer entry for HelixID's own authorization server (EdDSA
  `at+jwt` tokens from `<helixUrl>/oauth/jwks.json`). Its callers are `authMethod: 'helix-oauth'`, the Helix-held
  agent in the token's `act.sub` as `agentDid`, the consent grant (`helix_grant`) as `credentialId`. `helixUrl` is
  required; there is no default.
- `legacy: { headers?, validate, defaultScopes? }`: accept the provider's existing API keys or tokens while its
  clients move over (`authMethod: 'legacy'`). Keys come in `Authorization` by default (any scheme, or none) or in the
  headers named; a bearer JWT from a configured `oauth` issuer always goes to OAuth, any other bearer goes to
  `validate` first. A key `validate` does not know is refused with the new `LEGACY_KEY_INVALID` (401
  `invalid_token`); a key beside another credential is `CREDENTIAL_CONFLICT`. Without `legacy`, nothing changes.
- `AuthorizedCaller.principal: HelixPrincipal` (`authMethod`, stable `id`, `verifiedAgent`, `scopes`, `agentDid`,
  `subject`, `issuer`, `clientId`, `credentialId`, `level`, `legacy`), absent only for `none`; `principalOf()` and
  `VERIFIED_AUTH_METHODS` are exported. Callers also carry `oauthIssuer`, `clientId`, `credentialId`,
  `legacyPrincipal` and `legacyLabel` where they apply.
- `AuthResult` gains `issuer`, `authMethod`, `actor` (`act.sub`) and `credentialId`; `OAuthIssuerOptions` gains
  `authMethod`.
- Audit: every decision of an identified caller carries `authorization.verificationCode: auth:<method>`; a HelixID
  OAuth caller is recorded as its agent with source `grant` and the grant as `grantRef`; a legacy caller as a keyed
  commitment of its owner (`legacy-principal-v1`), never the owner or the key. `ToolAuditEvent` gains `clientId`,
  `credentialId` and `legacyPrincipal`.
- A HelixID OAuth caller missing a scope gets the plain `insufficient_scope` step-up, never the KYA-OS consent
  challenge; only a KYA-OS credential authenticates a KYA-OS handshake session.

**Breaking:** `AuthorizedCaller.authMethod` and `ToolAuditEvent.authMethod` now include `'helix-oauth'` and
`'legacy'`, so an exhaustive `switch` over them needs the new cases; `MCPAuthErrorCode` includes
`LEGACY_KEY_INVALID`; and the recorded `authorization` evidence now includes `verificationCode`.
