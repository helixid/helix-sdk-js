# @helixid/cli

## 0.8.0

### Minor Changes

- bad7531: `helix connect github --with pulls,issues,checks,workflows`: asks for more than the code in the same repository (`issues:read` for read-only issues). Names are case-insensitive and repeats are dropped. `workflows` needs `--access write`, `issues` and `issues:read` can't go together, and anything not in the list is refused before anything is sent. When the person's current connection doesn't cover everything asked, it prints "Your current connection does not cover: …; approve the new link (it replaces the old connection)". The check after connecting is still one GitHub call with a read-only token, and the token is never printed.

### Patch Changes

- Updated dependencies [8fbc23c]
  - @helixid/sdk-js@4.1.0

## 0.7.0

### Minor Changes

- 056c5a4: New `helix connect github --repo acme/api --access read --app-user-id u_42`: checks a GitHub connection end to end as the agent (`HELIX_AGENT_DID` with `HELIX_API_KEY`, or `HELIX_SIGNING_KEY`). It prints the consent link or "already connected", waits for the user, gets a token and makes one harmless GitHub call, then prints success or Helix's exact refusal with its fix link. It never prints the token. Also `helix connections list` and `helix connections disconnect`. Moves to zod 4 (4.6.6 or newer); nothing the CLI exports changes.

  `helix connect` checks with a read-only token, also for `--access write` (its one GET needs no more), and refuses a `--timeout` that is not a whole number of seconds above 0 (`abc` used to mean "never time out"). A signing failure is printed as the SDK's message, not as "Helix refused".

### Patch Changes

- Updated dependencies [056c5a4]
- Updated dependencies [48ffde2]
  - @helixid/sdk-js@4.0.0

## 0.6.0

### Minor Changes

- 2c414b0: Breaking: removed the `helix activate` command. An own-hosted agent is still activated once its `did.json` and `card.json` resolve from the owner's domain: `helix init` checks right after enrolling (skip with `--no-activate`), and Helix re-checks in the background. To check at once, open the agent in the console and choose "Check now", or call `activateAgent()` from `@helixid/sdk-js` (the same check, through `POST /v1/agents/:did/activate`). `helix init` now points at the console's "Check now" instead of `helix activate`.

## 0.5.1

### Patch Changes

- Updated dependencies [b37924e]
- Updated dependencies [5b44103]
  - @helixid/sdk-js@3.0.0

## 0.5.0

### Minor Changes

- e9070d4: The gate sends audit by itself, a failed audit write is a warning, and the
  verifier accepts the status list an agent's account signs.

  `@helixid/mcp-middleware`

  - `helixMcpGate` builds its own audit when `audit` is left out. It needs only
    `HELIX_API_KEY` (this service's key). Audit goes to `https://api.helixid.dev`
    (`DEFAULT_HELIX_API_URL` replaces that address for local testing), and also
    to `HELIX_API_URL` when that is set to a different address. Both use
    `HELIX_API_KEY`.
  - At startup the gate prints `HelixID: audit OK`, or the exact reason it is
    not (`gate.auditReady` holds the result). New: `createGateAudit`,
    `helixAuditUrls`, `HELIX_AUDIT_API_URL`, `AUDIT_OK_LINE`.
  - A failed audit write logs `HelixID: audit write failed: <reason>` and the
    tool call runs. `audit: { delivery: 'required' }` keeps the old fail-closed
    behaviour. `createHelixAuditDelivery` now defaults to `best-effort`; its
    `acceptAap1` option is gone.
  - Removed: `createHelixAuditSink`, `createHelixAuditReporter` and their option
    types. They posted to `/v1/audit-log/events`, which the hosted API does not
    serve.
  - The `audit` option also takes settings (`{ includeToolNames, delivery,
outboxDir, startupCheck }`) or `false`.

  `@helixid/sdk-js`

  - The local verifier reads the list behind an agent's card as kept by the
    `controller` named in the agent's DID document (its account's DID, which
    issues the agent's identity credential), and by the agent's own DID when
    the document names none. A service no longer binds the Helix issuer to its
    status list (`statusListIssuers`) to accept Helix-hosted agents. New:
    `kyaos.verifier.cardListIssuers`.
  - `createAuditDelivery` defaults to `best-effort` (a failed write is a
    console warning); `required` is the fail-closed option. `acceptAap1` is
    gone. New: `HttpAuditRecorderClient.check(producer)`
    (`POST /v1/audit/check`), `auditFailureWarner`, `auditFailureReason`,
    `DEFAULT_AUDIT_DELIVERY`.
  - Removed: `HelixClient.recordAuditEvent()` and `HelixClient.auditSink()`
    (`/v1/audit-log/events`), and the wallet's `consent.approved` event that
    used them.
  - READMEs lead with the Helix-held key (`HelixCustodialSigner`), then
    `EnvSigner` for a key you hold; the "agent self-custody has been retired"
    wording is gone.

  Agent variables and the gate's report hook (second report, 29 Nov).

  `@helixid/sdk-js`

  - **Two variables for an agent.** `HELIX_AGENT_DID`, plus `HELIX_SIGNING_KEY`
    (own key) or `HELIX_API_KEY` (key Helix holds). `new EnvSigner()` and
    `new HelixCustodialSigner()` read them from the environment; no DID in code.
    `HelixCustodialSigner` signs at HelixID's API unless `apiUrl` or
    `HELIX_API_URL` says otherwise, and throws when it has no key to sign with.
  - **No key id variable.** `EnvSigner.fromEnv()` works out the public key from
    the private key and finds the matching key in the agent's published DID
    document, once. `signing-key.env` holds just `HELIX_AGENT_DID` and
    `HELIX_SIGNING_KEY` (no `HELIX_AGENT_KID`).

  `@helixid/cli`

  - `helix init` and `helix custody take` end with what to do next: which file
    is secret and the one line that loads it.

  `@helixid/mcp-middleware`

  - **The gate connects the verifier's report hook by itself.** With audit on,
    each verification is recorded in the call's decision event and nothing is
    printed; the "local verifications are unrecorded" line appears only when
    audit is off, and says why. `unrecordedReporter` takes the reason;
    `recordedByAuditTrail` is exported.

### Patch Changes

- Updated dependencies [e9070d4]
- Updated dependencies [04ab673]
  - @helixid/sdk-js@2.0.0

## 0.4.1

### Patch Changes

- 5f72456: `helix init` / `helix activate`, own hosting: `card.json` is rewritten on activation only when Helix returns a different card (an older Helix that issues the credentials at activation). With a current Helix the card written by `helix init` is final, and the CLI says Helix activates the agent once both documents resolve, with `helix activate` to check now.
- Updated dependencies [5f72456]
  - @helixid/sdk-js@1.0.1

## 0.4.0

### Minor Changes

- 0040d7b: KYA-OS story F-3: `helix init` (self-custody onboarding with an enrollment token), `helix activate` (own hosting, once the documents are published) and `helix custody take` (change a custodial agent, service or owner to self-custody).
- 3728b59: KYA-OS story F-3 follow-up: an own-hosted agent's card carries what its credentials say. On activation Helix returns the card with the agent's capability attestations, responsible party and revocation entry; `activateAgent()` (and `helixInit()` when it activates) rewrites `card.json` in the output directory and reports `cardUpdated: true`. `helix init` and `helix activate` tell the owner to republish it at the card URL.

### Patch Changes

- f69bb66: KYA-OS story C-C: the Helix VP format is removed with no backward compatibility. Gone from `@helixid/sdk-js`: `HelixClient.signVP()` and `HelixClient.verifyVP()`, `VPBuilder` and `VPBuilderOptions`, the local `verifyVP()`, `checkScope()` / `requireScope()` (they read a VP verification result), the types `SignedVP`, `VerifyVPOptions`, `VerifyVPResult` and `VerifyVPApiResult`, `VPMissingError` and the `VP_MISSING` code, and the `vp-builder.json` golden vector. An agent signs each request with `kyaos.withRequestProof(call, signer, {audience})`; a service verifies it in-process with `kyaos.verifier.verify()` or `@helixid/mcp-middleware`. `@helixid/langchain`: `encodeBase64UrlJson` (the VP header encoder) is removed. `@helixid/cli` and `@helixid/did-hedera`: their copies of the error catalog drop `VPMissingError` / `VP_MISSING`, and the CLI no longer points to `signVP()`.
- b921272: DID format: `helix did create --method web` and `did_create` build the issuer DID through `didWebFor`, so a `--domain` with a port gives `did:web:host%3Aport`.
- Updated dependencies [f69bb66]
- Updated dependencies [8d0823d]
- Updated dependencies [973ae0f]
- Updated dependencies [b921272]
- Updated dependencies [086670b]
- Updated dependencies [7049359]
- Updated dependencies [7a0f7b0]
- Updated dependencies [0040d7b]
- Updated dependencies [3728b59]
- Updated dependencies [1068d5d]
- Updated dependencies [1b596b1]
- Updated dependencies [f22cd08]
- Updated dependencies [dac99e5]
- Updated dependencies [f38dca2]
  - @helixid/sdk-js@1.0.0

## 0.3.1

### Patch Changes

- e495dea: VP transport and SDK-API-only revamp.

  `@helixid/sdk-js` (breaking):

  - `issueGrant` / `revokeGrant` and the prepare/finalize client calls (`prepareGrant`, `finalizeGrant`) are removed. Grants are issued by the API: `HelixClient.createService`, `issueServiceDelegationGrant` (with `revokeExisting` and `allowDelegation`) and `registerVC`.
  - `HelixClient` sends the account API key on every call in enterprise mode.
  - New `vp-transport` module: `HELIX_VP_HEADER` / `HELIX_VP_META_KEY`, `encodeHelixVP` / `decodeHelixVP`, `helixVPHeaders`, `readHelixVPHeader`, `readHelixVPMeta`. A VP travels in the `X-Helix-VP` header over HTTP, or in MCP `_meta["x-helix-vp"]`.

  `@helixid/langchain` (breaking): `HelixIDMiddleware` is replaced by `HelixIDToolWrapper` (`HelixIDToolWrapperOptions`); `currentHelixVPHeaders` exposes the headers for the current tool call.

  `@helixid/mcp-middleware`: the VP is read from `_meta["x-helix-vp"]` or the `X-Helix-VP` header instead of `_helixVP` in the tool input; `expectedTargetService` option.

  `@helixid/cli`, `@helixid/did-hedera`: `allowDelegation` on the delegation-grant schema; clearer "no VP" error.

- Updated dependencies [cc1d8b9]
- Updated dependencies [e495dea]
  - @helixid/sdk-js@0.6.0

## 0.2.2

### Patch Changes

- Updated dependencies [e8fcb27]
  - @helixid/sdk-js@0.4.0

## 0.2.1

### Patch Changes

- Updated dependencies [ee2b9e9]
- Updated dependencies [8066fcc]
  - @helixid/sdk-js@0.3.0

## 0.2.0

### Minor Changes

- 8dc8a4d: Release the changes accumulated on `main` since the last manual npm publish (0.1.7 / 0.1.1 / 0.1.1, 2026-07-11) that were never pushed to npm:

  - `HelixClient`: enterprise account-scoped mode for `signVP()`, API-key auth with a default `baseUrl`, and `delegateAuthority()`
  - Removed the account (email/password) login fallback from `HelixClient`
  - Agent self-custody retired across the SDK/CLI/MCP/LangChain surface
  - Pluggable `WalletStorage` threaded through `HelixClientOptions`; new `helix agent onboard` CLI command

### Patch Changes

- Updated dependencies [8dc8a4d]
  - @helixid/sdk-js@0.2.0
