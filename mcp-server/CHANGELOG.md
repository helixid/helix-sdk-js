# @helixid/mcp-server

## 0.2.8

### Patch Changes

- Updated dependencies [bad7531]
- Updated dependencies [8fbc23c]
  - @helixid/cli@0.8.0
  - @helixid/sdk-js@4.1.0

## 0.2.7

### Patch Changes

- 056c5a4: Move to zod 4 (4.6.6 or newer), for the zod 3 security advisory. Nothing these packages export changes: they export no zod schemas or zod types.
- Updated dependencies [056c5a4]
- Updated dependencies [056c5a4]
- Updated dependencies [48ffde2]
  - @helixid/cli@0.7.0
  - @helixid/sdk-js@4.0.0

## 0.2.6

### Patch Changes

- Updated dependencies [2c414b0]
  - @helixid/cli@0.6.0

## 0.2.5

### Patch Changes

- Updated dependencies [b37924e]
- Updated dependencies [5b44103]
  - @helixid/sdk-js@3.0.0
  - @helixid/cli@0.5.1

## 0.2.4

### Patch Changes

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

- Updated dependencies [e9070d4]
- Updated dependencies [04ab673]
  - @helixid/sdk-js@2.0.0
  - @helixid/cli@0.5.0

## 0.2.3

### Patch Changes

- b921272: DID format: `helix did create --method web` and `did_create` build the issuer DID through `didWebFor`, so a `--domain` with a port gives `did:web:host%3Aport`.
- Updated dependencies [f69bb66]
- Updated dependencies [8d0823d]
- Updated dependencies [973ae0f]
- Updated dependencies [b921272]
- Updated dependencies [b921272]
- Updated dependencies [086670b]
- Updated dependencies [7049359]
- Updated dependencies [7a0f7b0]
- Updated dependencies [0040d7b]
- Updated dependencies [0040d7b]
- Updated dependencies [3728b59]
- Updated dependencies [1068d5d]
- Updated dependencies [1b596b1]
- Updated dependencies [f22cd08]
- Updated dependencies [dac99e5]
- Updated dependencies [f38dca2]
  - @helixid/sdk-js@1.0.0
  - @helixid/cli@0.4.0

## 0.2.2

### Patch Changes

- 5c2fcda: Publish from CI via npm trusted publishing (OIDC) with provenance. No code
  changes: the previous versions of these three packages were published by hand
  because they had no trusted publisher configured on npm.

## 0.2.1

### Patch Changes

- Updated dependencies [cc1d8b9]
- Updated dependencies [e495dea]
  - @helixid/sdk-js@0.6.0
  - @helixid/cli@0.3.1

## 0.1.5

### Patch Changes

- Updated dependencies [e8fcb27]
  - @helixid/sdk-js@0.4.0
  - @helixid/cli@0.2.2

## 0.1.4

### Patch Changes

- Updated dependencies [ee2b9e9]
- Updated dependencies [8066fcc]
  - @helixid/sdk-js@0.3.0
  - @helixid/cli@0.2.1

## 0.1.1

### Patch Changes

- Updated dependencies [8dc8a4d]
  - @helixid/sdk-js@0.2.0
  - @helixid/cli@0.2.0
